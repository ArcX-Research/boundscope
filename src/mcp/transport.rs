//! One writer owns the wire. No dispatcher or execution worker ever writes
//! directly to a possibly full pipe, or waits indefinitely for a receipt.
use crate::Result;
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{self, Write},
    os::fd::AsFd,
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

const FRAME: usize = 256 * 1024;
const DEADLINE: Duration = Duration::from_millis(500);
const STALLED: &str = "MCP output stalled or disconnected";

struct Message {
    frame: Vec<u8>,
    receipt: Option<mpsc::SyncSender<()>>,
}

#[derive(Clone)]
pub(super) struct Output {
    pub modern: bool,
    queue: mpsc::SyncSender<Message>,
    writing: Arc<Mutex<Option<Instant>>>,
}

impl Output {
    pub fn open() -> Result<(Self, thread::JoinHandle<Result<()>>)> {
        // A private close-on-exec duplicate avoids holding Rust's global
        // stdout lock during a blocked write, including during process exit.
        let stdout = io::stdout()
            .as_fd()
            .try_clone_to_owned()
            .map_err(|_| STALLED)?;
        let mut out = File::from(stdout);
        let (queue, reader) = mpsc::sync_channel::<Message>(16);
        let writing = Arc::new(Mutex::new(None));
        let state = writing.clone();
        let writer = thread::spawn(move || {
            for message in reader {
                *state.lock().map_err(|_| STALLED)? = Some(Instant::now());
                out.write_all(&message.frame).map_err(|_| STALLED)?;
                *state.lock().map_err(|_| STALLED)? = None;
                if let Some(receipt) = message.receipt {
                    let _ = receipt.send(());
                }
            }
            Ok(())
        });
        Ok((
            Self {
                queue,
                writing,
                modern: false,
            },
            writer,
        ))
    }

    pub fn check(&self) -> Result<()> {
        if self
            .writing
            .lock()
            .map_err(|_| STALLED)?
            .is_some_and(|start| start.elapsed() >= DEADLINE)
        {
            return Err(STALLED.into());
        }
        Ok(())
    }

    fn enqueue(&self, value: Value, receipt: Option<mpsc::SyncSender<()>>) -> Result<()> {
        self.check()?;
        let mut frame = serde_json::to_vec(&value).map_err(|_| "invalid response")?;
        if frame.len() >= FRAME {
            // Never truncate a result. The fallback is small because IDs
            // have already been restricted to integers or short strings.
            let id = value.get("id").ok_or("notification too large")?;
            frame = json!({"jsonrpc":"2.0","id":id,"error":{"code":-32603,"message":"response too large"}}).to_string().into_bytes();
        }
        frame.push(b'\n');
        self.queue
            .try_send(Message { frame, receipt })
            .map_err(|_| STALLED.into())
    }

    // The engine requires a durable trace and successful announcement
    // before it can start registered code. Enqueue alone is insufficient.
    pub fn announce(&self, value: Value) -> Result<()> {
        let (sender, receiver) = mpsc::sync_channel(1);
        self.enqueue(value, Some(sender))?;
        receiver.recv_timeout(DEADLINE).map_err(|_| STALLED.into())
    }

    pub fn finish(self, writer: thread::JoinHandle<Result<()>>) -> Result<()> {
        drop(self);
        // A reader keeping an unread pipe open must not prevent process
        // shutdown. Only this disposable writer may still be blocked.
        let start = Instant::now();
        while !writer.is_finished() {
            if start.elapsed() >= DEADLINE {
                return Err(STALLED.into());
            }
            thread::sleep(Duration::from_millis(1));
        }
        writer.join().map_err(|_| STALLED)?
    }
}

pub(super) fn send(output: &Output, value: Value) -> Result<()> {
    output.enqueue(value, None)
}

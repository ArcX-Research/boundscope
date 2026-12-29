//! Stateless request metadata and durable task status for the 2026 protocol.
use super::{Active, INSTRUCTIONS, error, send, success, tool_result, transport::Output, views};
use crate::{
    Result,
    model::Execution,
    report::{RunLock, Store},
    trace::{self, Event, TraceView},
};
use serde_json::{Value, json};
use std::{mem::MaybeUninit, sync::atomic::Ordering};

const VERSION: &str = "2026-07-28";
const VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";
const CAPS_KEY: &str = "io.modelcontextprotocol/clientCapabilities";
const TASKS: &str = "io.modelcontextprotocol/tasks";

pub(super) fn discover() -> Value {
    json!({"supportedVersions":[VERSION],"capabilities":{"tools":{},"extensions":{(TASKS):{}}},
        "instructions": INSTRUCTIONS,"ttlMs":3600000,"cacheScope":"private"})
}

pub(super) fn stamp(mut result: Value) -> Value {
    if result.get("resultType").is_none() {
        result["resultType"] = json!("complete");
    }
    result["_meta"]["io.modelcontextprotocol/serverInfo"] =
        json!({"name":"boundscope","title":"Boundscope","version":env!("CARGO_PKG_VERSION")});
    if result.get("tools").is_some() {
        result["ttlMs"] = json!(3600000);
        result["cacheScope"] = json!("private");
    }
    result
}

pub(super) fn enveloped(params: &Value) -> bool {
    params
        .get("_meta")
        .is_some_and(|meta| meta.get(VERSION_KEY).is_some() || meta.get(CAPS_KEY).is_some())
}

pub(super) fn unsupported(output: &Output, id: &Value, requested: &str) -> Result<()> {
    if requested.len() > 128 {
        return error(output, id, -32602, "Protocol version too long");
    }
    let data = json!({"supported":[VERSION],"requested":requested});
    send(
        output,
        json!({"jsonrpc":"2.0","id":id,"error":{"code":-32022,"message":"Unsupported protocol version","data":data}}),
    )
}

/// Validate every request independently, including extension negotiation.
pub(super) fn validate(
    output: &Output,
    id: &Value,
    params: &Value,
    method: &str,
) -> Result<Option<bool>> {
    let meta = &params["_meta"];
    let Some(version) = meta[VERSION_KEY].as_str() else {
        error(
            output,
            id,
            -32602,
            "io.modelcontextprotocol/protocolVersion must be a string",
        )?;
        return Ok(None);
    };
    let Some(caps) = meta[CAPS_KEY].as_object() else {
        error(
            output,
            id,
            -32602,
            "io.modelcontextprotocol/clientCapabilities must be an object",
        )?;
        return Ok(None);
    };
    if version != VERSION {
        unsupported(output, id, version)?;
        return Ok(None);
    }
    let tasks = caps
        .get("extensions")
        .and_then(|extensions| extensions.get(TASKS))
        .is_some_and(Value::is_object);
    if method.starts_with("tasks/") && !tasks {
        send(
            output,
            json!({"jsonrpc":"2.0","id":id,"error":{"code":-32021,"message":"Missing required client capability",
            "data":{"requiredCapabilities":{"extensions":{(TASKS):{}}}}}}),
        )?;
        return Ok(None);
    }
    Ok(Some(tasks))
}

fn utc(ms: u64) -> Result<String> {
    const INVALID: &str = "invalid task time";
    // Keep the timestamp within the four-digit RFC 3339 year range.
    if ms >= 253_402_300_800_000 {
        return Err(INVALID.into());
    }
    let seconds: libc::time_t = (ms / 1000).try_into().map_err(|_| INVALID)?;
    let mut parts = MaybeUninit::<libc::tm>::uninit();
    // Both pointers reference caller-owned storage for this call. gmtime_r
    // initializes the entire output on success without retaining either.
    if unsafe { libc::gmtime_r(&seconds, parts.as_mut_ptr()) }.is_null() {
        return Err(INVALID.into());
    }
    // The successful call above initialized our tm, which owns no resources.
    let t = unsafe { parts.assume_init() };
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        t.tm_year + 1900,
        t.tm_mon + 1,
        t.tm_mday,
        t.tm_hour,
        t.tm_min,
        t.tm_sec,
        ms % 1000
    ))
}

fn task(view: &TraceView) -> Result<Value> {
    let Some(Event::Started {
        created_unix_ms, ..
    }) = view.events.first().map(|event| &event.detail)
    else {
        return Err("missing start record".into());
    };
    let latest = view.events.last().expect("nonempty trace").elapsed_ms;
    Ok(
        json!({"taskId":view.trace_id,"status":"working","statusMessage":"Memory check running",
        "createdAt":utc(*created_unix_ms)?,"lastUpdatedAt":utc(created_unix_ms.saturating_add(latest))?,
        "ttlMs":null,"pollIntervalMs":1000}),
    )
}

pub(super) fn create(store: &Store, id: &str) -> Result<Value> {
    let mut result = task(&trace::load(store, id)?)?;
    result["resultType"] = json!("task");
    Ok(stamp(result))
}

fn failed(result: &mut Value) {
    result["status"] = json!("failed");
    result["statusMessage"] = json!("Execution or saved evidence unavailable");
    result["error"] = json!({"code":-32603,"message":"Execution or saved evidence unavailable"});
}

fn status(store: &Store, view: &TraceView) -> Result<Value> {
    let mut result = task(view)?;
    let cancelled = |result: &mut Value| {
        result["status"] = json!("cancelled");
        result["statusMessage"] = json!("Execution cancelled");
    };
    let complete = |result: &mut Value, value: Result<Value>| {
        result["status"] = json!("completed");
        result["statusMessage"] = json!("Tool call ended. Inspect the returned result.");
        result["result"] = stamp(tool_result(value, Some(&view.trace_id)));
    };
    match view.state {
        "unfinished" => {
            if !RunLock::is_live(store, &view.trace_id).map_err(|_| "could not inspect task")? {
                // Re-read after observing the lock released. The final trace
                // record may have arrived between the first read and probe.
                let latest = trace::load(store, &view.trace_id)?;
                if latest.state != "unfinished" {
                    return status(store, &latest);
                }
                failed(&mut result);
            }
        }
        "cancelled" => cancelled(&mut result),
        "failed" => complete(&mut result, Err("execution failed".into())),
        "report_saved" => match store.load(&view.trace_id) {
            Ok(report) if report.execution == Execution::Cancelled => cancelled(&mut result),
            Ok(report) => complete(&mut result, views::summary(&report)),
            Err(_) => failed(&mut result),
        },
        _ => failed(&mut result),
    }
    Ok(result)
}

pub(super) fn handle(
    output: &Output,
    id: &Value,
    method: &str,
    params: &Value,
    store: &Store,
    active: Option<&Active>,
) -> Result<()> {
    let Some(task_id) = params.get("taskId").and_then(Value::as_str) else {
        return error(output, id, -32602, "taskId is required");
    };
    let Ok(view) = trace::load(store, task_id) else {
        return error(output, id, -32602, "Unknown or unreadable task");
    };
    match method {
        "tasks/get" => match status(store, &view) {
            Ok(result) => success(output, id, result),
            Err(_) => error(output, id, -32603, "Task status unavailable"),
        },
        "tasks/cancel" => {
            if let Some(active) = active.filter(|work| {
                work.task && work.trace_id.get().is_some_and(|trace| trace == task_id)
            }) {
                active.cancel.store(true, Ordering::Release);
                success(output, id, json!({}))
            } else {
                error(
                    output,
                    id,
                    -32602,
                    "This process does not own an active task with this ID",
                )
            }
        }
        // No input requests are made. Ignore non-outstanding inputs.
        "tasks/update" => success(output, id, json!({})),
        _ => error(output, id, -32601, "method not found"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn format_rfc3339_utc() {
        assert_eq!(utc(0).unwrap(), "1970-01-01T00:00:00.000Z");
        assert_eq!(utc(951782400123).unwrap(), "2000-02-29T00:00:00.123Z");
        assert_eq!(utc(253402300799999).unwrap(), "9999-12-31T23:59:59.999Z");
        assert!(utc(u64::MAX).is_err());
    }
}

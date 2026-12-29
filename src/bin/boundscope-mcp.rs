use boundscope::{config::Catalog, engine::Engine, mcp};
use clap::Parser;
use std::{
    path::PathBuf,
    sync::{Arc, atomic::AtomicBool},
};

#[derive(Parser)]
#[command(version, about = "Boundscope MCP server over standard input/output")]
struct Args {
    #[arg(long)]
    config: PathBuf,
    #[arg(long)]
    store: PathBuf,
}

// The standalone Linux host adopts orphans, including helpers that exit
// after their original group was reaped. Only the dispatcher can start a
// new execution. Library users may own other children and do not opt in.
fn collect_helpers() {
    #[cfg(target_os = "linux")]
    for _ in 0..64 {
        // SAFETY: there is no execution thread or other child owner in
        // this binary while idle. WNOHANG never waits for a live child.
        // A null status discards the exit code of an adopted helper.
        if unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) } <= 0 {
            break;
        }
    }
}

fn main() {
    let args = Args::parse();
    let shutdown = Arc::new(AtomicBool::new(false));
    let result = (|| {
        boundscope::process::install_supervisor(shutdown.clone())?;
        Catalog::load(&args.config)?;
        mcp::serve_with_idle(
            Engine::new(args.config, args.store)?,
            shutdown,
            collect_helpers,
        )
    })();
    if let Err(error) = result {
        eprintln!("boundscope-mcp: {error}");
        std::process::exit(2);
    }
}

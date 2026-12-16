//! Entry point for the open-source `sentrytower-scanner` binary.

#![forbid(unsafe_code)]

#[cfg(not(any(target_env = "msvc", target_arch = "wasm32")))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use clap::Parser;
use sentrytower_scanner::cli::{Cli, dispatch};

fn main() {
    let cli = Cli::parse();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let code = runtime.block_on(dispatch(cli));
    std::process::exit(code);
}

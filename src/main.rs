//! Entry point for `scruple-electrum`.
//!
//! Owned by the `server` builder.

use clap::Parser;
use scruple_electrum::config::Config;

#[tokio::main]
async fn main() {
    let config = Config::parse();
    if let Err(err) = config.validate() {
        eprintln!("invalid configuration: {err}");
        std::process::exit(2);
    }
    eprintln!(
        "scruple-electrum scaffold ready (network={:?}, listen={}, node_rpc={})",
        config.network,
        config.listen,
        config.effective_node_rpc()
    );
}

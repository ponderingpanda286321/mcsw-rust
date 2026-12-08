//! Run the unmodified Classic wire relay.

use std::error::Error;

use clap::Parser;

use maplestory_classic::relay::serve;

#[derive(Debug, Parser)]
struct Args {
    #[arg(long, default_value_t = 8610)]
    listen_port: u16,
    #[arg(long)]
    server_host: Option<String>,
    #[arg(long)]
    server_port: Option<u16>,
    #[arg(long)]
    source_port: Option<u16>,
    #[arg(long)]
    quiet: bool,
}

fn main() -> Result<(), Box<dyn Error>> {
    let args = Args::parse();
    println!(
        "relay 127.0.0.1:{} -> {:?}:{:?}",
        args.listen_port, args.server_host, args.server_port
    );
    let _ = args.quiet;
    serve(
        args.listen_port,
        args.server_host,
        args.server_port,
        None,
        None,
        args.source_port,
    )?;
    Ok(())
}

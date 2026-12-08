//! Run the Classic wire relay with the FMA/godmode hook.

use std::error::Error;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use clap::Parser;

use maplestory_classic::fma::{FmaHook, MobTable};
use maplestory_classic::logger::PacketLogger;
use maplestory_classic::mob_vac::DEFAULT_GLIDE_PX_PER_SEC;
use maplestory_classic::relay::{Hook, Logger, serve};

#[derive(Debug, Parser)]
struct Args {
    #[arg(long, default_value_t = 8610)]
    listen_port: u16,
    #[arg(long)]
    server_host: Option<String>,
    #[arg(long)]
    server_port: Option<u16>,
    #[arg(long)]
    no_drop_alive: bool,
    #[arg(long)]
    no_clone: bool,
    #[arg(long)]
    dump_all: bool,
    #[arg(long, default_value_t = 3.0)]
    pause_seconds: f64,
    #[arg(long, default_value_t = 255)]
    cap: usize,
    #[arg(long)]
    no_panic_drop_attacks: bool,
    #[arg(long)]
    source_port: Option<u16>,
    #[arg(long)]
    quiet: bool,
    #[arg(long)]
    hp_to_max: bool,
    #[arg(long)]
    godmode: bool,
    #[arg(long)]
    godmode_hp: bool,
    #[arg(long)]
    mob_park: bool,
    #[arg(long, default_value_t = DEFAULT_GLIDE_PX_PER_SEC)]
    mob_park_speed: f64,
    #[arg(long)]
    mob_park_y: bool,
    #[arg(long)]
    mob_park_fh: bool,
    #[arg(long)]
    mob_park_dry_run: bool,
    #[arg(long)]
    mob_park_same_foothold: bool,
    #[arg(long, default_value_t = u64::MAX)]
    mob_park_limit: u64,
    #[arg(long)]
    attack_server_positions: bool,
    #[arg(long)]
    control_file: Option<PathBuf>,
}

fn main() -> Result<(), Box<dyn Error>> {
    let args = Args::parse();
    let hook = FmaHook::new(
        MobTable::new(),
        !args.no_drop_alive,
        args.cap,
        args.pause_seconds,
        !args.no_panic_drop_attacks,
        !args.no_clone,
    )
    .with_hp_to_max(args.hp_to_max)
    .with_godmode(args.godmode)
    .with_godmode_hp(args.godmode_hp)
    .with_mob_park(
        args.mob_park,
        args.mob_park_speed,
        args.mob_park_y,
        args.mob_park_y || args.mob_park_fh,
    )
    .with_mob_park_dry_run(args.mob_park_dry_run)
    .with_mob_park_same_foothold(args.mob_park_same_foothold)
    .with_mob_park_limit(args.mob_park_limit)
    .with_attack_server_positions(args.attack_server_positions)
    .with_control_file(args.control_file.clone());
    let hook: Arc<Mutex<dyn Hook>> = Arc::new(Mutex::new(hook));
    let logger: Option<Arc<Mutex<dyn Logger>>> = if args.quiet {
        None
    } else {
        Some(Arc::new(Mutex::new(PacketLogger::new(
            args.dump_all,
            args.pause_seconds,
            !args.no_panic_drop_attacks,
        ))))
    };

    println!(
        "relay 127.0.0.1:{} -> {:?}:{:?} mob_park={} dry_run={} speed={} limit={} control_file={:?}",
        args.listen_port,
        args.server_host,
        args.server_port,
        args.mob_park,
        args.mob_park_dry_run,
        args.mob_park_speed,
        args.mob_park_limit,
        args.control_file
    );
    serve(
        args.listen_port,
        args.server_host,
        args.server_port,
        Some(hook),
        logger,
        args.source_port,
    )?;
    Ok(())
}

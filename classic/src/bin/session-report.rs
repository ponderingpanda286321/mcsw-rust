//! Summarize one MapleStory Classic channel capture into `SESSION_LOG.md`.

use std::error::Error;
use std::fs;
use std::path::Path;

use clap::Parser;

use maplestory_classic::fma::ON_ALIVE_REQ_OPCODE;
use maplestory_classic::packet::{Cipher, Direction, PacketStream, iv_bytes};
use maplestory_classic::session_report::{
    ReportInputs, attack_stats, build_report, capinfos_metadata, channel_stream_ids, file_sha256,
    find_greeting, fmt_int, mob_stats, read_payloads, reassemble_with_gaps, relay_status,
    split_stream_rows,
};

#[derive(Debug, Parser)]
struct Args {
    #[arg(long, default_value = "captures/gameplay_payloads.tsv")]
    payloads: String,
    #[arg(long, default_value = "captures/classic_gameplay.pcap")]
    pcap: String,
    #[arg(long, default_value_t = 4)]
    stream: u32,
    #[arg(long, default_value = "SESSION_LOG.md")]
    out: String,
}

fn main() -> Result<(), Box<dyn Error>> {
    let args = Args::parse();
    let payloads_path = Path::new(&args.payloads);
    let pcap_path = Path::new(&args.pcap);
    let out_path = Path::new(&args.out);

    let rows = read_payloads(payloads_path)?;
    let (greeting_row, greeting) = find_greeting(&rows, args.stream)?;
    if !greeting.channel {
        return Err(format!("stream {}: greeting is not a channel greeting", args.stream).into());
    }

    let channel_stream_ids = channel_stream_ids(&rows, greeting_row.sport);
    let (c2s_rows, s2c_rows) = split_stream_rows(&rows, args.stream, greeting_row.sport);
    let c2s_reassembly = reassemble_with_gaps(&c2s_rows, None);
    let s2c_reassembly = reassemble_with_gaps(&s2c_rows, Some(greeting_row.frame));
    let c2s_bytes = c2s_reassembly.bytes.len();
    let s2c_bytes = s2c_reassembly.bytes.len();

    let mut c2s_stream =
        PacketStream::new(Direction::ClientToServer, iv_bytes(greeting.j), Cipher::Aes);
    let mut s2c_stream = PacketStream::new(
        Direction::ServerToClient,
        iv_bytes(greeting.k),
        Cipher::ByteSub,
    );
    let c2s_packets = c2s_stream.feed(&c2s_reassembly.bytes);
    let s2c_packets = s2c_stream.feed(&s2c_reassembly.bytes);

    let mob = mob_stats(&s2c_packets);
    let attack = attack_stats(&c2s_packets);
    let on_alive_req_count = c2s_packets
        .iter()
        .filter(|packet| packet.opcode() == ON_ALIVE_REQ_OPCODE)
        .count() as u64;
    let metadata = capinfos_metadata(pcap_path);
    let relay = relay_status();
    let tsv_sha256 = file_sha256(payloads_path);
    let pcap_sha256 = file_sha256(pcap_path);

    let report = build_report(ReportInputs {
        payloads: payloads_path,
        pcap: pcap_path,
        tsv_sha256,
        pcap_sha256,
        stream: args.stream,
        channel_stream_ids: &channel_stream_ids,
        greeting_row: &greeting_row,
        greeting: &greeting,
        c2s_rows: &c2s_rows,
        s2c_rows: &s2c_rows,
        c2s_bytes,
        s2c_bytes,
        c2s_gap_count: c2s_reassembly.gap_count,
        c2s_gap_bytes: c2s_reassembly.gap_bytes,
        c2s_gap_ranges: &c2s_reassembly.gap_ranges,
        s2c_gap_count: s2c_reassembly.gap_count,
        s2c_gap_bytes: s2c_reassembly.gap_bytes,
        s2c_gap_ranges: &s2c_reassembly.gap_ranges,
        c2s_packets: &c2s_packets,
        s2c_packets: &s2c_packets,
        c2s_remainder: c2s_stream.buf.len(),
        s2c_remainder: s2c_stream.buf.len(),
        mob: &mob,
        attack: &attack,
        on_alive_req_count,
        metadata: &metadata,
        relay: &relay,
    });
    fs::write(out_path, format!("{report}\n"))?;

    println!(
        "stream {}: greeting frame {}, channel={}, J={}, K={}",
        args.stream, greeting_row.frame, greeting.channel, greeting.j, greeting.k
    );
    println!(
        "c2s: {} segments -> {} bytes -> {} packets (remainder {})",
        fmt_int(c2s_rows.len() as u64),
        fmt_int(c2s_bytes as u64),
        fmt_int(c2s_packets.len() as u64),
        c2s_stream.buf.len()
    );
    println!(
        "s2c: {} segments -> {} bytes -> {} packets (remainder {})",
        fmt_int(s2c_rows.len() as u64),
        fmt_int(s2c_bytes as u64),
        fmt_int(s2c_packets.len() as u64),
        s2c_stream.buf.len()
    );
    println!(
        "mob: spawn {} ({} unique ids), leave {}, hp0 {}, player-spawn {}, max live {}, final live {}",
        fmt_int(mob.spawn_events),
        fmt_int(mob.unique_spawn_ids),
        fmt_int(mob.leave_events),
        fmt_int(mob.hp_zero_events),
        fmt_int(mob.player_spawns),
        fmt_int(mob.max_live),
        fmt_int(mob.final_live)
    );
    println!(
        "attack: {} packets, {} failures, {} target blocks, {} empty, max targets {}",
        fmt_int(attack.attack_count),
        fmt_int(attack.parse_failures),
        fmt_int(attack.target_blocks),
        fmt_int(attack.empty_attacks),
        fmt_int(attack.max_targets)
    );
    println!("on-alive-req: {}", fmt_int(on_alive_req_count));
    println!("wrote {}", out_path.display());
    Ok(())
}

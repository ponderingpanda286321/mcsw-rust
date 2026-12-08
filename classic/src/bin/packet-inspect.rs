//! Print decrypted packet samples from a channel capture.

use std::error::Error;
use std::path::Path;

use clap::Parser;

use maplestory_classic::packet::{Cipher, Direction, PacketStream, iv_bytes};
use maplestory_classic::session_report::{
    PayloadRow, SERVER_PORT, find_greeting, read_payloads, reassemble,
};

#[derive(Debug, Parser)]
struct Args {
    #[arg(long, default_value = "captures/gameplay_payloads.tsv")]
    payloads: String,
    #[arg(long, default_value_t = 4)]
    stream: u32,
    #[arg(long, default_value = "c2s")]
    direction: String,
    #[arg(long)]
    opcode: Option<String>,
    #[arg(long, default_value_t = 8)]
    limit: usize,
}

fn select_rows(
    rows: &[PayloadRow],
    stream: u32,
    direction: &str,
) -> Result<(Vec<PayloadRow>, Direction, Cipher), String> {
    match direction {
        "c2s" => Ok((
            rows.iter()
                .filter(|row| row.stream == stream && row.dport == SERVER_PORT)
                .cloned()
                .collect(),
            Direction::ClientToServer,
            Cipher::Aes,
        )),
        "s2c" => Ok((
            rows.iter()
                .filter(|row| row.stream == stream && row.sport == SERVER_PORT)
                .cloned()
                .collect(),
            Direction::ServerToClient,
            Cipher::ByteSub,
        )),
        other => Err(format!("direction must be c2s or s2c, got {other}")),
    }
}

fn parse_opcode(raw: &str) -> Result<u16, String> {
    let text = raw.trim_start_matches("0x");
    u16::from_str_radix(text, 16).map_err(|error| format!("invalid opcode {raw}: {error}"))
}

fn main() -> Result<(), Box<dyn Error>> {
    let args = Args::parse();
    let rows = read_payloads(Path::new(&args.payloads))?;
    let (greeting_row, greeting) = find_greeting(&rows, args.stream)?;
    let (selected, direction, cipher) = select_rows(&rows, args.stream, &args.direction)?;
    let skip_frame = match direction {
        Direction::ClientToServer => None,
        Direction::ServerToClient => Some(greeting_row.frame),
    };
    let (bytes, _) = reassemble(&selected, skip_frame);
    let iv = match direction {
        Direction::ClientToServer => iv_bytes(greeting.j),
        Direction::ServerToClient => iv_bytes(greeting.k),
    };
    let mut stream = PacketStream::new(direction, iv, cipher);
    let packets = stream.feed(&bytes);
    let filter = args.opcode.as_deref().map(parse_opcode).transpose()?;
    let mut printed = 0usize;
    for packet in packets {
        if filter.is_some_and(|opcode| packet.opcode() != opcode) {
            continue;
        }
        println!(
            "{} op={:#06x} len={} body={}",
            packet.direction.as_str(),
            packet.opcode(),
            packet.header.payload_len,
            hex::encode(&packet.plaintext[2..])
        );
        printed += 1;
        if printed >= args.limit {
            break;
        }
    }
    println!("printed {printed} packet(s)");
    Ok(())
}

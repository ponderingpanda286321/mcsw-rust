use std::path::Path;

use maplestory_classic::mob_vac::{
    parse_mob_broadcast, parse_mob_controller, parse_mob_controller_release, parse_mob_ctrl_ack,
};
use maplestory_classic::packet::{Cipher, Direction, PacketStream, iv_bytes};
use maplestory_classic::session_report::{
    find_greeting, read_payloads, reassemble_with_gaps, split_stream_rows,
};

fn main() {
    let rows = read_payloads(Path::new("captures/gameplay_payloads.tsv")).expect("payloads");
    let stream = 4u32;
    let (greeting_row, greeting) = find_greeting(&rows, stream).expect("greeting");
    let (c2s_rows, s2c_rows) = split_stream_rows(&rows, stream, greeting_row.sport);
    let c2s = reassemble_with_gaps(&c2s_rows, None);
    let s2c = reassemble_with_gaps(&s2c_rows, Some(greeting_row.frame));
    let mut c2s_stream =
        PacketStream::new(Direction::ClientToServer, iv_bytes(greeting.j), Cipher::Aes);
    let mut s2c_stream = PacketStream::new(
        Direction::ServerToClient,
        iv_bytes(greeting.k),
        Cipher::ByteSub,
    );
    let _c2s_packets = c2s_stream.feed(&c2s.bytes);
    let s2c_packets = s2c_stream.feed(&s2c.bytes);

    println!(
        "greeting frame={} channel={} j={} k={}",
        greeting_row.frame, greeting.channel, greeting.j, greeting.k
    );
    let mut shown = 0usize;
    for packet in &s2c_packets {
        let len = packet.header.payload_len;
        let op = packet.opcode();
        let body = &packet.plaintext[2..];
        if op == 0x027f || len == 87 || len == 313 || len == 137 || len == 155 {
            let controller = parse_mob_controller(body);
            let release = parse_mob_controller_release(body);
            let ack = parse_mob_ctrl_ack(body);
            let broadcast = parse_mob_broadcast(body);
            println!(
                "s2c op={:#06x} len={} body={} controller={controller:?} release={release:?} ack={ack:?} broadcast={broadcast:?}",
                op,
                len,
                hex::encode(body)
            );
            shown += 1;
            if shown >= 80 {
                break;
            }
        }
    }
    println!("shown={shown}");
}

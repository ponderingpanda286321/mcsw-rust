//! Offline checks for Classic greeting parsing and channel packet decryption.

use maplestory_classic::packet::{Cipher, Direction, PacketStream, iv_bytes, parse_greeting};

const LIVE_CHANNEL_GREETING_HEX: &str = "1300010001000000010030959340f85314d21f0104";
const LIVE_CHANNEL_J: u32 = 0xF8409395;
const LIVE_CHANNEL_K: u32 = 0x1FD21453;

const CLIENT_PAYLOAD_HEX: &str = concat!(
    "9ff8b0f8be12385131e19fef85ed3df697604f0025f8f1dfd291cd932b43050b70",
    "f47f64ca642850a5a3a95a2e7c2a1e1a5032"
);

const SERVER_PAYLOAD_HEX: &str = concat!(
    "2ce065e18c5365535353545353536a535353e9535353565394bfbf55535353d855",
    "535353535353565394bfbf56535353dd55535353535353565394bfbf575353539f",
    "53535354535353565394bfbf585353531953535362535353565394bfbf595353531a",
    "5353539b535353565394bfbf5a535353b954535353535353565394bfbf5c535353f7",
    "53535354535353565394bfbf5d5353536c53535357535353565394bfbf5e53535382",
    "54535355535353565394bfbf5f5353538454535357535353565394bfbf6053535314",
    "555353555353536153a3c5c2bdb8b6c7cf96b8c1c7b8c5615353530c555353675353",
    "53565394bfbf625353530d55535353535353565394bfbf635353530a7a5353b75353",
    "535c5394bfbfa6b8c5c9b8c564535353c153535353535353565394bfbf655353530b",
    "7a53537f545353565394bfbf665353530c7a5353235a5353565394bfbf54106212d9",
    "9fa19f9f9fa39f9f9fe1a49f9f91a0060c00"
);

fn hex_bytes(value: &str) -> Vec<u8> {
    hex::decode(value).expect("test hex")
}

fn build_greeting(body: &[u8]) -> Vec<u8> {
    let mut out = (body.len() as u16).to_le_bytes().to_vec();
    out.extend_from_slice(body);
    out
}

#[test]
fn live_channel_greeting() {
    let greeting = parse_greeting(&hex_bytes(LIVE_CHANNEL_GREETING_HEX)).expect("greeting");
    assert!(greeting.channel);
    assert_eq!(greeting.body.len(), 19);
    assert_eq!(greeting.j, LIVE_CHANNEL_J);
    assert_eq!(greeting.k, LIVE_CHANNEL_K);
}

#[test]
fn synthetic_20_byte_channel_greeting() {
    let mut body = vec![0u8; 20];
    body[8..12].copy_from_slice(&0x11223344u32.to_le_bytes());
    body[12..16].copy_from_slice(&0x55667788u32.to_le_bytes());
    let greeting = parse_greeting(&build_greeting(&body)).expect("greeting");
    assert!(greeting.channel);
    assert_eq!(greeting.j, 0x11223344);
    assert_eq!(greeting.k, 0x55667788);
}

#[test]
fn synthetic_login_greeting() {
    let mut body = vec![0u8; 52];
    body[28..32].copy_from_slice(&0x11223344u32.to_le_bytes());
    body[32..36].copy_from_slice(&0x55667788u32.to_le_bytes());
    let greeting = parse_greeting(&build_greeting(&body)).expect("greeting");
    assert!(!greeting.channel);
    assert_eq!(greeting.j, 0x11223344);
    assert_eq!(greeting.k, 0x55667788);
}

#[test]
fn client_packet() {
    let greeting = parse_greeting(&hex_bytes(LIVE_CHANNEL_GREETING_HEX)).expect("greeting");
    let mut stream =
        PacketStream::new(Direction::ClientToServer, iv_bytes(greeting.j), Cipher::Aes);
    let packets = stream.feed(&hex_bytes(CLIENT_PAYLOAD_HEX));
    assert_eq!(packets.len(), 1);
    assert!(packets[0].header.valid());
    assert_eq!(packets[0].header.payload_len, 47);
    assert_eq!(packets[0].opcode(), 0x0070);
}

#[test]
fn server_packet() {
    let greeting = parse_greeting(&hex_bytes(LIVE_CHANNEL_GREETING_HEX)).expect("greeting");
    let mut stream = PacketStream::new(
        Direction::ServerToClient,
        iv_bytes(greeting.k),
        Cipher::ByteSub,
    );
    let packets = stream.feed(&hex_bytes(SERVER_PAYLOAD_HEX));
    assert_eq!(packets.len(), 1);
    assert!(packets[0].header.valid());
    assert_eq!(packets[0].header.payload_len, 329);
    assert_eq!(packets[0].opcode(), 0x0039);
}

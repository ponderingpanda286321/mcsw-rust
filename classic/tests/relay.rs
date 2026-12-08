//! Loopback tests for the Classic wire relay channel path.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use maplestory_classic::packet::{
    Cipher, Direction, Packet, PacketStream, encode_packet, iv_bytes, parse_greeting,
};
use maplestory_classic::relay::{Hook, HookOutput, Logger, read_greeting, relay_connection};

const GREETING_HEX: &str = "1300010001000000010030959340f85314d21f0104";
const CLIENT_PLAINTEXT: &[u8] = b"\x42\x59relay-client";
const SERVER_PLAINTEXT: &[u8] = b"\x3c\x04relay-server";

struct DoubleHook {
    second: Vec<u8>,
}

impl Hook for DoubleHook {
    fn reset(&mut self) {}

    fn apply(&mut self, packet: &Packet) -> Option<HookOutput> {
        if packet.direction == Direction::ClientToServer {
            Some(HookOutput {
                to_server: vec![packet.plaintext.clone(), self.second.clone()],
                to_client: Vec::new(),
            })
        } else {
            Some(HookOutput {
                to_server: Vec::new(),
                to_client: vec![packet.plaintext.clone()],
            })
        }
    }
}

struct SilentLogger;

impl Logger for SilentLogger {
    fn log(&mut self, _packet: &Packet, _outgoing: &Option<HookOutput>) {}
}

fn hex_bytes(value: &str) -> Vec<u8> {
    hex::decode(value).expect("test hex")
}

#[test]
fn channel_greeting_and_bidirectional_forwarding() {
    let greeting = hex_bytes(GREETING_HEX);
    let parsed = parse_greeting(&greeting).expect("greeting");
    assert!(parsed.channel);

    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).expect("bind");
    let port = listener.local_addr().expect("local addr").port();
    let server_packet = encode_packet(
        SERVER_PLAINTEXT,
        &iv_bytes(parsed.k),
        Direction::ServerToClient,
        Cipher::ByteSub,
    );
    let (tx, rx) = mpsc::channel();

    let greeting_for_server = greeting.clone();
    let server_thread = thread::spawn(move || {
        let (mut conn, _) = listener.accept().expect("accept");
        conn.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        conn.write_all(&greeting_for_server).expect("greeting");
        conn.write_all(&server_packet).expect("server packet");
        let mut stream =
            PacketStream::new(Direction::ClientToServer, iv_bytes(parsed.j), Cipher::Aes);
        let mut upstream = Vec::new();
        loop {
            let mut chunk = [0u8; 4096];
            let n = conn.read(&mut chunk).expect("read");
            if n == 0 {
                break;
            }
            for packet in stream.feed(&chunk[..n]) {
                upstream.push(packet.plaintext.clone());
            }
            if !upstream.is_empty() {
                break;
            }
        }
        tx.send(upstream).expect("send upstream");
    });

    let relay_listener =
        TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).expect("relay bind");
    let relay_addr = relay_listener.local_addr().expect("relay addr");
    let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let relay_thread = thread::spawn(move || {
        let (client, _) = relay_listener.accept().expect("relay accept");
        relay_connection(client, server_addr, None, None, None).expect("relay");
    });

    let mut game = TcpStream::connect(relay_addr).expect("connect relay");
    game.set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    assert_eq!(read_greeting(&mut game).expect("greeting"), greeting);

    let mut server_stream = PacketStream::new(
        Direction::ServerToClient,
        iv_bytes(parsed.k),
        Cipher::ByteSub,
    );
    let mut server_packets = Vec::new();
    while server_packets.is_empty() {
        let mut chunk = [0u8; 4096];
        let n = game.read(&mut chunk).expect("read server");
        assert!(n > 0, "relay closed before forwarding server packet");
        server_packets = server_stream.feed(&chunk[..n]);
    }
    assert_eq!(server_packets.len(), 1);
    assert_eq!(server_packets[0].plaintext, SERVER_PLAINTEXT);

    let client_packet = encode_packet(
        CLIENT_PLAINTEXT,
        &iv_bytes(parsed.j),
        Direction::ClientToServer,
        Cipher::Aes,
    );
    game.write_all(&client_packet).expect("client packet");
    let upstream = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("upstream result");
    assert_eq!(upstream, vec![CLIENT_PLAINTEXT.to_vec()]);

    drop(game);
    relay_thread.join().expect("relay thread");
    server_thread.join().expect("server thread");
}

#[test]
fn hook_list_forwards_multiple_packets() {
    let greeting = hex_bytes(GREETING_HEX);
    let parsed = parse_greeting(&greeting).expect("greeting");

    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).expect("bind");
    let port = listener.local_addr().expect("local addr").port();
    let second_plaintext = b"\x42\x59relay-client-2".to_vec();
    let (tx, rx) = mpsc::channel();

    let greeting_for_server = greeting.clone();
    let server_thread = thread::spawn(move || {
        let (mut conn, _) = listener.accept().expect("accept");
        conn.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        conn.write_all(&greeting_for_server).expect("greeting");
        let mut stream =
            PacketStream::new(Direction::ClientToServer, iv_bytes(parsed.j), Cipher::Aes);
        let mut upstream = Vec::new();
        while upstream.len() < 2 {
            let mut chunk = [0u8; 4096];
            let n = conn.read(&mut chunk).expect("read");
            if n == 0 {
                break;
            }
            for packet in stream.feed(&chunk[..n]) {
                upstream.push(packet.plaintext.clone());
            }
        }
        tx.send(upstream).expect("send upstream");
    });

    let relay_listener =
        TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).expect("relay bind");
    let relay_addr = relay_listener.local_addr().expect("relay addr");
    let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let hook: Arc<Mutex<dyn Hook>> = Arc::new(Mutex::new(DoubleHook {
        second: second_plaintext.clone(),
    }));
    let logger: Option<Arc<Mutex<dyn Logger>>> = Some(Arc::new(Mutex::new(SilentLogger)));
    let relay_thread = thread::spawn(move || {
        let (client, _) = relay_listener.accept().expect("relay accept");
        relay_connection(client, server_addr, Some(hook), logger, None).expect("relay");
    });

    let mut game = TcpStream::connect(relay_addr).expect("connect relay");
    game.set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    assert_eq!(read_greeting(&mut game).expect("greeting"), greeting);

    let client_packet = encode_packet(
        CLIENT_PLAINTEXT,
        &iv_bytes(parsed.j),
        Direction::ClientToServer,
        Cipher::Aes,
    );
    game.write_all(&client_packet).expect("client packet");
    let upstream = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("upstream result");
    assert_eq!(upstream, vec![CLIENT_PLAINTEXT.to_vec(), second_plaintext]);

    drop(game);
    relay_thread.join().expect("relay thread");
    server_thread.join().expect("server thread");
}

struct BroadcastHook {
    synthetic: Vec<u8>,
}

impl Hook for BroadcastHook {
    fn reset(&mut self) {}

    fn apply(&mut self, packet: &Packet) -> Option<HookOutput> {
        if packet.direction == Direction::ClientToServer {
            Some(HookOutput {
                to_server: vec![packet.plaintext.clone()],
                to_client: vec![self.synthetic.clone()],
            })
        } else {
            Some(HookOutput {
                to_server: Vec::new(),
                to_client: vec![packet.plaintext.clone()],
            })
        }
    }
}

#[test]
fn synthetic_broadcast_advances_s2c_iv_before_server_packet() {
    let greeting = hex_bytes(GREETING_HEX);
    let parsed = parse_greeting(&greeting).expect("greeting");
    let synthetic = b"\xd7\x03synthetic-broadcast".to_vec();
    let second_server_plaintext = b"\x3c\x04relay-server-after-synthetic".to_vec();

    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).expect("bind");
    let port = listener.local_addr().expect("local addr").port();
    let (tx, rx) = mpsc::channel();

    let greeting_for_server = greeting.clone();
    let server_plaintext_for_thread = second_server_plaintext.clone();
    let server_thread = thread::spawn(move || {
        let (mut conn, _) = listener.accept().expect("accept");
        conn.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        conn.write_all(&greeting_for_server).expect("greeting");
        let mut stream =
            PacketStream::new(Direction::ClientToServer, iv_bytes(parsed.j), Cipher::Aes);
        let mut upstream = Vec::new();
        while upstream.is_empty() {
            let mut chunk = [0u8; 4096];
            let n = conn.read(&mut chunk).expect("read");
            if n == 0 {
                break;
            }
            for packet in stream.feed(&chunk[..n]) {
                upstream.push(packet.plaintext.clone());
            }
        }
        tx.send(upstream).expect("send upstream");
        // The server's own s2c chain starts at the greeting IV. The relay
        // advances its outbound chain once for the synthetic broadcast, so the
        // client decodes this server packet at the next IV.
        let server_packet = encode_packet(
            &server_plaintext_for_thread,
            &iv_bytes(parsed.k),
            Direction::ServerToClient,
            Cipher::ByteSub,
        );
        conn.write_all(&server_packet).expect("server packet");
    });

    let relay_listener =
        TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).expect("relay bind");
    let relay_addr = relay_listener.local_addr().expect("relay addr");
    let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let hook: Arc<Mutex<dyn Hook>> = Arc::new(Mutex::new(BroadcastHook {
        synthetic: synthetic.clone(),
    }));
    let relay_thread = thread::spawn(move || {
        let (client, _) = relay_listener.accept().expect("relay accept");
        relay_connection(client, server_addr, Some(hook), None, None).expect("relay");
    });

    let mut game = TcpStream::connect(relay_addr).expect("connect relay");
    game.set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    assert_eq!(read_greeting(&mut game).expect("greeting"), greeting);

    let client_packet = encode_packet(
        CLIENT_PLAINTEXT,
        &iv_bytes(parsed.j),
        Direction::ClientToServer,
        Cipher::Aes,
    );
    game.write_all(&client_packet).expect("client packet");

    let mut server_stream = PacketStream::new(
        Direction::ServerToClient,
        iv_bytes(parsed.k),
        Cipher::ByteSub,
    );
    let mut server_packets = Vec::new();
    while server_packets.len() < 2 {
        let mut chunk = [0u8; 4096];
        let n = game.read(&mut chunk).expect("read server");
        assert!(n > 0, "relay closed before forwarding both packets");
        server_packets.extend(server_stream.feed(&chunk[..n]));
    }
    assert_eq!(server_packets.len(), 2);
    assert_eq!(server_packets[0].plaintext, synthetic);
    assert_eq!(server_packets[1].plaintext, second_server_plaintext);
    assert!(server_packets[1].header.valid());

    let upstream = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("upstream result");
    assert_eq!(upstream, vec![CLIENT_PLAINTEXT.to_vec()]);

    drop(game);
    relay_thread.join().expect("relay thread");
    server_thread.join().expect("server thread");
}

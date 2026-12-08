//! Wire-level MapleStory Classic TCP relay.
//!
//! Client packets are decrypted with AES-256-OFB, passed through an optional
//! hook, re-encrypted with the client-to-server IV chain, and forwarded. Server
//! packets use AES on login connections and byte-add/sub on channel connections.
//! Each direction has its own IV chain; a dropped packet does not advance it.

use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::os::unix::io::AsRawFd;
use std::sync::{Arc, Mutex};
use std::thread;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::packet::{
    Cipher, Direction, Packet, PacketStream, encode_packet, iv_bytes, next_iv, parse_greeting, u16,
};

/// Packets a hook emits, split by destination. `to_server` is re-encrypted with
/// the client-to-server chain; `to_client` with the server-to-client chain.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HookOutput {
    pub to_server: Vec<Vec<u8>>,
    pub to_client: Vec<Vec<u8>>,
}

pub trait Hook: Send {
    fn reset(&mut self);
    fn apply(&mut self, packet: &Packet) -> Option<HookOutput>;
}

pub trait Logger: Send {
    fn log(&mut self, packet: &Packet, outgoing: &Option<HookOutput>);
}

pub const DIOCNATLOOK: libc::c_ulong =
    0xC0000000 | ((84 << 16) as libc::c_ulong) | ((0x44 << 8) as libc::c_ulong) | 23;
const AF_INET: u8 = 2;
const IPPROTO_TCP: u8 = 6;
const PF_OUT: u8 = 1;

pub fn recv_exact(stream: &mut TcpStream, n: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}

pub fn read_greeting(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let head = recv_exact(stream, 2)?;
    let length = u16(&head, 0) as usize;
    let mut greeting = head;
    greeting.extend_from_slice(&recv_exact(stream, length)?);
    Ok(greeting)
}

pub fn original_destination(client_addr: SocketAddr, local_addr: SocketAddr) -> Option<SocketAddr> {
    let (IpAddr::V4(client_ip), IpAddr::V4(local_ip)) = (client_addr.ip(), local_addr.ip()) else {
        return None;
    };
    let file = File::open("/dev/pf").ok()?;
    let mut buf = vec![0u8; 84];
    buf[0..4].copy_from_slice(&client_ip.octets());
    buf[16..20].copy_from_slice(&local_ip.octets());
    buf[64..66].copy_from_slice(&client_addr.port().to_be_bytes());
    buf[68..70].copy_from_slice(&local_addr.port().to_be_bytes());
    buf[80] = AF_INET;
    buf[81] = IPPROTO_TCP;
    buf[83] = PF_OUT;

    let result = unsafe { libc::ioctl(file.as_raw_fd(), DIOCNATLOOK, buf.as_mut_ptr()) };
    if result < 0 {
        buf[83] = 0;
        let retry = unsafe { libc::ioctl(file.as_raw_fd(), DIOCNATLOOK, buf.as_mut_ptr()) };
        if retry < 0 {
            return None;
        }
    }

    let ip = Ipv4Addr::new(buf[48], buf[49], buf[50], buf[51]);
    let port = u16::from_be_bytes([buf[76], buf[77]]);
    if ip.is_unspecified() || port == 0 {
        return None;
    }
    Some(SocketAddr::new(IpAddr::V4(ip), port))
}

pub fn relay_connection(
    mut client: TcpStream,
    server_addr: SocketAddr,
    hook: Option<Arc<Mutex<dyn Hook>>>,
    logger: Option<Arc<Mutex<dyn Logger>>>,
    source_port: Option<u16>,
) -> io::Result<()> {
    let started = std::time::Instant::now();
    let client_peer = client
        .peer_addr()
        .map(|addr| addr.to_string())
        .unwrap_or_else(|_| "?".to_string());
    println!("relay session start {client_peer} -> {server_addr} source_port={source_port:?}");

    let mut server = match source_port {
        None => TcpStream::connect(server_addr)?,
        Some(port) => {
            let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
            socket.bind(&SockAddr::from(SocketAddr::from((
                Ipv4Addr::UNSPECIFIED,
                port,
            ))))?;
            socket.connect(&SockAddr::from(server_addr))?;
            socket.into()
        }
    };

    let greeting = match read_greeting(&mut server) {
        Ok(greeting) => greeting,
        Err(error) => {
            println!(
                "relay upstream {server_addr} closed before greeting after {:.1}s: {error}",
                started.elapsed().as_secs_f64()
            );
            return Ok(());
        }
    };
    let Some(parsed) = parse_greeting(&greeting) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unparseable greeting: {}", hex::encode(&greeting)),
        ));
    };

    if let Some(hook) = &hook {
        hook.lock().expect("hook mutex poisoned").reset();
    }
    client.write_all(&greeting)?;

    let s2c_cipher = if parsed.channel {
        Cipher::ByteSub
    } else {
        Cipher::Aes
    };
    let mut c2s_in = PacketStream::new(Direction::ClientToServer, iv_bytes(parsed.j), Cipher::Aes);
    let mut s2c_in = PacketStream::new(Direction::ServerToClient, iv_bytes(parsed.k), s2c_cipher);
    let mut c2s_out_iv = iv_bytes(parsed.j);
    let mut s2c_out_iv = iv_bytes(parsed.k);

    loop {
        let mut fds = [
            libc::pollfd {
                fd: client.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: server.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), 2, 500) };
        if ready < 0 {
            return Err(io::Error::last_os_error());
        }
        if ready == 0 {
            continue;
        }

        for (index, fd) in fds.iter().enumerate() {
            if fd.revents & libc::POLLIN == 0 {
                continue;
            }
            let mut chunk = [0u8; 65536];
            let label = if index == 0 { "client" } else { "upstream" };
            let n = if index == 0 {
                client.read(&mut chunk)
            } else {
                server.read(&mut chunk)
            };
            let n = match n {
                Ok(n) => n,
                Err(error) => {
                    println!(
                        "relay session {client_peer}->{server_addr}: {label} error after {:.1}s ({error})",
                        started.elapsed().as_secs_f64()
                    );
                    return Err(error);
                }
            };
            if n == 0 {
                println!(
                    "relay session {client_peer}->{server_addr}: {label} closed after {:.1}s",
                    started.elapsed().as_secs_f64()
                );
                return Ok(());
            }
            let packets = if index == 0 {
                c2s_in.feed(&chunk[..n])
            } else {
                s2c_in.feed(&chunk[..n])
            };
            for packet in packets {
                let outgoing = match &hook {
                    Some(hook) => hook.lock().expect("hook mutex poisoned").apply(&packet),
                    None => Some(HookOutput {
                        to_server: if packet.direction == Direction::ClientToServer {
                            vec![packet.plaintext.clone()]
                        } else {
                            Vec::new()
                        },
                        to_client: if packet.direction == Direction::ServerToClient {
                            vec![packet.plaintext.clone()]
                        } else {
                            Vec::new()
                        },
                    }),
                };
                if let Some(logger) = &logger {
                    logger
                        .lock()
                        .expect("logger mutex poisoned")
                        .log(&packet, &outgoing);
                }
                let Some(output) = outgoing else {
                    continue;
                };
                // Server-bound packets advance the c2s chain; client-bound
                // packets advance the independent s2c chain. Server packets are
                // written first so a synthetic broadcast never precedes them.
                for plaintext in output.to_server {
                    let encoded = encode_packet(
                        &plaintext,
                        &c2s_out_iv,
                        Direction::ClientToServer,
                        Cipher::Aes,
                    );
                    server.write_all(&encoded)?;
                    c2s_out_iv = next_iv(&c2s_out_iv);
                }
                for plaintext in output.to_client {
                    let encoded = encode_packet(
                        &plaintext,
                        &s2c_out_iv,
                        Direction::ServerToClient,
                        s2c_cipher,
                    );
                    client.write_all(&encoded)?;
                    s2c_out_iv = next_iv(&s2c_out_iv);
                }
            }
        }
    }
}

pub fn serve(
    listen_port: u16,
    server_host: Option<String>,
    server_port: Option<u16>,
    hook: Option<Arc<Mutex<dyn Hook>>>,
    logger: Option<Arc<Mutex<dyn Logger>>>,
    source_port: Option<u16>,
) -> io::Result<()> {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, listen_port)))?;
    let mut connection_id: u16 = 0;
    loop {
        let (client, addr) = listener.accept()?;
        let local_addr = client.local_addr()?;
        let dest = match original_destination(addr, local_addr) {
            Some(dest) => dest,
            None => {
                let fallback = match (server_host.as_ref(), server_port) {
                    (Some(host), Some(port)) => (host.as_str(), port)
                        .to_socket_addrs()
                        .ok()
                        .and_then(|mut iter| iter.next()),
                    _ => None,
                };
                let Some(fallback) = fallback else {
                    drop(client);
                    continue;
                };
                println!("relay pf lookup failed for {addr}->{local_addr}; fallback {fallback}");
                fallback
            }
        };
        if dest == SocketAddr::from((Ipv4Addr::LOCALHOST, listen_port)) {
            println!("relay skip self-connect {addr} -> {dest}");
            drop(client);
            continue;
        }
        println!("relay accepted {addr} -> original {dest}");
        let bound_port = source_port.map(|base| base.wrapping_add(connection_id));
        connection_id = connection_id.wrapping_add(1);
        let hook_clone = hook.clone();
        let logger_clone = logger.clone();
        thread::spawn(move || {
            if let Err(error) = relay_connection(client, dest, hook_clone, logger_clone, bound_port)
            {
                eprintln!("relay connection error: {error}");
            }
        });
    }
}

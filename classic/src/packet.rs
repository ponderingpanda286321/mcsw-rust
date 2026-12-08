//! MapleStory Classic packet transport primitives.
//!
//! Framing is `u16 a`, `u16 b`, payload with `payload_len = a ^ b`; lengths at
//! least `0xFF00` escape to an 8-byte header with a 32-bit length XORed with `a`.
//! Client payloads use AES-256-OFB; channel server payloads use byte subtraction.
//! The IV evolves once per packet with the stock MapleStory shuffle table.

use aes::Aes256;
use aes::cipher::{BlockEncrypt, KeyInit};
use generic_array::GenericArray;

pub const KEY: [u8; 32] = [
    0x0f, 0x00, 0x00, 0x00, 0x1b, 0x00, 0x00, 0x00, 0xc5, 0x00, 0x00, 0x00, 0x46, 0x00, 0x00, 0x00,
    0xf3, 0x00, 0x00, 0x00, 0xbe, 0x00, 0x00, 0x00, 0xff, 0x00, 0x00, 0x00, 0x75, 0x00, 0x00, 0x00,
];

pub const SHUFFLE: [u8; 256] = [
    0xEC, 0x3F, 0x77, 0xA4, 0x45, 0xD0, 0x71, 0xBF, 0xB7, 0x98, 0x20, 0xFC, 0x4B, 0xE9, 0xB3, 0xE1,
    0x5C, 0x22, 0xF7, 0x0C, 0x44, 0x1B, 0x81, 0xBD, 0x63, 0x8D, 0xD4, 0xC3, 0xF2, 0x10, 0x19, 0xE0,
    0xFB, 0xA1, 0x6E, 0x66, 0xEA, 0xAE, 0xD6, 0xCE, 0x06, 0x18, 0x4E, 0xEB, 0x78, 0x95, 0xDB, 0xBA,
    0xB6, 0x42, 0x7A, 0x2A, 0x83, 0x0B, 0x54, 0x67, 0x6D, 0xE8, 0x65, 0xE7, 0x2F, 0x07, 0xF3, 0xAA,
    0x27, 0x7B, 0x85, 0xB0, 0x26, 0xFD, 0x8B, 0xA9, 0xFA, 0xBE, 0xA8, 0xD7, 0xCB, 0xCC, 0x92, 0xDA,
    0xF9, 0x93, 0x60, 0x2D, 0xDD, 0xD2, 0xA2, 0x9B, 0x39, 0x5F, 0x82, 0x21, 0x4C, 0x69, 0xF8, 0x31,
    0x87, 0xEE, 0x8E, 0xAD, 0x8C, 0x6A, 0xBC, 0xB5, 0x6B, 0x59, 0x13, 0xF1, 0x04, 0x00, 0xF6, 0x5A,
    0x35, 0x79, 0x48, 0x8F, 0x15, 0xCD, 0x97, 0x57, 0x12, 0x3E, 0x37, 0xFF, 0x9D, 0x4F, 0x51, 0xF5,
    0xA3, 0x70, 0xBB, 0x14, 0x75, 0xC2, 0xB8, 0x72, 0xC0, 0xED, 0x7D, 0x68, 0xC9, 0x2E, 0x0D, 0x62,
    0x46, 0x17, 0x11, 0x4D, 0x6C, 0xC4, 0x7E, 0x53, 0xC1, 0x25, 0xC7, 0x9A, 0x1C, 0x88, 0x58, 0x2C,
    0x89, 0xDC, 0x02, 0x64, 0x40, 0x01, 0x5D, 0x38, 0xA5, 0xE2, 0xAF, 0x55, 0xD5, 0xEF, 0x1A, 0x7C,
    0xA7, 0x5B, 0xA6, 0x6F, 0x86, 0x9F, 0x73, 0xE6, 0x0A, 0xDE, 0x2B, 0x99, 0x4A, 0x47, 0x9C, 0xDF,
    0x09, 0x76, 0x9E, 0x30, 0x0E, 0xE4, 0xB2, 0x94, 0xA0, 0x3B, 0x34, 0x1D, 0x28, 0x0F, 0x36, 0xE3,
    0x23, 0xB4, 0x03, 0xD8, 0x90, 0xC8, 0x3C, 0xFE, 0x5E, 0x32, 0x24, 0x50, 0x1F, 0x3A, 0x43, 0x8A,
    0x96, 0x41, 0x74, 0xAC, 0x52, 0x33, 0xF0, 0xD9, 0x29, 0x80, 0xB1, 0x16, 0xD3, 0xAB, 0x91, 0xB9,
    0x84, 0x7F, 0x61, 0x1E, 0xCF, 0xC5, 0xD1, 0x56, 0x3D, 0xCA, 0xF4, 0x05, 0xC6, 0xE5, 0x08, 0x49,
];

pub const SEND_CONST: u16 = 0x00DF;
pub const RECV_CONST: u16 = 0xFFFE;
pub const EXTENDED_LEN: u16 = 0xFF00;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    ClientToServer,
    ServerToClient,
}

impl Direction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClientToServer => "c2s",
            Self::ServerToClient => "s2c",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cipher {
    Aes,
    ByteSub,
}

impl Cipher {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aes => "aes",
            Self::ByteSub => "byte_sub",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub a: u16,
    pub b: u16,
    pub payload_len: usize,
    pub header_len: usize,
    pub expected_a: u16,
}

impl Header {
    pub fn valid(self) -> bool {
        self.a == self.expected_a
    }
}

#[derive(Debug, Clone)]
pub struct Packet {
    pub direction: Direction,
    pub header: Header,
    pub iv: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub plaintext: Vec<u8>,
}

impl Packet {
    pub fn opcode(&self) -> u16 {
        if self.plaintext.len() >= 2 {
            u16(&self.plaintext, 0)
        } else {
            0
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Greeting {
    pub length: usize,
    pub body: Vec<u8>,
    pub channel: bool,
    pub j: u32,
    pub k: u32,
}

pub fn u16(data: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([data[off], data[off + 1]])
}

pub fn u32(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

pub fn u64(data: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        data[off],
        data[off + 1],
        data[off + 2],
        data[off + 3],
        data[off + 4],
        data[off + 5],
        data[off + 6],
        data[off + 7],
    ])
}

pub fn iv_hi(iv: &[u8]) -> u16 {
    iv[2] as u16 | ((iv[3] as u16) << 8)
}

pub fn next_iv(iv: &[u8]) -> Vec<u8> {
    let mut out: [u8; 4] = [0xF2, 0x53, 0x50, 0xC6];
    for (i, b) in iv.iter().take(4).enumerate() {
        let b = *b;
        let s = SHUFFLE[b as usize];
        out[0] = out[0].wrapping_add((SHUFFLE[out[1] as usize] as i16 - b as i16) as u8);
        out[1] = out[1].wrapping_sub(out[2] ^ s);
        out[2] ^= SHUFFLE[out[3] as usize].wrapping_add(b);
        out[3] = out[3].wrapping_sub(out[0].wrapping_sub(s));
        let val = (out[0] as u32)
            | ((out[1] as u32) << 8)
            | ((out[2] as u32) << 16)
            | ((out[3] as u32) << 24);
        let val2 = val.rotate_right(29);
        out = val2.to_le_bytes();
        let _ = i;
    }
    out.to_vec()
}

pub fn aes_ofb(data: &[u8], iv: &[u8]) -> Vec<u8> {
    let cipher = Aes256::new_from_slice(&KEY).expect("AES-256 key length");
    let mut state = [0u8; 16];
    for (i, byte) in state.iter_mut().enumerate() {
        *byte = iv[i % 4];
    }
    let mut out = data.to_vec();
    for chunk in out.chunks_mut(16) {
        let mut block = GenericArray::clone_from_slice(&state);
        cipher.encrypt_block(&mut block);
        for (i, byte) in chunk.iter_mut().enumerate() {
            *byte ^= block[i];
        }
        state.copy_from_slice(block.as_slice());
    }
    out
}

pub fn byte_sub_decrypt(data: &[u8], iv: &[u8]) -> Vec<u8> {
    data.iter().map(|b| b.wrapping_sub(iv[0])).collect()
}

pub fn byte_sub_encrypt(data: &[u8], iv: &[u8]) -> Vec<u8> {
    data.iter().map(|b| b.wrapping_add(iv[0])).collect()
}

pub fn decrypt_payload(ciphertext: &[u8], iv: &[u8], cipher: Cipher) -> Vec<u8> {
    match cipher {
        Cipher::Aes => aes_ofb(ciphertext, iv),
        Cipher::ByteSub => byte_sub_decrypt(ciphertext, iv),
    }
}

pub fn encrypt_payload(plaintext: &[u8], iv: &[u8], cipher: Cipher) -> Vec<u8> {
    match cipher {
        Cipher::Aes => aes_ofb(plaintext, iv),
        Cipher::ByteSub => byte_sub_encrypt(plaintext, iv),
    }
}

pub fn decode_header(buf: &[u8], off: usize, iv: &[u8], direction: Direction) -> Option<Header> {
    if off + 4 > buf.len() {
        return None;
    }
    let a = u16(buf, off);
    let b = u16(buf, off + 2);
    let len16 = a ^ b;
    let (payload_len, header_len) = if len16 >= EXTENDED_LEN {
        if off + 8 > buf.len() {
            return None;
        }
        let c = u32(buf, off + 4);
        ((c ^ a as u32) as usize, 8)
    } else {
        (len16 as usize, 4)
    };
    let constant = match direction {
        Direction::ClientToServer => SEND_CONST,
        Direction::ServerToClient => RECV_CONST,
    };
    Some(Header {
        a,
        b,
        payload_len,
        header_len,
        expected_a: iv_hi(iv) ^ constant,
    })
}

pub fn encode_header(payload_len: usize, iv: &[u8], direction: Direction) -> Vec<u8> {
    let constant = match direction {
        Direction::ClientToServer => SEND_CONST,
        Direction::ServerToClient => RECV_CONST,
    };
    let a = iv_hi(iv) ^ constant;
    let mut out = Vec::with_capacity(if payload_len >= EXTENDED_LEN as usize {
        8
    } else {
        4
    });
    out.extend_from_slice(&a.to_le_bytes());
    if payload_len >= EXTENDED_LEN as usize {
        let b = a ^ EXTENDED_LEN;
        let c = (payload_len as u32) ^ (a as u32);
        out.extend_from_slice(&b.to_le_bytes());
        out.extend_from_slice(&c.to_le_bytes());
    } else {
        let b = a ^ (payload_len as u16);
        out.extend_from_slice(&b.to_le_bytes());
    }
    out
}

pub fn encode_packet(plaintext: &[u8], iv: &[u8], direction: Direction, cipher: Cipher) -> Vec<u8> {
    let ciphertext = encrypt_payload(plaintext, iv, cipher);
    let mut out = encode_header(plaintext.len(), iv, direction);
    out.extend_from_slice(&ciphertext);
    out
}

pub fn parse_greeting(data: &[u8]) -> Option<Greeting> {
    if data.len() < 2 {
        return None;
    }
    let length = u16(data, 0) as usize;
    if data.len() < 2 + length {
        return None;
    }
    let body = data[2..2 + length].to_vec();
    let channel = if (16..36).contains(&body.len()) {
        true
    } else if body.len() >= 36 {
        false
    } else {
        return None;
    };
    let (j, k) = if channel {
        if body.len() == 19 {
            (u32(&body, 9), u32(&body, 13))
        } else {
            (u32(&body, 8), u32(&body, 12))
        }
    } else {
        (u32(&body, 28), u32(&body, 32))
    };
    Some(Greeting {
        length,
        body,
        channel,
        j,
        k,
    })
}

pub fn iv_bytes(value: u32) -> Vec<u8> {
    value.to_le_bytes().to_vec()
}

pub struct PacketStream {
    pub direction: Direction,
    pub iv: Vec<u8>,
    pub cipher: Cipher,
    pub buf: Vec<u8>,
}

impl PacketStream {
    pub fn new(direction: Direction, iv: Vec<u8>, cipher: Cipher) -> Self {
        Self {
            direction,
            iv,
            cipher,
            buf: Vec::new(),
        }
    }

    pub fn feed(&mut self, data: &[u8]) -> Vec<Packet> {
        self.buf.extend_from_slice(data);
        let mut packets = Vec::new();
        while let Some(header) = decode_header(&self.buf, 0, &self.iv, self.direction) {
            let total = header.header_len + header.payload_len;
            if self.buf.len() < total {
                break;
            }
            let ciphertext = self.buf[header.header_len..total].to_vec();
            let plaintext = decrypt_payload(&ciphertext, &self.iv, self.cipher);
            packets.push(Packet {
                direction: self.direction,
                header,
                iv: self.iv.clone(),
                ciphertext,
                plaintext,
            });
            self.buf.drain(..total);
            self.iv = next_iv(&self.iv);
        }
        packets
    }
}

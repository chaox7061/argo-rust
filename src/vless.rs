//! Built-in VLESS-over-WebSocket server (TCP command only).

use crate::{send_all, serialize_headers, token, HDR_RESP_HEADERS, HDR_RESP_META};
use bytes::Bytes;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const OP_BINARY: u8 = 2;
const OP_CLOSE: u8 = 8;
const OP_PING: u8 = 9;
const OP_PONG: u8 = 10;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

fn ws_accept(key: &str) -> String {
    let input = format!("{}{}", key, WS_GUID);
    let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, input.as_bytes());
    let mut out = token::b64_encode_raw(digest.as_ref());
    while out.len() % 4 != 0 {
        out.push('=');
    }
    out
}

/// Server-to-client frame (FIN set, unmasked).
fn frame(opcode: u8, payload: &[u8]) -> Bytes {
    let mut out = Vec::with_capacity(payload.len() + 10);
    out.push(0x80 | opcode);
    match payload.len() {
        n if n < 126 => out.push(n as u8),
        n if n <= 0xffff => {
            out.push(126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    Bytes::from(out)
}

/// Incremental decoder for client frames. Data payload is streamed out as it
/// arrives; only control frames (at most 125 bytes) are buffered.
#[derive(Default)]
struct Decoder {
    head: Vec<u8>,
    in_frame: bool,
    opcode: u8,
    remaining: u64,
    mask: [u8; 4],
    pos: usize,
    control: Vec<u8>,
}

fn head_len(h: &[u8]) -> usize {
    if h.len() < 2 {
        return 2;
    }
    let ext = match h[1] & 0x7f {
        126 => 2,
        127 => 8,
        _ => 0,
    };
    2 + ext + 4
}

impl Decoder {
    fn feed(&mut self, mut data: &[u8], out: &mut Vec<u8>, controls: &mut Vec<(u8, Vec<u8>)>) -> Result<(), String> {
        loop {
            if !self.in_frame {
                while self.head.len() < head_len(&self.head) {
                    let Some((&b, rest)) = data.split_first() else {
                        return Ok(());
                    };
                    self.head.push(b);
                    data = rest;
                }
                let h = &self.head;
                if h[0] & 0x70 != 0 || h[1] & 0x80 == 0 {
                    return Err("bad websocket frame".into());
                }
                self.opcode = h[0] & 0x0f;
                let len = h[1] & 0x7f;
                if self.opcode >= 8 && (len > 125 || h[0] & 0x80 == 0) {
                    return Err("bad websocket control frame".into());
                }
                self.remaining = match len {
                    126 => u16::from_be_bytes([h[2], h[3]]) as u64,
                    127 => u64::from_be_bytes(h[2..10].try_into().unwrap()),
                    n => n as u64,
                };
                self.mask.copy_from_slice(&h[h.len() - 4..]);
                self.pos = 0;
                self.head.clear();
                self.in_frame = true;
            }
            let n = self.remaining.min(data.len() as u64) as usize;
            let dst = if self.opcode >= 8 { &mut self.control } else { &mut *out };
            for &b in &data[..n] {
                dst.push(b ^ self.mask[self.pos & 3]);
                self.pos = (self.pos + 1) & 3;
            }
            data = &data[n..];
            self.remaining -= n as u64;
            if self.remaining != 0 {
                return Ok(());
            }
            self.in_frame = false;
            if self.opcode >= 8 {
                controls.push((self.opcode, std::mem::take(&mut self.control)));
            }
        }
    }
}

pub struct Request {
    pub host: String,
    pub port: u16,
    pub header_len: usize,
}

/// Ok(None) means more bytes are needed.
pub fn parse_request(b: &[u8], uuid: &[u8; 16]) -> Result<Option<Request>, String> {
    if b.len() < 18 {
        return Ok(None);
    }
    // constant-time comparison
    let diff = b[1..17].iter().zip(uuid).fold(0u8, |a, (x, y)| a | (x ^ y));
    if b[0] != 0 || diff != 0 {
        return Err("vless auth failed".into());
    }
    if b[17] != 0 {
        return Err("vless addons (flow) not supported".into());
    }
    if b.len() < 23 {
        return Ok(None);
    }
    if b[18] != 1 {
        return Err(format!("vless command {} not supported (TCP only)", b[18]));
    }
    let port = u16::from_be_bytes([b[19], b[20]]);
    let (start, len) = match b[21] {
        1 => (22, 4),
        2 => (23, b[22] as usize),
        3 => (22, 16),
        t => return Err(format!("bad vless address type {}", t)),
    };
    let Some(addr) = b.get(start..start + len) else {
        return Ok(None);
    };
    let host = match b[21] {
        1 => std::net::Ipv4Addr::from(<[u8; 4]>::try_from(addr).unwrap()).to_string(),
        3 => std::net::Ipv6Addr::from(<[u8; 16]>::try_from(addr).unwrap()).to_string(),
        _ => String::from_utf8(addr.to_vec()).map_err(|_| "bad domain")?,
    };
    Ok(Some(Request { host, port, header_len: start + len }))
}

pub async fn serve(req: http::Request<h2::RecvStream>, mut respond: h2::server::SendResponse<Bytes>, uuid: [u8; 16]) {
    let header = |name: &str| req.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_string);
    let Some(key) = header("sec-websocket-key") else {
        reject(&mut respond, 400);
        return;
    };
    let protocol = header("sec-websocket-protocol");
    // Xray-style early data: base64url payload in Sec-WebSocket-Protocol
    let early = protocol.as_deref().and_then(|p| token::b64_decode(p).ok()).unwrap_or_default();

    let mut headers = vec![
        ("connection".to_string(), "Upgrade".to_string()),
        ("upgrade".to_string(), "websocket".to_string()),
        ("sec-websocket-accept".to_string(), ws_accept(&key)),
    ];
    if let Some(p) = protocol {
        headers.push(("sec-websocket-protocol".to_string(), p));
    }
    let resp = http::Response::builder()
        .status(200) // the edge turns this into 101
        .header(HDR_RESP_META, "{\"src\":\"origin\"}")
        .header(HDR_RESP_HEADERS, serialize_headers(&headers))
        .body(())
        .unwrap();
    let Ok(mut send) = respond.send_response(resp, false) else {
        return;
    };
    if let Err(e) = session(req.into_body(), &mut send, uuid, early).await {
        if std::env::var_os("ARGO_DEBUG").is_some() {
            eprintln!("vless: {}", e);
        }
    }
    let _ = send_all(&mut send, Bytes::new(), true).await;
}

pub fn reject(respond: &mut h2::server::SendResponse<Bytes>, status: u16) {
    let resp = http::Response::builder()
        .status(status)
        .header(HDR_RESP_META, "{\"src\":\"origin\"}")
        .body(())
        .unwrap();
    let _ = respond.send_response(resp, true);
}

async fn session(
    mut recv: h2::RecvStream,
    send: &mut h2::SendStream<Bytes>,
    uuid: [u8; 16],
    early: Vec<u8>,
) -> Result<(), String> {
    let mut decoder = Decoder::default();
    let mut plain = early;
    let mut controls = Vec::new();

    // read until the VLESS header is complete (it may span frames)
    let request = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        loop {
            if let Some(r) = parse_request(&plain, &uuid)? {
                return Ok::<_, String>(r);
            }
            if plain.len() > 1024 {
                return Err("vless header too long".into());
            }
            let data = recv.data().await.ok_or("closed during handshake")?.map_err(|e| e.to_string())?;
            decoder.feed(&data, &mut plain, &mut controls)?;
            let _ = recv.flow_control().release_capacity(data.len());
            if controls.iter().any(|c| c.0 == OP_CLOSE) {
                return Err("closed during handshake".into());
            }
            controls.clear();
        }
    })
    .await
    .map_err(|_| "handshake timeout")??;

    let target = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect((request.host.as_str(), request.port)))
        .await
        .map_err(|_| "target connect timeout")?
        .map_err(|e| format!("connect {}:{}: {}", request.host, request.port, e))?;
    let _ = target.set_nodelay(true);
    let (mut target_read, mut target_write) = target.into_split();

    send_all(send, frame(OP_BINARY, &[0, 0]), false).await?; // VLESS response header

    let active = AtomicBool::new(true);
    // only `down` writes to the h2 stream, so frames are never interleaved
    let (tx, mut rx) = mpsc::channel::<(u8, Vec<u8>)>(4);

    let up = async {
        let mut out = plain.split_off(request.header_len);
        loop {
            if !out.is_empty() {
                if target_write.write_all(&out).await.is_err() {
                    break;
                }
                out.clear();
            }
            let Some(Ok(data)) = recv.data().await else {
                break;
            };
            active.store(true, Ordering::Relaxed);
            if decoder.feed(&data, &mut out, &mut controls).is_err() {
                break;
            }
            let _ = recv.flow_control().release_capacity(data.len());
            let mut closed = false;
            for (op, payload) in controls.drain(..) {
                if op == OP_PING {
                    let _ = tx.try_send((OP_PONG, payload));
                }
                closed |= op == OP_CLOSE;
            }
            if closed {
                let _ = target_write.write_all(&out).await;
                break;
            }
        }
        let _ = tx.send((OP_CLOSE, Vec::new())).await;
        std::future::pending::<Result<(), String>>().await
    };

    let down = async {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            tokio::select! {
                read = target_read.read(&mut buf) => match read {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        active.store(true, Ordering::Relaxed);
                        send_all(send, frame(OP_BINARY, &buf[..n]), false).await?;
                    }
                },
                Some((op, payload)) = rx.recv() => {
                    if op == OP_CLOSE {
                        break;
                    }
                    send_all(send, frame(op, &payload), false).await?;
                }
            }
        }
        send_all(send, frame(OP_CLOSE, &1000u16.to_be_bytes()), false).await
    };

    let idle = async {
        loop {
            tokio::time::sleep(IDLE_TIMEOUT).await;
            if !active.swap(false, Ordering::Relaxed) {
                return Err("idle timeout".to_string());
            }
        }
    };

    tokio::select! {
        r = up => r,
        r = down => r,
        r = idle => r,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_rfc6455_vector() {
        assert_eq!(ws_accept("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn decode_byte_by_byte() {
        // RFC 6455 5.7: masked "Hello"
        let wire = [0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58];
        let mut d = Decoder::default();
        let (mut out, mut ctl) = (Vec::new(), Vec::new());
        for b in wire {
            d.feed(&[b], &mut out, &mut ctl).unwrap();
        }
        assert_eq!(out, b"Hello");
    }

    #[test]
    fn request_domain() {
        let id = [7u8; 16];
        let mut b = vec![0];
        b.extend_from_slice(&id);
        b.extend_from_slice(&[0, 1, 1, 187, 2, 3]);
        b.extend_from_slice(b"a.b");
        let r = parse_request(&b, &id).unwrap().unwrap();
        assert_eq!((r.host.as_str(), r.port, r.header_len), ("a.b", 443, b.len()));
        assert!(parse_request(&b[..b.len() - 1], &id).unwrap().is_none());
        assert!(parse_request(&b, &[8u8; 16]).is_err());
    }
}

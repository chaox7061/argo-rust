//! XHTTP (packet-up mode) front end for the built-in VLESS server.
//! Downlink: one long GET  <path>/<session>
//! Uplink:   many POSTs    <path>/<session>/<seq>

use crate::{send_all, serialize_headers, vless, HDR_RESP_HEADERS, HDR_RESP_META};
use bytes::Bytes;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

const MAX_POST: usize = 1_000_000; // Xray's default scMaxEachPostBytes
const MAX_PENDING: usize = 30; // Xray's default scMaxBufferedPosts
const MAX_SESSIONS: usize = 512;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const UNCLAIMED_TIMEOUT: Duration = Duration::from_secs(30);
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

type Packet = (u64, Vec<u8>);

struct Session {
    tx: mpsc::Sender<Packet>,
    rx: Mutex<Option<mpsc::Receiver<Packet>>>, // taken by the GET
}

type Registry = Mutex<HashMap<String, Arc<Session>>>;

fn registry() -> &'static Registry {
    static REGISTRY: OnceLock<Registry> = OnceLock::new();
    REGISTRY.get_or_init(Default::default)
}

/// "abc" -> "/abc/". The root path is refused: the path is the only thing that
/// keeps strangers from creating sessions.
pub fn normalize_path(p: &str) -> Result<Arc<str>, String> {
    let trimmed = p.trim_matches('/');
    if trimmed.is_empty() {
        return Err("xhttp path must not be empty or /".into());
    }
    Ok(format!("/{}/", trimmed).into())
}

/// The GET and the first POSTs race, so either one may create the session.
fn open_session(id: &str) -> Option<Arc<Session>> {
    let mut map = registry().lock().unwrap();
    if let Some(s) = map.get(id) {
        return Some(s.clone());
    }
    if map.len() >= MAX_SESSIONS {
        return None;
    }
    let (tx, rx) = mpsc::channel(4);
    let session = Arc::new(Session { tx, rx: Mutex::new(Some(rx)) });
    map.insert(id.to_string(), session.clone());

    let (id, weak) = (id.to_string(), Arc::downgrade(&session));
    tokio::spawn(async move {
        tokio::time::sleep(UNCLAIMED_TIMEOUT).await;
        let Some(s) = weak.upgrade() else { return };
        if s.rx.lock().unwrap().is_some() {
            remove_session(&id, &s);
        }
    });
    Some(session)
}

fn remove_session(id: &str, session: &Arc<Session>) {
    let mut map = registry().lock().unwrap();
    if map.get(id).is_some_and(|s| Arc::ptr_eq(s, session)) {
        map.remove(id);
    }
}

#[derive(Default)]
struct Reorder {
    next: u64,
    pending: BTreeMap<u64, Vec<u8>>,
}

impl Reorder {
    /// Append whatever is now in order to `out`.
    fn push(&mut self, (seq, data): Packet, out: &mut Vec<u8>) -> Result<(), String> {
        if seq >= self.next {
            self.pending.insert(seq, data);
        }
        while let Some(d) = self.pending.remove(&self.next) {
            out.extend_from_slice(&d);
            self.next += 1;
        }
        if self.pending.len() > MAX_PENDING {
            return Err("too many out-of-order posts".into());
        }
        Ok(())
    }
}

pub async fn serve(
    req: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    base: Arc<str>,
    uuid: [u8; 16],
) {
    let rest = req.uri().path().strip_prefix(&*base).unwrap_or("").to_string();
    let mut parts = rest.split('/').filter(|p| !p.is_empty());
    let (id, seq) = (parts.next(), parts.next());
    let Some(id) = id.filter(|i| i.len() <= 128) else {
        vless::reject(&mut respond, 404);
        return;
    };
    let is_get = req.method() == http::Method::GET;
    let is_post = req.method() == http::Method::POST;
    match seq {
        None if is_get => download(id, respond, uuid).await,
        Some(seq) if is_post => match seq.parse() {
            Ok(seq) => upload(id, seq, req.into_body(), respond).await,
            Err(_) => vless::reject(&mut respond, 400),
        },
        _ => vless::reject(&mut respond, 404),
    }
}

async fn upload(id: &str, seq: u64, mut recv: h2::RecvStream, mut respond: h2::server::SendResponse<Bytes>) {
    let mut body = Vec::new();
    while let Some(chunk) = recv.data().await {
        let Ok(data) = chunk else { return };
        if body.len() + data.len() > MAX_POST {
            vless::reject(&mut respond, 413);
            return;
        }
        body.extend_from_slice(&data);
        let _ = recv.flow_control().release_capacity(data.len());
    }
    let Some(session) = open_session(id) else {
        vless::reject(&mut respond, 503);
        return;
    };
    // waiting here is the upload backpressure
    let sent = tokio::time::timeout(UNCLAIMED_TIMEOUT, session.tx.send((seq, body))).await;
    vless::reject(&mut respond, if matches!(sent, Ok(Ok(()))) { 200 } else { 410 });
}

async fn download(id: &str, mut respond: h2::server::SendResponse<Bytes>, uuid: [u8; 16]) {
    let Some(session) = open_session(id) else {
        vless::reject(&mut respond, 503);
        return;
    };
    let rx = session.rx.lock().unwrap().take();
    let Some(rx) = rx else {
        vless::reject(&mut respond, 409); // one reader per session
        return;
    };
    let headers = [
        ("content-type", "text/event-stream".to_string()),
        ("cache-control", "no-store".to_string()),
        ("x-accel-buffering", "no".to_string()),
        ("x-padding", "X".repeat(200)),
    ]
    .map(|(n, v)| (n.to_string(), v));
    let resp = http::Response::builder()
        .status(200)
        .header(HDR_RESP_META, "{\"src\":\"origin\"}")
        .header(HDR_RESP_HEADERS, serialize_headers(&headers))
        .body(())
        .unwrap();
    if let Ok(mut send) = respond.send_response(resp, false) {
        if let Err(e) = relay(rx, &mut send, uuid).await {
            if std::env::var_os("ARGO_DEBUG").is_some() {
                eprintln!("xhttp: {}", e);
            }
        }
        let _ = send_all(&mut send, Bytes::new(), true).await;
    }
    remove_session(id, &session);
}

async fn relay(
    mut rx: mpsc::Receiver<Packet>,
    send: &mut h2::SendStream<Bytes>,
    uuid: [u8; 16],
) -> Result<(), String> {
    let mut order = Reorder::default();
    let mut plain = Vec::new();

    let request = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        loop {
            if let Some(r) = vless::parse_request(&plain, &uuid)? {
                return Ok::<_, String>(r);
            }
            if plain.len() > 1024 {
                return Err("vless header too long".into());
            }
            let packet = rx.recv().await.ok_or("closed during handshake")?;
            order.push(packet, &mut plain)?;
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
    send_all(send, Bytes::from_static(&[0, 0]), false).await?; // VLESS response header

    let active = AtomicBool::new(true);

    let up = async {
        let mut out = plain.split_off(request.header_len);
        loop {
            if !out.is_empty() {
                target_write.write_all(&out).await.map_err(|e| e.to_string())?;
                out.clear();
            }
            let packet = rx.recv().await.ok_or("session closed")?;
            active.store(true, Ordering::Relaxed);
            order.push(packet, &mut out)?;
        }
    };

    let down = async {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let read = tokio::select! {
                r = target_read.read(&mut buf) => r,
                // the client closed the GET
                _ = std::future::poll_fn(|cx| send.poll_reset(cx)) => break,
            };
            match read {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    active.store(true, Ordering::Relaxed);
                    send_all(send, Bytes::copy_from_slice(&buf[..n]), false).await?;
                }
            }
        }
        Ok::<(), String>(())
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
    fn reorder_posts() {
        let mut r = Reorder::default();
        let mut out = Vec::new();
        r.push((1, b"b".to_vec()), &mut out).unwrap();
        assert!(out.is_empty());
        r.push((0, b"a".to_vec()), &mut out).unwrap();
        r.push((0, b"dup".to_vec()), &mut out).unwrap();
        assert_eq!(out, b"ab");
    }

    #[test]
    fn path() {
        assert_eq!(&*normalize_path("abc").unwrap(), "/abc/");
        assert!(normalize_path("/").is_err());
    }
}

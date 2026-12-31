mod capnp;
mod dns;
mod rpc;
mod token;
mod vless;
mod xhttp;

use bytes::Bytes;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};

const H2_EDGE_SNI: &str = "h2.cftunnel.com";
const HDR_UPGRADE: &str = "cf-cloudflared-proxy-connection-upgrade";
const HDR_TCP_SRC: &str = "cf-cloudflared-proxy-src";
const HDR_RESP_META: &str = "cf-cloudflared-response-meta";
const HDR_RESP_HEADERS: &str = "cf-cloudflared-response-headers";
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const ARCH: &str = "linux_amd64";
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const ARCH: &str = "linux_arm64";
#[cfg(not(any(all(target_os = "linux", target_arch = "x86_64"), all(target_os = "linux", target_arch = "aarch64"))))]
const ARCH: &str = "unknown";

struct Args {
    token: String,
    forward: Option<SocketAddr>,
    uuid: Option<[u8; 16]>,
    xhttp_path: Option<Arc<str>>,
    edge: Option<SocketAddr>,
    dns_server: SocketAddr,
    region: String,
    conn_index: u8,
    ha: u8,
    ws_path: Option<Arc<str>>,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        token: std::env::var("TUNNEL_TOKEN").unwrap_or_default(),
        forward: None,
        uuid: match std::env::var("VLESS_UUID") {
            Ok(v) if !v.is_empty() => Some(token::parse_uuid(&v)?),
            _ => None,
        },
        xhttp_path: match std::env::var("XHTTP_PATH") {
            Ok(v) if !v.is_empty() => Some(xhttp::normalize_path(&v)?),
            _ => None,
        },
        edge: None,
        dns_server: "1.1.1.1:53".parse().unwrap(),
        region: String::new(),
        conn_index: 0,
        ha: 2,
        ws_path: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        let mut val = || it.next().ok_or_else(|| format!("{} needs a value", a));
        match a.as_str() {
            "--token" => args.token = val()?,
            "--forward" => args.forward = Some(val()?.parse().map_err(|_| "bad --forward addr")?),
            "--uuid" => args.uuid = Some(token::parse_uuid(&val()?)?),
            "--xhttp-path" => args.xhttp_path = Some(xhttp::normalize_path(&val()?)?),
            "--edge" => args.edge = Some(val()?.parse().map_err(|_| "bad --edge addr")?),
            "--dns" => args.dns_server = val()?.parse().map_err(|_| "bad --dns addr")?,
            "--region" => args.region = val()?,
            "--conn-index" => args.conn_index = val()?.parse().map_err(|_| "bad --conn-index")?,
            "--ha" => args.ha = val()?.parse().map_err(|_| "bad --ha")?,
            "--ws-path" => args.ws_path = Some(val()?.into()),
            "-h" | "--help" => {
                println!("usage: argo-rust-poc --token <TOKEN> [--uuid VLESS_UUID] [--xhttp-path /SECRET] [--forward 127.0.0.1:PORT] [--edge IP:7844] [--dns 1.1.1.1:53] [--region us] [--conn-index 0]");
                println!("token also via TUNNEL_TOKEN env. Without --forward, data streams get an echo response.");
                std::process::exit(0);
            }
            other => return Err(format!("unknown arg {}", other)),
        }
    }
    if args.ha == 0 || args.ha > 8 {
        return Err("--ha must be 1..=8".into());
    }
    // XHTTP defaults to the WS path so one secret path serves both modes
    if args.xhttp_path.is_none() {
        if let Some(p) = &args.ws_path {
            args.xhttp_path = xhttp::normalize_path(p).ok();
        }
    }
    if args.token.is_empty() {
        return Err("missing --token / TUNNEL_TOKEN".into());
    }
    Ok(args)
}

fn tls_config() -> Result<rustls::ClientConfig, String> {
    let mut roots = rustls::RootCertStore::empty();
    for der in [
        &include_bytes!("../assets/ca0.der")[..],
        &include_bytes!("../assets/ca1.der")[..],
        &include_bytes!("../assets/ca2.der")[..],
    ] {
        roots
            .add(rustls::pki_types::CertificateDer::from(der.to_vec()))
            .map_err(|e| format!("add CA: {}", e))?;
    }
    let mut cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(cfg)
}

fn main() {
    // current_thread: the target is a 1-core small box; a thread pool only
    // adds stacks and context switches. Nothing here blocks or needs Send.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build runtime");
    if let Err(e) = runtime.block_on(run()) {
        eprintln!("error: {}", e);
        std::process::exit(1);
    }
}

enum Event {
    Registered(String),
    Rejected { cause: String, retry_after: Duration },
    Closed(String),
    Unregistered,
}

enum ConnError {
    Fatal(String),
    Retry(String, Duration),
}

fn retry(msg: impl Into<String>) -> ConnError {
    ConnError::Retry(msg.into(), Duration::ZERO)
}

/// SIGINT (ctrl-c) and SIGTERM (OpenRC / systemd stop) both unregister.
fn shutdown_signal() -> Result<watch::Receiver<bool>, String> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut int = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        tokio::select! { _ = term.recv() => {} _ = int.recv() => {} }
        eprintln!("shutting down, unregistering");
        let _ = tx.send(true);
        std::future::pending::<()>().await; // keep the sender alive
    });
    Ok(rx)
}

async fn run() -> Result<(), String> {
    let args = parse_args()?;
    let cred = Arc::new(token::parse_token(&args.token)?);
    eprintln!("tunnel {} account {}", token::format_uuid(&cred.tunnel_id), cred.account_tag);
    let tls = Arc::new(tls_config()?);
    let connector_id = token::random_uuid(); // stable across reconnects
    let shutdown = shutdown_signal()?;
    let mut stop = shutdown.clone();
    let stopped = async move {
        let _ = stop.wait_for(|v| *v).await;
    };
    tokio::pin!(stopped);

    let args = Arc::new(args);
    let serve = async {
        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..args.ha {
            let args = args.clone();
            let cred = cred.clone();
            let tls = tls.clone();
            let shutdown = shutdown.clone();
            tasks.spawn(async move {
                if i > 0 {
                    tokio::time::sleep(Duration::from_millis(500 * i as u64)).await;
                }
                let conn_index = args.conn_index.wrapping_add(i);
                let mut failures: u32 = 0;
                let mut next_edge: usize = i as usize;
                loop {
                    let mut registered = false;
                    let result = match pick_edge(&args, next_edge).await {
                        Ok(edge) => {
                            let attempts = failures.min(255) as u8;
                            run_connection(&args, conn_index, edge, cred.clone(), connector_id, attempts, tls.clone(), shutdown.clone(), &mut registered).await
                        }
                        Err(e) => Err(retry(e)),
                    };
                    match result {
                        Ok(()) => return Ok(()),
                        Err(ConnError::Fatal(e)) => {
                            eprintln!("[conn {}] fatal, stopping this connection: {}", conn_index, e);
                            return Err(e);
                        }
                        Err(ConnError::Retry(e, min_delay)) => {
                            if registered {
                                failures = 0;
                            }
                            let delay = Duration::from_secs(1u64 << failures.min(6)).min(Duration::from_secs(60)).max(min_delay);
                            eprintln!("[conn {}] {}; reconnecting in {}s", conn_index, e, delay.as_secs());
                            failures = failures.saturating_add(1);
                            next_edge = next_edge.wrapping_add(args.ha as usize);
                            tokio::time::sleep(delay).await;
                        }
                    }
                }
            });
        }
        let mut first_fatal: Option<String> = None;
        let mut any_ok = false;
        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok(Ok(())) => any_ok = true,
                Ok(Err(e)) => {
                    if first_fatal.is_none() {
                        first_fatal = Some(e);
                    }
                }
                Err(e) => {
                    if first_fatal.is_none() {
                        first_fatal = Some(format!("connection task panicked: {}", e));
                    }
                }
            }
        }
        if any_ok {
            Ok(())
        } else {
            Err(first_fatal.unwrap_or_else(|| "all connections failed".into()))
        }
    };

    tokio::select! {
        r = serve => r,
        // bound shutdown time even if we are connecting or backing off
        _ = async { stopped.await; tokio::time::sleep(Duration::from_secs(3)).await } => Ok(()),
    }
}

/// `--edge` if given, otherwise rediscover and rotate, alternating regions.
async fn pick_edge(args: &Args, n: usize) -> Result<SocketAddr, String> {
    if let Some(e) = args.edge {
        return Ok(e);
    }
    let regions = dns::discover_edge(args.dns_server, &args.region).await?;
    let longest = regions.iter().map(Vec::len).max().unwrap_or(0);
    let all: Vec<SocketAddr> = (0..longest)
        .flat_map(|i| regions.iter().filter_map(move |r| r.get(i).copied()))
        .collect();
    all.get(n % all.len().max(1)).copied().ok_or_else(|| "no edge addresses".into())
}

#[allow(clippy::too_many_arguments)]
async fn run_connection(
    args: &Args,
    conn_index: u8,
    edge: SocketAddr,
    cred: Arc<token::Credentials>,
    connector_id: [u8; 16],
    attempts: u8,
    tls_cfg: Arc<rustls::ClientConfig>,
    shutdown: watch::Receiver<bool>,
    registered: &mut bool,
) -> Result<(), ConnError> {
    let limit = Duration::from_secs(10);
    let tcp = tokio::time::timeout(limit, tokio::net::TcpStream::connect(edge))
        .await
        .map_err(|_| retry(format!("connect edge {}: timeout", edge)))?
        .map_err(|e| retry(format!("connect edge {}: {}", edge, e)))?;
    let _ = tcp.set_nodelay(true);
    let local_ip = tcp.local_addr().ok().map(|a| match a.ip() {
        std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
        std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
    });
    let connector = tokio_rustls::TlsConnector::from(tls_cfg);
    let server_name = rustls::pki_types::ServerName::try_from(H2_EDGE_SNI).unwrap();
    let tls = tokio::time::timeout(limit, connector.connect(server_name, tcp))
        .await
        .map_err(|_| retry("tls handshake: timeout"))?
        .map_err(|e| retry(format!("tls handshake: {}", e)))?;
    eprintln!("tls to {} ok", edge);

    // Default 64 KiB windows cap upload at about 64 KiB per RTT per stream.
    let mut builder = h2::server::Builder::new();
    builder
        .max_concurrent_streams(u32::MAX)
        .initial_window_size(1 << 20)
        .initial_connection_window_size(8 << 20);
    let mut h2conn = tokio::time::timeout(limit, builder.handshake::<_, Bytes>(tls))
        .await
        .map_err(|_| retry("h2 handshake: timeout"))?
        .map_err(|e| retry(format!("h2 handshake: {}", e)))?;

    let (events_tx, mut events) = mpsc::unbounded_channel::<Event>();

    // Detect half-dead connections (NAT timeouts and the like).
    if let Some(mut pinger) = h2conn.ping_pong() {
        let tx = events_tx.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(15)).await;
                match tokio::time::timeout(Duration::from_secs(15), pinger.ping(h2::Ping::opaque())).await {
                    Ok(Ok(_)) => {}
                    _ => {
                        let _ = tx.send(Event::Closed("h2 ping failed".into()));
                        break;
                    }
                }
            }
        });
    }

    let register_deadline = tokio::time::sleep(Duration::from_secs(15));
    tokio::pin!(register_deadline);
    let forward = args.forward;
    let uuid = args.uuid;
    let _ = conn_index;

    loop {
        tokio::select! {
            accepted = h2conn.accept() => {
                match accepted {
                    Some(Ok((req, respond))) => {
                        let upgrade = req.headers().get(HDR_UPGRADE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                        let is_tcp = req.headers().contains_key(HDR_TCP_SRC);
                        if upgrade == "control-stream" {
                            let cred = cred.clone();
                            let tx = events_tx.clone();
                            let rx = shutdown.clone();
                            let lip = local_ip.clone();
                            tokio::spawn(async move {
                                let end = control_stream(req, respond, cred, conn_index, connector_id, attempts, lip, tx.clone(), rx).await;
                                let _ = tx.send(end);
                            });
                        } else if upgrade == "update-configuration" {
                            tokio::spawn(async move { config_stream(req, respond).await; });
                        } else {
                            let kind = if upgrade == "websocket" { "websocket" } else if is_tcp { "tcp" } else { "http" };
                            let xpath = args.xhttp_path.clone();
                            let wspath = args.ws_path.clone();
                            tokio::spawn(async move {
                                match uuid {
                                    Some(id) if kind == "websocket" && wspath.as_deref().is_none_or(|p| req.uri().path() == p) => vless::serve(req, respond, id).await,
                                    Some(id) if kind == "http" && xpath.as_deref().is_some_and(|p| req.uri().path().starts_with(p)) => {
                                        xhttp::serve(req, respond, xpath.unwrap(), id).await
                                    }
                                    // built-in mode without a fallback origin: plain 404, no echo
                                    Some(_) if forward.is_none() => {
                                        let mut respond = respond;
                                        vless::reject(&mut respond, 404);
                                    }
                                    _ => data_stream(req, respond, forward, kind).await,
                                }
                            });
                        }
                    }
                    Some(Err(e)) => return Err(retry(format!("h2 accept: {}", e))),
                    None => return Err(retry("edge closed h2 connection")),
                }
            }
            Some(event) = events.recv() => match event {
                Event::Registered(info) => {
                    *registered = true;
                    eprintln!("registered: {}", info);
                }
                Event::Rejected { cause, retry_after } => {
                    let msg = format!("registration failed: {}", cause);
                    return Err(if cause.starts_with("Unauthorized") {
                        ConnError::Fatal(msg)
                    } else {
                        ConnError::Retry(msg, retry_after)
                    });
                }
                Event::Closed(why) => return Err(retry(why)),
                Event::Unregistered => return Ok(()),
            },
            _ = &mut register_deadline, if !*registered => return Err(retry("registration timeout")),
        }
    }
}

async fn send_all(send: &mut h2::SendStream<Bytes>, data: Bytes, end: bool) -> Result<(), String> {
    let mut offset = 0;
    while offset < data.len() {
        send.reserve_capacity(data.len() - offset);
        match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
            Some(Ok(cap)) if cap > 0 => {
                let n = cap.min(data.len() - offset);
                let last = end && offset + n == data.len();
                send.send_data(data.slice(offset..offset + n), last).map_err(|e| e.to_string())?;
                offset += n;
            }
            Some(Ok(_)) => continue,
            Some(Err(e)) => return Err(e.to_string()),
            None => return Err("send stream closed".into()),
        }
    }
    if end && data.is_empty() {
        send.send_data(Bytes::new(), true).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn control_stream(
    req: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    cred: Arc<token::Credentials>,
    conn_index: u8,
    connector_id: [u8; 16],
    num_previous_attempts: u8,
    local_ip: Option<Vec<u8>>,
    events: mpsc::UnboundedSender<Event>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Event {
    let resp = http::Response::builder().status(200).body(()).unwrap();
    let mut send = match respond.send_response(resp, false) {
        Ok(s) => s,
        Err(e) => return Event::Closed(format!("control-stream respond: {}", e)),
    };
    let mut recv = req.into_body();

    let opts = rpc::RegisterOptions {
        conn_index,
        connector_id,
        features: &["serialized_headers", "allow_remote_config"],
        version: "argo-rust-poc",
        arch: ARCH,
        origin_local_ip: local_ip,
        num_previous_attempts,
    };
    if let Err(e) = send_all(&mut send, Bytes::from(rpc::bootstrap_message(0)), false).await {
        return Event::Closed(format!("send bootstrap: {}", e));
    }
    if let Err(e) = send_all(&mut send, Bytes::from(rpc::register_call_message(1, &cred, &opts)), false).await {
        return Event::Closed(format!("send register call: {}", e));
    }

    let mut buf: Vec<u8> = Vec::new();
    loop {
        tokio::select! {
            chunk = recv.data() => {
                let data = match chunk {
                    Some(Ok(data)) => data,
                    Some(Err(e)) => return Event::Closed(format!("control recv: {}", e)),
                    None => return Event::Closed("control stream closed by edge".into()),
                };
                let len = data.len();
                buf.extend_from_slice(&data);
                let _ = recv.flow_control().release_capacity(len);
                loop {
                    let flen = match capnp::framed_len(&buf) {
                        Ok(Some(flen)) => flen,
                        Ok(None) => break,
                        Err(e) => return Event::Closed(format!("control rpc: {}", e)),
                    };
                    if flen > 1 << 20 { return Event::Closed("oversized rpc message".into()); }
                    if buf.len() < flen { break; }
                    let msg: Vec<u8> = buf.drain(..flen).collect();
                    match rpc::parse_return(&msg, 1) {
                        Ok(Some(rpc::RegistrationOutcome::Connected { connection_id, location, remotely_managed })) => {
                            let info = format!("location={} connection={} remotely_managed={}",
                                location, token::format_uuid(&connection_id), remotely_managed);
                            let _ = events.send(Event::Registered(info));
                            let _ = send_all(&mut send, Bytes::from(rpc::finish_message(1)), false).await;
                        }
                        Ok(Some(rpc::RegistrationOutcome::Error { cause, retry_after_ns, should_retry })) => {
                            eprintln!("edge should_retry={}", should_retry);
                            let retry_after = Duration::from_nanos(retry_after_ns.max(0) as u64);
                            return Event::Rejected { cause, retry_after };
                        }
                        Ok(None) => {}
                        Err(e) => return Event::Closed(format!("control rpc: {}", e)),
                    }
                }
                // Whatever remains is one incomplete message (<=1MB) or a
                // partial header (<=264B); anything bigger is a broken peer.
                if buf.len() > (1 << 20) + 512 {
                    return Event::Closed("control buffer overflow".into());
                }
            }
            _ = async { let _ = shutdown_rx.wait_for(|v| *v).await; } => {
                let _ = send_all(&mut send, Bytes::from(rpc::unregister_call_message(2)), false).await;
                tokio::time::sleep(Duration::from_millis(500)).await;
                let _ = send_all(&mut send, Bytes::from(rpc::finish_message(2)), true).await;
                tokio::time::sleep(Duration::from_millis(200)).await;
                return Event::Unregistered;
            }
        }
    }
}

async fn config_stream(req: http::Request<h2::RecvStream>, mut respond: h2::server::SendResponse<Bytes>) {
    let mut recv = req.into_body();
    let mut body = Vec::new();
    while let Some(Ok(data)) = recv.data().await {
        let len = data.len();
        body.extend_from_slice(&data);
        let _ = recv.flow_control().release_capacity(len);
    }
    eprintln!("configuration update: {}", String::from_utf8_lossy(&body));
    // extract "version":N crudely
    let text = String::from_utf8_lossy(&body);
    let version: i64 = text
        .split("\"version\"")
        .nth(1)
        .and_then(|s| s.split(|c: char| c == ',' || c == '}').next())
        .and_then(|s| s.trim().trim_start_matches(':').trim().parse().ok())
        .unwrap_or(0);
    let resp = http::Response::builder().status(200).body(()).unwrap();
    if let Ok(mut send) = respond.send_response(resp, false) {
        let payload = format!("{{\"lastAppliedVersion\":{},\"err\":null}}", version);
        let _ = send_all(&mut send, Bytes::from(payload), true).await;
    }
}

fn serialize_headers(headers: &[(String, String)]) -> String {
    headers
        .iter()
        .filter(|(name, _)| {
            let lower = name.to_ascii_lowercase();
            !(lower.starts_with("cf-int-")
                || lower.starts_with("cf-cloudflared-")
                || lower.starts_with("cf-proxy-")
                || lower.starts_with(':'))
                || matches!(lower.as_str(), "sec-websocket-accept" | "connection" | "upgrade")
        })
        .map(|(n, v)| format!("{}:{}", token::b64_encode_raw(n.as_bytes()), token::b64_encode_raw(v.as_bytes())))
        .collect::<Vec<_>>()
        .join(";")
}

async fn data_stream(
    req: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    forward: Option<SocketAddr>,
    kind: &'static str,
) {
    let method = req.method().to_string();
    let uri = req.uri().clone();
    let headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .filter(|(n, _)| n.as_str() != HDR_UPGRADE && n.as_str() != HDR_TCP_SRC)
        .filter_map(|(n, v)| v.to_str().ok().map(|v| (n.to_string(), v.to_string())))
        .collect();
    // per-stream logs are opt-in: the log file is never rotated
    let debug = std::env::var_os("ARGO_DEBUG").is_some();
    if debug {
        eprintln!("data stream [{}] {} {}", kind, method, uri);
    }
    let mut recv = req.into_body();

    let Some(forward) = forward else {
        // echo mode
        let mut body = Vec::new();
        while let Some(Ok(data)) = recv.data().await {
            let len = data.len();
            body.extend_from_slice(&data);
            let _ = recv.flow_control().release_capacity(len);
        }
        let payload = format!("argo-rust-poc echo: {} {} kind={} body={} bytes\n", method, uri, kind, body.len());
        let resp_headers = vec![("content-type".to_string(), "text/plain".to_string())];
        let resp = http::Response::builder()
            .status(200)
            .header(HDR_RESP_META, "{\"src\":\"origin\"}")
            .header(HDR_RESP_HEADERS, serialize_headers(&resp_headers))
            .body(())
            .unwrap();
        if let Ok(mut send) = respond.send_response(resp, false) {
            let _ = send_all(&mut send, Bytes::from(payload), true).await;
        }
        return;
    };

    // forward to local HTTP/1.1 origin
    let mut origin = match tokio::net::TcpStream::connect(forward).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("origin connect {}: {}", forward, e);
            let resp = http::Response::builder()
                .status(502)
                .header(HDR_RESP_META, "{\"src\":\"cloudflared\"}")
                .body(())
                .unwrap();
            let _ = respond.send_response(resp, true);
            return;
        }
    };
    let _ = origin.set_nodelay(true);
    let raw_path = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let path_owned;
    let path = if kind == "websocket" && !raw_path.contains("ed=") && headers.iter().any(|(n,_)| n.eq_ignore_ascii_case("sec-websocket-protocol")) {
        path_owned = format!("{}{}ed=2048", raw_path, if raw_path.contains('?') { "&" } else { "?" });
        path_owned.as_str()
    } else { raw_path };
    let mut head = format!("{} {} HTTP/1.1\r\n", method, path);
    let mut has_host = false;
    for (n, v) in &headers {
        if n.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        head.push_str(&format!("{}: {}\r\n", n, v));
    }
    if !has_host {
        if let Some(host) = uri.host() {
            head.push_str(&format!("Host: {}\r\n", host));
        }
    }
    if kind == "websocket" {
        if !headers.iter().any(|(n,_)| n.eq_ignore_ascii_case("connection")) { head.push_str("Connection: Upgrade\r\n"); }
        if !headers.iter().any(|(n,_)| n.eq_ignore_ascii_case("upgrade")) { head.push_str("Upgrade: websocket\r\n"); }
        if !headers.iter().any(|(n,_)| n.eq_ignore_ascii_case("sec-websocket-version")) { head.push_str("Sec-WebSocket-Version: 13\r\n"); }
    }
    head.push_str("\r\n");
    if origin.write_all(head.as_bytes()).await.is_err() {
        return;
    }

    // read origin response head
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = vec![0u8; 16 * 1024];
    let head_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        match origin.read(&mut tmp).await {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
        if buf.len() > 65536 {
            return;
        }
    };
    let head_text = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head_text.lines();
    let status: u16 = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(502);
    let resp_headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':').map(|(n, v)| (n.trim().to_string(), v.trim().to_string())))
        .collect();
    if debug || status >= 400 {
        eprintln!("origin status {} kind={}", status, kind);
    }
    let h2_status = if status == 101 { 200 } else { status };
    let resp = http::Response::builder()
        .status(h2_status)
        .header(HDR_RESP_META, "{\"src\":\"origin\"}")
        .header(HDR_RESP_HEADERS, serialize_headers(&resp_headers))
        .body(())
        .unwrap();
    let mut send = match respond.send_response(resp, false) {
        Ok(s) => s,
        Err(_) => return,
    };
    let rest = buf.split_off(head_end);
    if !rest.is_empty() {
        let _ = send_all(&mut send, Bytes::from(rest), false).await;
    }

    // bidirectional copy: request body -> origin, origin -> response body
    let (mut origin_read, mut origin_write) = origin.into_split();
    let up = tokio::spawn(async move {
        while let Some(Ok(data)) = recv.data().await {
            let len = data.len();
            if origin_write.write_all(&data).await.is_err() {
                break;
            }
            let _ = recv.flow_control().release_capacity(len);
        }
        let _ = origin_write.shutdown().await;
    });
    loop {
        let read = tokio::select! {
            r = origin_read.read(&mut tmp) => r,
            // stream reset or connection gone: don't hold an idle origin socket
            _ = std::future::poll_fn(|cx| send.poll_reset(cx)) => break,
        };
        match read {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if send_all(&mut send, Bytes::copy_from_slice(&tmp[..n]), false).await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = send_all(&mut send, Bytes::new(), true).await;
    up.abort();
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

mod capnp;
mod dns;
mod rpc;
mod token;

use bytes::Bytes;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
    edge: Option<SocketAddr>,
    dns_server: SocketAddr,
    region: String,
    conn_index: u8,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        token: std::env::var("TUNNEL_TOKEN").unwrap_or_default(),
        forward: None,
        edge: None,
        dns_server: "1.1.1.1:53".parse().unwrap(),
        region: String::new(),
        conn_index: 0,
    };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        let mut val = || it.next().ok_or_else(|| format!("{} needs a value", a));
        match a.as_str() {
            "--token" => args.token = val()?,
            "--forward" => args.forward = Some(val()?.parse().map_err(|_| "bad --forward addr")?),
            "--edge" => args.edge = Some(val()?.parse().map_err(|_| "bad --edge addr")?),
            "--dns" => args.dns_server = val()?.parse().map_err(|_| "bad --dns addr")?,
            "--region" => args.region = val()?,
            "--conn-index" => args.conn_index = val()?.parse().map_err(|_| "bad --conn-index")?,
            "-h" | "--help" => {
                println!("usage: argo-rust-poc --token <TOKEN> [--forward 127.0.0.1:PORT] [--edge IP:7844] [--dns 1.1.1.1:53] [--region us] [--conn-index 0]");
                println!("token also via TUNNEL_TOKEN env. Without --forward, data streams get an echo response.");
                std::process::exit(0);
            }
            other => return Err(format!("unknown arg {}", other)),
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

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("error: {}", e);
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let args = parse_args()?;
    let cred = Arc::new(token::parse_token(&args.token)?);
    eprintln!("tunnel {} account {}", token::format_uuid(&cred.tunnel_id), cred.account_tag);

    let edge = match args.edge {
        Some(e) => e,
        None => {
            let regions = dns::discover_edge(args.dns_server, &args.region).await?;
            eprintln!("discovered {} region(s), first: {:?}", regions.len(), regions[0]);
            regions[0][0]
        }
    };

    let tcp = tokio::net::TcpStream::connect(edge).await.map_err(|e| format!("connect edge {}: {}", edge, e))?;
    let local_ip = tcp.local_addr().ok().map(|a| match a.ip() {
        std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
        std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
    });
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config()?));
    let server_name = rustls::pki_types::ServerName::try_from(H2_EDGE_SNI).unwrap();
    let tls = connector.connect(server_name, tcp).await.map_err(|e| format!("tls handshake: {}", e))?;
    eprintln!("tls to {} ok, alpn={:?}", edge, tls.get_ref().1.alpn_protocol().map(|p| String::from_utf8_lossy(p).into_owned()));

    let mut h2conn = h2::server::Builder::new()
        .max_concurrent_streams(u32::MAX)
        .handshake(tls)
        .await
        .map_err(|e| format!("h2 handshake: {}", e))?;

    let (reg_tx, reg_rx) = tokio::sync::oneshot::channel::<Result<String, String>>();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let mut reg_tx = Some(reg_tx);
    let forward = args.forward;
    let conn_index = args.conn_index;

    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        eprintln!("ctrl-c, unregistering");
        let _ = shutdown_tx.send(true);
    });

    let mut reg_rx = reg_rx;
    let mut registered = false;
    loop {
        tokio::select! {
            accepted = h2conn.accept() => {
                match accepted {
                    Some(Ok((req, respond))) => {
                        let upgrade = req.headers().get(HDR_UPGRADE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                        let is_tcp = req.headers().contains_key(HDR_TCP_SRC);
                        if upgrade == "control-stream" {
                            let cred = cred.clone();
                            let tx = reg_tx.take();
                            let rx = shutdown_rx.clone();
                            let lip = local_ip.clone();
                            tokio::spawn(async move {
                                control_stream(req, respond, cred, conn_index, lip, tx, rx).await;
                            });
                        } else if upgrade == "update-configuration" {
                            tokio::spawn(async move { config_stream(req, respond).await; });
                        } else {
                            let kind = if upgrade == "websocket" { "websocket" } else if is_tcp { "tcp" } else { "http" };
                            tokio::spawn(async move { data_stream(req, respond, forward, kind).await; });
                        }
                    }
                    Some(Err(e)) => return Err(format!("h2 accept: {}", e)),
                    None => return Err("edge closed h2 connection".into()),
                }
            }
            res = &mut reg_rx, if !registered => {
                registered = true;
                match res {
                    Ok(Ok(info)) => eprintln!("registered: {}", info),
                    Ok(Err(e)) => return Err(format!("registration failed: {}", e)),
                    Err(_) => return Err("control stream ended before registration".into()),
                }
            }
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

async fn control_stream(
    req: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    cred: Arc<token::Credentials>,
    conn_index: u8,
    local_ip: Option<Vec<u8>>,
    reg_tx: Option<tokio::sync::oneshot::Sender<Result<String, String>>>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    let resp = http::Response::builder().status(200).body(()).unwrap();
    let mut send = match respond.send_response(resp, false) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("control-stream respond: {}", e);
            return;
        }
    };
    let mut recv = req.into_body();

    let opts = rpc::RegisterOptions {
        conn_index,
        connector_id: token::random_uuid(),
        features: &["serialized_headers", "allow_remote_config"],
        version: "argo-rust-poc",
        arch: ARCH,
        origin_local_ip: local_ip,
        num_previous_attempts: 0,
    };
    if let Err(e) = send_all(&mut send, Bytes::from(rpc::bootstrap_message(0)), false).await {
        eprintln!("send bootstrap: {}", e);
        return;
    }
    if let Err(e) = send_all(&mut send, Bytes::from(rpc::register_call_message(1, &cred, &opts)), false).await {
        eprintln!("send register call: {}", e);
        return;
    }

    let mut buf: Vec<u8> = Vec::new();
    let mut reg_tx = reg_tx;
    loop {
        tokio::select! {
            chunk = recv.data() => {
                match chunk {
                    Some(Ok(data)) => {
                        let len = data.len();
                        buf.extend_from_slice(&data);
                        let _ = recv.flow_control().release_capacity(len);
                        while let Some(flen) = capnp::framed_len(&buf) {
                            if buf.len() < flen { break; }
                            let msg: Vec<u8> = buf.drain(..flen).collect();
                            match rpc::parse_return(&msg, 1) {
                                Ok(Some(rpc::RegistrationOutcome::Connected { connection_id, location, remotely_managed })) => {
                                    let info = format!("location={} connection={} remotely_managed={}",
                                        location, token::format_uuid(&connection_id), remotely_managed);
                                    if let Some(tx) = reg_tx.take() { let _ = tx.send(Ok(info)); }
                                    let _ = send_all(&mut send, Bytes::from(rpc::finish_message(1)), false).await;
                                }
                                Ok(Some(rpc::RegistrationOutcome::Error { cause, retry_after_ns, should_retry })) => {
                                    let info = format!("cause={} should_retry={} retry_after_ns={}", cause, should_retry, retry_after_ns);
                                    if let Some(tx) = reg_tx.take() { let _ = tx.send(Err(info)); }
                                    return;
                                }
                                Ok(None) => {}
                                Err(e) => {
                                    if let Some(tx) = reg_tx.take() { let _ = tx.send(Err(e.clone())); }
                                    eprintln!("control rpc: {}", e);
                                    return;
                                }
                            }
                        }
                    }
                    Some(Err(e)) => { eprintln!("control recv: {}", e); return; }
                    None => { eprintln!("control stream closed by edge"); return; }
                }
            }
            _ = shutdown_rx.changed() => {
                let _ = send_all(&mut send, Bytes::from(rpc::unregister_call_message(2)), false).await;
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                let _ = send_all(&mut send, Bytes::from(rpc::finish_message(2)), true).await;
                std::process::exit(0);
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
    eprintln!("data stream [{}] {} {} headers={:?}", kind, method, uri, headers.iter().map(|(n,_)| n.as_str()).collect::<Vec<_>>());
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
    let mut tmp = [0u8; 8192];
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
    eprintln!("origin status {} kind={}", status, kind);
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
        match origin_read.read(&mut tmp).await {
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

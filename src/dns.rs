//! Minimal DNS SRV + A/AAAA client over UDP (edge discovery).

use std::net::{IpAddr, SocketAddr};

pub fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    out.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    out
}

fn read_name(msg: &[u8], mut at: usize) -> Result<(String, usize), String> {
    let mut name = String::new();
    let mut jumped = false;
    let mut next = at;
    let mut jumps = 0;
    loop {
        let len = *msg.get(at).ok_or("dns name overrun")? as usize;
        if len == 0 {
            if !jumped {
                next = at + 1;
            }
            break;
        }
        if len & 0xc0 == 0xc0 {
            let b2 = *msg.get(at + 1).ok_or("dns pointer overrun")? as usize;
            if !jumped {
                next = at + 2;
            }
            at = ((len & 0x3f) << 8) | b2;
            jumped = true;
            jumps += 1;
            if jumps > 16 {
                return Err("dns pointer loop".into());
            }
            continue;
        }
        let label = msg.get(at + 1..at + 1 + len).ok_or("dns label overrun")?;
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(label));
        at += 1 + len;
    }
    Ok((name, next))
}

pub struct Record {
    pub rtype: u16,
    pub rdata_at: usize,
    pub rdata_len: usize,
}

pub fn parse_answers(msg: &[u8]) -> Result<Vec<Record>, String> {
    if msg.len() < 12 {
        return Err("short dns message".into());
    }
    let qd = u16::from_be_bytes(msg[4..6].try_into().unwrap()) as usize;
    let an = u16::from_be_bytes(msg[6..8].try_into().unwrap()) as usize;
    let mut at = 12;
    for _ in 0..qd {
        let (_, next) = read_name(msg, at)?;
        at = next + 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        let (_, next) = read_name(msg, at)?;
        at = next;
        if at + 10 > msg.len() {
            return Err("dns rr overrun".into());
        }
        let rtype = u16::from_be_bytes(msg[at..at + 2].try_into().unwrap());
        let rdlen = u16::from_be_bytes(msg[at + 8..at + 10].try_into().unwrap()) as usize;
        if at + 10 + rdlen > msg.len() {
            return Err("dns rdata overrun".into());
        }
        out.push(Record { rtype, rdata_at: at + 10, rdata_len: rdlen });
        at += 10 + rdlen;
    }
    Ok(out)
}

/// SRV rdata: priority, weight, port, target.
pub fn parse_srv(msg: &[u8], rec: &Record) -> Result<(u16, String), String> {
    let at = rec.rdata_at;
    if rec.rdata_len < 7 {
        return Err("short srv rdata".into());
    }
    let port = u16::from_be_bytes(msg[at + 4..at + 6].try_into().unwrap());
    let (target, _) = read_name(msg, at + 6)?;
    Ok((port, target))
}

pub fn parse_ip(msg: &[u8], rec: &Record) -> Option<IpAddr> {
    let data = msg.get(rec.rdata_at..rec.rdata_at + rec.rdata_len)?;
    match (rec.rtype, data.len()) {
        (1, 4) => Some(IpAddr::from(<[u8; 4]>::try_from(data).ok()?)),
        (28, 16) => Some(IpAddr::from(<[u8; 16]>::try_from(data).ok()?)),
        _ => None,
    }
}

async fn query(server: SocketAddr, name: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let sock = tokio::net::UdpSocket::bind(if server.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" })
        .await
        .map_err(|e| e.to_string())?;
    sock.connect(server).await.map_err(|e| e.to_string())?;
    let id = (std::process::id() & 0xffff) as u16;
    sock.send(&build_query(id, name, qtype)).await.map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(std::time::Duration::from_secs(5), sock.recv(&mut buf))
        .await
        .map_err(|_| "dns timeout")?
        .map_err(|e| e.to_string())?;
    buf.truncate(n);
    Ok(buf)
}

/// Discover edge addresses: SRV _v2-origintunneld._tcp.argotunnel.com, then A/AAAA per target.
/// Returns one Vec per SRV record (region), like sing-cloudflared.
pub async fn discover_edge(server: SocketAddr, region: &str) -> Result<Vec<Vec<SocketAddr>>, String> {
    let service = if region.is_empty() {
        "_v2-origintunneld._tcp.argotunnel.com".to_string()
    } else {
        format!("_{}-v2-origintunneld._tcp.argotunnel.com", region)
    };
    let msg = query(server, &service, 33).await?;
    let records = parse_answers(&msg)?;
    let mut regions = Vec::new();
    for rec in records.iter().filter(|r| r.rtype == 33) {
        let (port, target) = parse_srv(&msg, rec)?;
        let mut addrs = Vec::new();
        for qtype in [1u16, 28] {
            if let Ok(m) = query(server, &target, qtype).await {
                if let Ok(recs) = parse_answers(&m) {
                    for r in &recs {
                        if let Some(ip) = parse_ip(&m, r) {
                            addrs.push(SocketAddr::new(ip, port));
                        }
                    }
                }
            }
        }
        if !addrs.is_empty() {
            regions.push(addrs);
        }
    }
    if regions.is_empty() {
        return Err("no edge addresses found".into());
    }
    Ok(regions)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_and_parse() {
        let q = build_query(0x1234, "_v2-origintunneld._tcp.argotunnel.com", 33);
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        assert_eq!(q[12], 17); // "_v2-origintunneld" len
        // synthetic response: 1 question, 1 SRV answer with compression pointer
        let mut msg = Vec::new();
        msg.extend_from_slice(&0x1234u16.to_be_bytes());
        msg.extend_from_slice(&0x8180u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&[0, 0, 0, 0]);
        msg.extend_from_slice(&q[12..]);
        msg.extend_from_slice(&[0xc0, 0x0c]); // name pointer
        msg.extend_from_slice(&33u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&300u32.to_be_bytes());
        let target = b"\x03ord\x0aargotunnel\x03com\x00";
        msg.extend_from_slice(&((6 + target.len()) as u16).to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes()); // priority
        msg.extend_from_slice(&1u16.to_be_bytes()); // weight
        msg.extend_from_slice(&7844u16.to_be_bytes()); // port
        msg.extend_from_slice(target);
        let recs = parse_answers(&msg).unwrap();
        assert_eq!(recs.len(), 1);
        let (port, target) = parse_srv(&msg, &recs[0]).unwrap();
        assert_eq!(port, 7844);
        assert_eq!(target, "ord.argotunnel.com");
    }
}

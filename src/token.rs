//! Tunnel token parsing: base64(JSON {"a","s","t"}) and helpers.

pub struct Credentials {
    pub account_tag: String,
    pub tunnel_secret: Vec<u8>,
    pub tunnel_id: [u8; 16],
}

pub fn b64_decode(input: &str) -> Result<Vec<u8>, String> {
    fn val(c: u8) -> Result<u32, String> {
        Ok(match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a' + 26) as u32,
            b'0'..=b'9' => (c - b'0' + 52) as u32,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return Err(format!("bad base64 char {}", c as char)),
        })
    }
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace() && *b != b'=').collect();
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        if chunk.len() == 1 {
            return Err("bad base64 length".into());
        }
        let mut acc: u32 = 0;
        for (i, c) in chunk.iter().enumerate() {
            acc |= val(*c)? << (18 - 6 * i);
        }
        out.push((acc >> 16) as u8);
        if chunk.len() > 2 {
            out.push((acc >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(acc as u8);
        }
    }
    Ok(out)
}

pub fn b64_encode_raw(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let mut acc: u32 = 0;
        for (i, b) in chunk.iter().enumerate() {
            acc |= (*b as u32) << (16 - 8 * i);
        }
        out.push(T[(acc >> 18) as usize & 63] as char);
        out.push(T[(acc >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(T[(acc >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(T[acc as usize & 63] as char);
        }
    }
    out
}

fn json_string_field(json: &str, key: &str) -> Result<String, String> {
    let pat = format!("\"{}\"", key);
    let at = json.find(&pat).ok_or_else(|| format!("missing field {}", key))?;
    let rest = &json[at + pat.len()..];
    let colon = rest.find(':').ok_or("bad json")?;
    let rest = rest[colon + 1..].trim_start();
    if !rest.starts_with('"') {
        return Err(format!("field {} not a string", key));
    }
    let mut out = String::new();
    let mut chars = rest[1..].chars();
    loop {
        match chars.next() {
            None => return Err("unterminated json string".into()),
            Some('"') => break,
            Some('\\') => match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some(c) => out.push(c),
                None => return Err("bad escape".into()),
            },
            Some(c) => out.push(c),
        }
    }
    Ok(out)
}

pub fn parse_uuid(s: &str) -> Result<[u8; 16], String> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return Err("bad uuid".into());
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| "bad uuid hex")?;
    }
    Ok(out)
}

pub fn format_uuid(b: &[u8]) -> String {
    if b.len() != 16 {
        return format!("{:?}", b);
    }
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

pub fn parse_token(token: &str) -> Result<Credentials, String> {
    let raw = b64_decode(token.trim())?;
    let json = String::from_utf8(raw).map_err(|_| "token json not utf8")?;
    let account_tag = json_string_field(&json, "a")?;
    let secret_b64 = json_string_field(&json, "s")?;
    let tunnel_id = parse_uuid(&json_string_field(&json, "t")?)?;
    let tunnel_secret = b64_decode(&secret_b64)?;
    Ok(Credentials { account_tag, tunnel_secret, tunnel_id })
}

/// Random UUIDv4-ish from /dev/urandom (connector id, no crypto need).
pub fn random_uuid() -> [u8; 16] {
    let mut b = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = f.read_exact(&mut b);
    }
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64_roundtrip() {
        for data in [&b""[..], b"f", b"fo", b"foo", b"hello world", &[0xff, 0x00, 0x7f]] {
            assert_eq!(b64_decode(&b64_encode_raw(data)).unwrap(), data);
        }
        assert_eq!(b64_decode("aGVsbG8=").unwrap(), b"hello");
    }

    #[test]
    fn token_parse() {
        // {"a":"acct123","s":"c2VjcmV0","t":"123e4567-e89b-12d3-a456-426614174000"}
        let json = r#"{"a":"acct123","s":"c2VjcmV0","t":"123e4567-e89b-12d3-a456-426614174000"}"#;
        let mut token = b64_encode_raw(json.as_bytes());
        while token.len() % 4 != 0 {
            token.push('=');
        }
        let cred = parse_token(&token).unwrap();
        assert_eq!(cred.account_tag, "acct123");
        assert_eq!(cred.tunnel_secret, b"secret");
        assert_eq!(format_uuid(&cred.tunnel_id), "123e4567-e89b-12d3-a456-426614174000");
    }
}

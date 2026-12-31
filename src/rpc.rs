//! Capnp RPC registration messages (Bootstrap / Call / Return / Finish)
//! and tunnelrpc registerConnection params/response. Layouts in NOTES.md.

use crate::capnp::{Builder, Reader};
use crate::token::Credentials;

pub const REGISTRATION_INTERFACE_ID: u64 = 0xf716_95ec_7fe8_5497;

pub fn bootstrap_message(question_id: u32) -> Vec<u8> {
    let mut b = Builder::new();
    let msg = b.struct_(1, 1);
    b.set_root(msg, 1, 1);
    b.set_u16(msg, 0, 8); // Message.bootstrap
    let boot = b.struct_(1, 1);
    b.set_struct_ptr(msg + 1, boot, 1, 1);
    b.set_u32(boot, 0, question_id);
    b.finish()
}

fn call_message(question_id: u32, method_id: u16, build_params: impl Fn(&mut Builder, usize)) -> Vec<u8> {
    let mut b = Builder::new();
    let msg = b.struct_(1, 1);
    b.set_root(msg, 1, 1);
    b.set_u16(msg, 0, 2); // Message.call
    let call = b.struct_(3, 3);
    b.set_struct_ptr(msg + 1, call, 3, 3);
    b.set_u32(call, 0, question_id);
    b.set_u64(call, 1, REGISTRATION_INTERFACE_ID);
    b.set_u16(call, 2, method_id);
    // sendResultsTo discriminant u16@3 = 0 (caller), already zero
    // target = promisedAnswer{questionId: 0} (bootstrap answer)
    let target = b.struct_(1, 1);
    b.set_struct_ptr(call + 3, target, 1, 1);
    b.set_u16(target, 2, 1); // promisedAnswer
    let promised = b.struct_(1, 1);
    b.set_struct_ptr(target + 1, promised, 1, 1);
    b.set_u32(promised, 0, 0);
    // params payload
    let payload = b.struct_(0, 2);
    b.set_struct_ptr(call + 4, payload, 0, 2);
    build_params(&mut b, payload);
    b.finish()
}

pub struct RegisterOptions<'a> {
    pub conn_index: u8,
    pub connector_id: [u8; 16],
    pub features: &'a [&'a str],
    pub version: &'a str,
    pub arch: &'a str,
    pub origin_local_ip: Option<Vec<u8>>,
    pub num_previous_attempts: u8,
}

pub fn register_call_message(question_id: u32, cred: &Credentials, opts: &RegisterOptions) -> Vec<u8> {
    call_message(question_id, 0, |b, payload| {
        // Params: data 8B, ptrs auth/tunnelId/options
        let params = b.struct_(1, 3);
        b.set_struct_ptr(payload, params, 1, 3);
        b.set_u8(params, 0, opts.conn_index);
        // TunnelAuth: ptrs accountTag/tunnelSecret
        let auth = b.struct_(0, 2);
        b.set_struct_ptr(params + 1, auth, 0, 2);
        b.set_text(auth, &cred.account_tag);
        b.set_data(auth + 1, &cred.tunnel_secret);
        b.set_data(params + 2, &cred.tunnel_id);
        // ConnectionOptions: data 8B, ptrs client/originLocalIp
        let options = b.struct_(1, 2);
        b.set_struct_ptr(params + 3, options, 1, 2);
        b.set_u8(options, 2, opts.num_previous_attempts);
        // ClientInfo: ptrs clientId/features/version/arch
        let client = b.struct_(0, 4);
        b.set_struct_ptr(options + 1, client, 0, 4);
        b.set_data(client, &opts.connector_id);
        b.set_text_list(client + 1, opts.features);
        b.set_text(client + 2, opts.version);
        b.set_text(client + 3, opts.arch);
        if let Some(ip) = &opts.origin_local_ip {
            b.set_data(options + 2, ip);
        }
    })
}

pub fn unregister_call_message(question_id: u32) -> Vec<u8> {
    call_message(question_id, 1, |b, payload| {
        let params = b.struct_(0, 0);
        b.set_struct_ptr(payload, params, 0, 0);
    })
}

pub fn finish_message(question_id: u32) -> Vec<u8> {
    let mut b = Builder::new();
    let msg = b.struct_(1, 1);
    b.set_root(msg, 1, 1);
    b.set_u16(msg, 0, 4); // Message.finish
    let fin = b.struct_(1, 0);
    b.set_struct_ptr(msg + 1, fin, 1, 0);
    b.set_u32(fin, 0, question_id);
    // releaseResultCaps / requireEarlyCancellationWorkaround default true:
    // stored bits are XOR with default, zero = true. Leave zero.
    b.finish()
}

#[derive(Debug)]
pub enum RegistrationOutcome {
    Connected { connection_id: Vec<u8>, location: String, remotely_managed: bool },
    Error { cause: String, retry_after_ns: i64, should_retry: bool },
}

/// Parse one RPC message; if it is Return for `answer_id`, decode the
/// ConnectionResponse inside. Returns Ok(None) for other messages.
pub fn parse_return(buf: &[u8], answer_id: u32) -> Result<Option<RegistrationOutcome>, String> {
    let r = Reader::parse(buf)?;
    let msg = r.root()?;
    match r.u16(msg, 0) {
        3 => {} // return
        1 => return Err("rpc abort".into()),
        _ => return Ok(None), // nothing else matters to us
    }
    let ret = r.ptr_struct(msg, 0)?.ok_or("return without body")?;
    if r.u32(ret, 0) != answer_id {
        return Ok(None);
    }
    match r.u16(ret, 3) {
        0 => {} // results
        1 => {
            let exc = r.ptr_struct(ret, 0)?.ok_or("exception without body")?;
            let reason = r.ptr_text(exc, 0)?.unwrap_or_default();
            return Err(format!("rpc exception: {}", reason));
        }
        2 => return Err("rpc call canceled".into()),
        other => return Err(format!("unexpected return discriminant {}", other)),
    }
    let payload = r.ptr_struct(ret, 0)?.ok_or("return without payload")?;
    let results = r.ptr_struct(payload, 0)?.ok_or("return without results")?;
    let response = r.ptr_struct(results, 0)?.ok_or("results without ConnectionResponse")?;
    match r.u16(response, 0) {
        0 => {
            let err = r.ptr_struct(response, 0)?.ok_or("error without body")?;
            Ok(Some(RegistrationOutcome::Error {
                cause: r.ptr_text(err, 0)?.unwrap_or_default(),
                retry_after_ns: r.i64(err, 0),
                should_retry: r.bool_bit(err, 64, false),
            }))
        }
        1 => {
            let det = r.ptr_struct(response, 0)?.ok_or("details without body")?;
            Ok(Some(RegistrationOutcome::Connected {
                connection_id: r.ptr_bytes(det, 0)?.unwrap_or(&[]).to_vec(),
                location: r.ptr_text(det, 1)?.unwrap_or_default(),
                remotely_managed: r.bool_bit(det, 0, false),
            }))
        }
        other => Err(format!("unexpected ConnectionResponse discriminant {}", other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capnp::framed_len;

    fn cred() -> Credentials {
        Credentials {
            account_tag: "acct".into(),
            tunnel_secret: b"secret".to_vec(),
            tunnel_id: [7u8; 16],
        }
    }

    #[test]
    fn register_call_layout() {
        let opts = RegisterOptions {
            conn_index: 0,
            connector_id: [9u8; 16],
            features: &["serialized_headers", "allow_remote_config"],
            version: "argo-rust-poc",
            arch: "linux_amd64",
            origin_local_ip: Some(vec![192, 168, 1, 2]),
            num_previous_attempts: 0,
        };
        let msg = register_call_message(1, &cred(), &opts);
        assert_eq!(framed_len(&msg), Ok(Some(msg.len())));
        let r = Reader::parse(&msg).unwrap();
        let root = r.root().unwrap();
        assert_eq!(r.u16(root, 0), 2); // call
        let call = r.ptr_struct(root, 0).unwrap().unwrap();
        assert_eq!(r.u32(call, 0), 1);
        assert_eq!(r.u64(call, 1), REGISTRATION_INTERFACE_ID);
        assert_eq!(r.u16(call, 2), 0); // registerConnection
        let target = r.ptr_struct(call, 0).unwrap().unwrap();
        assert_eq!(r.u16(target, 2), 1); // promisedAnswer
        let payload = r.ptr_struct(call, 1).unwrap().unwrap();
        let params = r.ptr_struct(payload, 0).unwrap().unwrap();
        let auth = r.ptr_struct(params, 0).unwrap().unwrap();
        assert_eq!(r.ptr_text(auth, 0).unwrap().unwrap(), "acct");
        assert_eq!(r.ptr_bytes(auth, 1).unwrap().unwrap(), b"secret");
        assert_eq!(r.ptr_bytes(params, 1).unwrap().unwrap(), &[7u8; 16]);
        let options = r.ptr_struct(params, 2).unwrap().unwrap();
        assert_eq!(r.ptr_bytes(options, 1).unwrap().unwrap(), &[192, 168, 1, 2]);
        let client = r.ptr_struct(options, 0).unwrap().unwrap();
        assert_eq!(r.ptr_bytes(client, 0).unwrap().unwrap(), &[9u8; 16]);
        assert_eq!(r.ptr_text(client, 2).unwrap().unwrap(), "argo-rust-poc");
    }

    /// Build a fake edge Return(ConnectionDetails) and parse it back.
    #[test]
    fn parse_return_connected() {
        let mut b = Builder::new();
        let msg = b.struct_(1, 1);
        b.set_root(msg, 1, 1);
        b.set_u16(msg, 0, 3); // return
        let ret = b.struct_(2, 1);
        b.set_struct_ptr(msg + 1, ret, 2, 1);
        b.set_u32(ret, 0, 1); // answerId
        let payload = b.struct_(0, 2);
        b.set_struct_ptr(ret + 2, payload, 0, 2);
        let results = b.struct_(0, 1);
        b.set_struct_ptr(payload, results, 0, 1);
        let response = b.struct_(1, 1);
        b.set_struct_ptr(results, response, 1, 1);
        b.set_u16(response, 0, 1); // connectionDetails
        let det = b.struct_(1, 2);
        b.set_struct_ptr(response + 1, det, 1, 2);
        b.set_bool(det, 0, true);
        b.set_data(det + 1, &[3u8; 16]);
        b.set_text(det + 2, "ORD");
        let buf = b.finish();
        match parse_return(&buf, 1).unwrap().unwrap() {
            RegistrationOutcome::Connected { connection_id, location, remotely_managed } => {
                assert_eq!(connection_id, vec![3u8; 16]);
                assert_eq!(location, "ORD");
                assert!(remotely_managed);
            }
            other => panic!("unexpected {:?}", other),
        }
        assert!(parse_return(&buf, 99).unwrap().is_none());
    }

    #[test]
    fn bootstrap_and_finish() {
        for (buf, disc) in [(bootstrap_message(0), 8), (finish_message(1), 4)] {
            let r = Reader::parse(&buf).unwrap();
            assert_eq!(r.u16(r.root().unwrap(), 0), disc);
        }
    }
}

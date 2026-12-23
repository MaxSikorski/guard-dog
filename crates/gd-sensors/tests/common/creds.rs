//! The macaroon and rune builders, copied unchanged from
//! `crates/gd-core/tests/privilege.rs` (made public for the sensor tests),
//! so the credentials under test come from a second, independent writer.

// ---------------------------------------------------------------- encoders

pub fn varint(mut n: u64, out: &mut Vec<u8>) {
    loop {
        let low = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(low);
            return;
        }
        out.push(low | 0x80);
    }
}

pub fn pb_bytes(field: u64, data: &[u8], out: &mut Vec<u8>) {
    varint(field << 3 | 2, out);
    varint(data.len() as u64, out);
    out.extend_from_slice(data);
}

pub fn pb_op(entity: &str, actions: &[&str]) -> Vec<u8> {
    let mut op = Vec::new();
    pb_bytes(1, entity.as_bytes(), &mut op);
    for action in actions {
        pb_bytes(2, action.as_bytes(), &mut op);
    }
    op
}

pub const NONCE: &[u8] = b"CANARYNONCE-0123";
pub const STORAGE_ID: &[u8] = b"canary-storage-id";

/// LND's macaroon identifier: version 3, then the protobuf.
pub fn lnd_id(ops: &[(&str, &[&str])]) -> Vec<u8> {
    let mut id = vec![3u8];
    pb_bytes(1, NONCE, &mut id);
    pb_bytes(2, STORAGE_ID, &mut id);
    for (entity, actions) in ops {
        pb_bytes(3, &pb_op(entity, actions), &mut id);
    }
    id
}

/// Macaroon v2 binary: version, [location] identifier EOS, caveats (each
/// ended by EOS), EOS, signature.
pub fn macaroon_bytes(id: &[u8], first_party: &[&[u8]], third_party: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut m = vec![2u8];
    m.push(1);
    varint(3, &mut m);
    m.extend_from_slice(b"lnd");
    m.push(2);
    varint(id.len() as u64, &mut m);
    m.extend_from_slice(id);
    m.push(0);
    for caveat in first_party {
        m.push(2);
        varint(caveat.len() as u64, &mut m);
        m.extend_from_slice(caveat);
        m.push(0);
    }
    for (cid, vid) in third_party {
        m.push(2);
        varint(cid.len() as u64, &mut m);
        m.extend_from_slice(cid);
        m.push(4);
        varint(vid.len() as u64, &mut m);
        m.extend_from_slice(vid);
        m.push(0);
    }
    m.push(0);
    m.push(6);
    varint(32, &mut m);
    m.extend_from_slice(&[0xA5; 32]);
    m
}

pub fn mac(ops: &[(&str, &[&str])]) -> Vec<u8> {
    macaroon_bytes(&lnd_id(ops), &[], &[])
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub const ENTITIES: [&str; 9] = [
    "onchain", "offchain", "address", "message", "peers", "info", "invoices", "signer", "macaroon",
];

pub fn admin_ops() -> Vec<(&'static str, &'static [&'static str])> {
    let mut ops: Vec<(&str, &[&str])> = ENTITIES
        .iter()
        .map(|e| (*e, &["read", "write"][..]))
        .collect();
    ops.push(("macaroon", &["generate"]));
    ops
}

pub fn readonly_ops() -> Vec<(&'static str, &'static [&'static str])> {
    ENTITIES.iter().map(|e| (*e, &["read"][..])).collect()
}

pub const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn b64url(data: &[u8], pad: bool) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, b)| acc | (*b as u32) << (16 - 8 * i));
        let chars = chunk.len() + 1;
        for i in 0..chars {
            out.push(B64[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
        if pad {
            for _ in chars..4 {
                out.push('=');
            }
        }
    }
    out
}

pub const RUNE_STATE: [u8; 32] = *b"CANARYSTATE-0123456789abcdefghij";

pub fn rune_text(restrictions: &str, pad: bool) -> String {
    let mut raw = RUNE_STATE.to_vec();
    raw.extend_from_slice(restrictions.as_bytes());
    b64url(&raw, pad)
}

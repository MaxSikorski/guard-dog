pub(crate) fn encode(bytes: &[u8], out: &mut Vec<u8>) {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let digit = |value: u8| ALPHABET.get(usize::from(value)).copied().unwrap_or(b'=');
    for chunk in bytes.chunks(3) {
        let a = chunk.first().copied().unwrap_or_default();
        let b = chunk.get(1).copied().unwrap_or_default();
        let c = chunk.get(2).copied().unwrap_or_default();
        out.push(digit(a >> 2));
        out.push(digit(((a & 3) << 4) | (b >> 4)));
        out.push(if chunk.len() > 1 {
            digit(((b & 15) << 2) | (c >> 6))
        } else {
            b'='
        });
        out.push(if chunk.len() > 2 { digit(c & 63) } else { b'=' });
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn basic_encoding_matches_rfc4648_vectors() {
        for (bytes, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            let mut out = Vec::new();
            super::encode(bytes.as_bytes(), &mut out);
            assert_eq!(out, encoded.as_bytes());
        }
    }
}

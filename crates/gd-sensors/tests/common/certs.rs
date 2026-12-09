pub fn cert_pair(name: &str) -> (Vec<u8>, Vec<u8>) {
    let pair = rcgen::generate_simple_self_signed(vec![name.to_owned()]).unwrap();
    (pair.cert.der().to_vec(), pair.signing_key.serialize_der())
}

use gd_core::signed::{SignatureCheck, verify};

fn main() {
    let message: &[u8] = b"x";
    // Even a checker that accepts everything needs a pinned policy.
    let _ = verify(message, |_, _, _| SignatureCheck::Valid);
}

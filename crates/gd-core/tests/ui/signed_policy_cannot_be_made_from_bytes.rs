use gd_core::signed::Policy;

fn main() {
    let message: &[u8] = b"x";
    // The message cannot supply its own verification policy.
    let _policy = Policy::from(message);
}

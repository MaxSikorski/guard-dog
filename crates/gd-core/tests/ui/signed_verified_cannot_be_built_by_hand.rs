use gd_core::signed::Verified;

fn main() {
    // Only verify can construct a Verified value.
    let _verified = Verified {
        signed: b"x",
        payload: b"x",
        unchecked: 0,
    };
}

use gd_core::signed::{Algorithm, Context, KeyId, Policy, Signer, verify};

fn main() {
    let Ok(context) = Context::new("gd-test/v1") else {
        return;
    };
    let signer = Signer::new(Algorithm::Secp256k1Bip340, KeyId::new([0x11; 32]));
    let Ok(policy) = Policy::new(context, &[signer]) else {
        return;
    };
    // A boolean cannot distinguish a bad signature from an unsupported algorithm.
    let _ = verify(&policy, &[], |_, _, _| true);
}

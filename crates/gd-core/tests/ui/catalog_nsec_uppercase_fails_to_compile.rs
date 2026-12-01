// A catalog file with an all-upper-case Nostr secret key (Bech32 may be spelled in
// either case) fails the build itself. The key is synthetic, made from the Bech32
// alphabet, and assembled from pieces.
const TEXT: &str = concat!(
    "format = 1\nsummary = \"",
    "NSEC1",
    "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L",
    "QPZRY9X8GF2TVDW0S3JN54KHCE",
    "\"\n"
);

const _: () = assert!(
    gd_core::catalog::raw_credential_line(TEXT) == 0,
    "credential-shaped line"
);

fn main() {}

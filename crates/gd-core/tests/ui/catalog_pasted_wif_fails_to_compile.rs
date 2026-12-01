// Round 21 (AG3): a pasted WIF in a comment fails the build itself.
// The fake body is assembled from pieces.
const TEXT: &str = concat!(
    "format = 1\n# ",
    "K",
    "QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ",
    "\n"
);

const _: () = assert!(
    gd_core::catalog::raw_credential_line(TEXT) == 0,
    "credential-shaped line"
);

fn main() {}

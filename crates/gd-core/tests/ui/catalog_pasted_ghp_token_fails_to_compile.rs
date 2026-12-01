// Round 20 (AD3): a plainly pasted GitHub token in a quoted value, all one lower-case run, fails
// the build itself. The token is a fake body assembled from pieces.
const TEXT: &str = concat!(
    "format = 1\nsummary = \"",
    "gh",
    "p_",
    "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
    "\"\n"
);

const _: () = assert!(
    gd_core::catalog::raw_credential_line(TEXT) == 0,
    "credential-shaped line"
);

fn main() {}

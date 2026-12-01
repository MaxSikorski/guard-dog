// A catalog file with a synthetic 64-hex key split over two trailing comments, one
// after `name = "LND"` and one after a string holding a `#`, fails the build itself:
// the comment stream is built from the comments the TOML lexer finds, so the `#`
// inside the string is string content and the two halves join into one 64-hex run.
const TEXT: &str = concat!(
    "format = 1\nname = \"LND\" # ",
    "0123456789abcdef0123456789abcdef",
    "\nsummary = \"Issue #1\" # ",
    "0123456789abcdef0123456789abcdef",
    "\n"
);

const _: () = assert!(
    gd_core::catalog::raw_credential_line(TEXT) == 0,
    "credential-shaped line"
);

fn main() {}

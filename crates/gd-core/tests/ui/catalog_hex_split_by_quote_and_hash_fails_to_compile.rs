// A catalog file with a synthetic 64-hex key split in two, the first 32 digits in a
// quoted value and the last 32 in the comment after it, fails the build itself: the
// byte layer joins hex pieces over any separator, so the closing quote and the `#`
// do not hide the key. The digits are synthetic.
const TEXT: &str = concat!(
    "format = 1\nsummary = \"",
    "0123456789abcdef0123456789abcdef",
    "\" # ",
    "0123456789abcdef0123456789abcdef",
    "\n"
);

const _: () = assert!(
    gd_core::catalog::raw_credential_line(TEXT) == 0,
    "credential-shaped line"
);

fn main() {}

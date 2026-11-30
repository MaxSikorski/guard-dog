// A catalog file with a 12-word seed phrase split inside a word by a TOML
// line-ending backslash fails the build itself. These are public test words.
const TEXT: &str = concat!(
    "format = 1\nlicence = \"\"\"abandon ability able about above ab\\\n",
    "sent absorb abstract absurd abuse access accident\"\"\"\n"
);

const _: () = assert!(
    gd_core::catalog::raw_credential_line(TEXT) == 0,
    "credential-shaped line"
);

fn main() {}

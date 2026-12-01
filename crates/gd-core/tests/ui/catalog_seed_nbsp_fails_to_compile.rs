// A catalog file with a 12-word seed phrase whose sixth and seventh words are split
// by a no-break space fails the build itself. These are public test words.
const TEXT: &str =
    "format = 1\nnote = \"abandon ability able about above absent\u{a0}absorb abstract absurd abuse access accident\"\n";

const _: () = assert!(
    gd_core::catalog::raw_credential_line(TEXT) == 0,
    "credential-shaped line"
);

fn main() {}

// A catalog file with a 12-word seed phrase, two spaces between two words and a full
// stop after the last, fails the build itself. These are public test words.
const TEXT: &str =
    "format = 1\nsummary = \"abandon ability able about above absent  absorb abstract absurd abuse access accident.\"\n";

const _: () = assert!(
    gd_core::catalog::raw_credential_line(TEXT) == 0,
    "credential-shaped line"
);

fn main() {}

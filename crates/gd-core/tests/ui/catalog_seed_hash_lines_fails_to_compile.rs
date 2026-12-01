// A catalog file with a 12-word seed phrase written as `#`-led lines inside a
// triple-quoted value fails the build itself: `#` separates words, so the two lines
// are one run. The words are the public test list, never a real phrase.
const TEXT: &str = concat!(
    "format = 1\nsummary = \"\"\"\n",
    "# abandon ability able about above absent\n",
    "# absorb abstract absurd abuse access accident\n",
    "\"\"\"\n"
);

const _: () = assert!(
    gd_core::catalog::raw_credential_line(TEXT) == 0,
    "credential-shaped line"
);

fn main() {}

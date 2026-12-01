// Round 23 (AO3): the fake named secret in a comment fails the build.
const TEXT: &str = concat!(
    "format = 1\n# X-Api-Key: ",
    "ab12", "ab12", "ab12", "ab12",
    "ab12", "ab12", "ab12", "ab12",
    "\n"
);

const _: () = assert!(
    gd_core::catalog::raw_credential_line(TEXT) == 0,
    "credential-shaped line"
);

fn main() {}

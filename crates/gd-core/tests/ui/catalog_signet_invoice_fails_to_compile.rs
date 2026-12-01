// A catalog file holding a signet Lightning invoice prefix (`lntbs`, here in upper case)
// fails the build itself. The text is synthetic and far too short to be an invoice.
const TEXT: &str = concat!("format = 1\nsummary = \"", "LNTBS1", "PABCDEFGHJ", "\"\n");

const _: () = assert!(
    gd_core::catalog::raw_credential_line(TEXT) == 0,
    "credential-shaped line"
);

fn main() {}

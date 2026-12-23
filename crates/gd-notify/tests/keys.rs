//! Guard Dog's own key pair and the file it lives in.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

mod common;

use common::SeqEntropy;
#[cfg(target_os = "linux")]
use gd_notify::NotifyError;
use gd_notify::keyfile::{KEY_FILE_NAME, load_or_create};
use gd_notify::test_support::keys_from_secret_hex;
#[cfg(target_os = "linux")]
use gd_notify::test_support::load_or_create_with;
use std::fs;
#[cfg(target_os = "linux")]
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let p = std::env::temp_dir().join(format!("gd-notify-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        Dir(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn mode(p: &Path) -> u32 {
    fs::metadata(p).unwrap().permissions().mode() & 0o7777
}

#[cfg(target_os = "linux")]
#[test]
fn first_use_creates_a_0600_key_and_later_use_reads_it() {
    let dir = Dir::new("create");
    let sender: gd_notify::SenderKey = load_or_create(dir.path()).unwrap();
    let file = dir.path().join(KEY_FILE_NAME);
    assert_eq!(mode(&file), 0o600);
    let text = fs::read_to_string(&file).unwrap();
    let lines: Vec<_> = text.split('\n').collect();
    assert!(
        text.starts_with("guard-dog-notify-key v2\nalgorithm: secp256k1-bip340\ncreated: ")
            && lines.len() == 6
            && lines[5].is_empty()
            && lines[2]
                .strip_prefix("created: ")
                .and_then(|s| s.parse::<u64>().ok())
                .is_some_and(|t| text.len() == 220 + t.to_string().len())
            && sender
                .fingerprint_hex()
                .is_ok_and(|fp| lines[3] == format!("fingerprint: sha256:{fp}")),
        "case 0"
    );
    // A second call with different entropy must read, not regenerate.
    let mut entropy = SeqEntropy(2);
    let reopened = load_or_create_with(dir.path(), &mut entropy).unwrap();
    assert!(
        sender.public_hex().unwrap() == reopened.public_hex().unwrap(),
        "sender identity changed"
    );
    assert_eq!(entropy.0, 2, "reading the key used entropy");
    assert!(
        fs::read_to_string(&file).unwrap() == text,
        "key file changed"
    );
}

// Independent fixtures for the old key and its exact replacement.
#[cfg(target_os = "linux")]
const PUBLIC_1F: &str = "505f234a81fe3af88625ebda259dbaec44c72b181e2f64735f8b8ec8d7cf7377";
#[cfg(target_os = "linux")]
const V2_1F_0: &str = concat!(
    "guard-dog-notify-key v2\n",
    "algorithm: secp256k1-bip340\n",
    "created: 0\n",
    "fingerprint: sha256:a1ad400e6948bee3bf50b6a7416909a853c91b1c73c1a153f748eeef190c7f52\n",
    "secret: 1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f\n",
);

#[cfg(target_os = "linux")]
fn write_private(file: &Path, text: &str) {
    fs::write(file, text).unwrap();
    fs::set_permissions(file, fs::Permissions::from_mode(0o600)).unwrap();
}

#[cfg(target_os = "linux")]
fn has_contents(path: &Path, expected: &str) -> bool {
    use std::io::Read;

    let mut file = fs::File::open(path).unwrap();
    if usize::try_from(file.metadata().unwrap().len()).ok() != Some(expected.len()) {
        return false;
    }
    let mut bytes = zeroize::Zeroizing::new(vec![0; expected.len()]);
    file.read_exact(&mut bytes).unwrap();
    bytes.as_slice() == expected.as_bytes()
}

#[cfg(target_os = "linux")]
#[test]
fn a_version_1_key_file_is_upgraded_once_and_keeps_the_same_key() {
    for (i, ending) in ["\n", ""].into_iter().enumerate() {
        let dir = Dir::new(&format!("upgrade-{i}"));
        let file = dir.path().join(KEY_FILE_NAME);
        write_private(&file, &("1f".repeat(32) + ending));
        let mut first = SeqEntropy(1);
        let key = load_or_create_with(dir.path(), &mut first).unwrap();
        assert!(first.0 == 2, "case {i}");
        assert!(key.public_hex().as_deref() == Ok(PUBLIC_1F), "case {i}");
        assert!(has_contents(&file, V2_1F_0), "case {i}");
        assert!(mode(&file) == 0o600, "case {i}");
        assert!(fs::read_dir(dir.path()).unwrap().count() == 1, "case {i}");

        let inode = fs::metadata(&file).unwrap().ino();
        let mut entropy = SeqEntropy(7);
        let reopened = load_or_create_with(dir.path(), &mut entropy).unwrap();
        assert!(
            reopened.public_hex().as_deref() == Ok(PUBLIC_1F),
            "case {i}"
        );
        assert!(entropy.0 == 7, "case {i}");
        assert!(fs::metadata(&file).unwrap().ino() == inode, "case {i}");
        assert!(has_contents(&file, V2_1F_0), "case {i}");
    }
}

#[cfg(target_os = "linux")]
fn refused_untouched(name: &str, text: &str, expected: &str, i: usize) {
    let dir = Dir::new(&format!("{name}-{i}"));
    let file = dir.path().join(KEY_FILE_NAME);
    write_private(&file, text);
    let inode = fs::metadata(&file).unwrap().ino();
    let result = load_or_create_with(dir.path(), &mut SeqEntropy(1));
    assert!(
        matches!(result, Err(NotifyError::KeyFile(t)) if t == expected),
        "case {i}"
    );
    assert!(has_contents(&file, text), "case {i}");
    assert!(fs::metadata(&file).unwrap().ino() == inode, "case {i}");
    assert!(mode(&file) == 0o600, "case {i}");
    assert!(fs::read_dir(dir.path()).unwrap().count() == 1, "case {i}");
}

#[cfg(target_os = "linux")]
#[test]
fn an_unknown_version_or_algorithm_is_refused_and_the_file_is_left_alone() {
    for (i, (text, expected)) in [
        (
            V2_1F_0.replace("v2", "v3"),
            "the key file's version is not one this Guard Dog can read (it may come from a newer Guard Dog); it was left untouched",
        ),
        (
            V2_1F_0.replace("secp256k1-bip340", "ml-dsa-65"),
            "the key file names an algorithm this Guard Dog does not know (it may come from a newer Guard Dog); it was left untouched",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        refused_untouched("unknown", &text, expected, i);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_damaged_or_oversized_version_2_file_is_refused_and_left_alone() {
    const DAMAGED: &str = "the key file is damaged or incomplete; it was left untouched";
    for (i, (text, expected)) in [
        (V2_1F_0[..100].to_owned(), DAMAGED),
        (
            V2_1F_0.replace(
                "a1ad400e6948bee3bf50b6a7416909a853c91b1c73c1a153f748eeef190c7f52",
                "2671ad9b019bcda14c2f81c823323285a082927428c7adb31e7b501d2b24831c",
            ),
            "the key file's fingerprint does not match its key, so the file is damaged; it was left untouched",
        ),
        (format!("{V2_1F_0}rotation: x\n"), DAMAGED),
        (
            "1".repeat(16_385),
            "the key file is too large to be a Guard Dog key file; it was left untouched",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        refused_untouched("damaged", &text, expected, i);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_version_2_file_behind_a_symlink_or_with_group_or_other_bits_is_refused() {
    let dir = Dir::new("v2-permissions");
    let other = dir.path().join("other");
    let file = dir.path().join(KEY_FILE_NAME);
    write_private(&other, V2_1F_0);
    symlink(&other, &file).unwrap();
    let result = load_or_create_with(dir.path(), &mut SeqEntropy(1));
    assert!(
        matches!(
            result,
            Err(NotifyError::KeyFile(
                "the key file is a symlink or not a regular file"
            ))
        ),
        "case 0"
    );
    assert!(file.is_symlink() && has_contents(&other, V2_1F_0), "case 0");

    fs::remove_file(&file).unwrap();
    fs::rename(&other, &file).unwrap();
    for (i, bad) in [
        0o640, 0o604, 0o660, 0o606, 0o644, 0o666, 0o601, 0o602, 0o610, 0o620,
    ]
    .into_iter()
    .enumerate()
    {
        fs::set_permissions(&file, fs::Permissions::from_mode(bad)).unwrap();
        let result = load_or_create_with(dir.path(), &mut SeqEntropy(1));
        assert!(
            matches!(
                result,
                Err(NotifyError::KeyFile(
                    "the key file must be readable and writable by its owner only (0600)"
                ))
            ),
            "case {i}"
        );
        assert!(mode(&file) == bad, "case {i}");
        assert!(has_contents(&file, V2_1F_0), "case {i}");
    }
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let key = load_or_create_with(dir.path(), &mut SeqEntropy(1)).unwrap();
    assert!(key.public_hex().as_deref() == Ok(PUBLIC_1F), "case 10");
}

#[cfg(target_os = "linux")]
#[test]
fn a_symlinked_key_file_is_refused() {
    let dir = Dir::new("symlink");
    let other = dir.path().join("elsewhere");
    fs::write(&other, "11".repeat(32)).unwrap();
    fs::set_permissions(&other, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&other, dir.path().join(KEY_FILE_NAME)).unwrap();
    assert!(load_or_create_with(dir.path(), &mut SeqEntropy(1)).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn a_key_file_that_is_not_a_regular_file_is_refused() {
    let dir = Dir::new("notregular");
    fs::create_dir(dir.path().join(KEY_FILE_NAME)).unwrap();
    assert!(load_or_create_with(dir.path(), &mut SeqEntropy(1)).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn a_key_file_with_group_or_other_bits_is_refused() {
    for bad in [
        0o640, 0o604, 0o660, 0o606, 0o644, 0o666, 0o601, 0o602, 0o610, 0o620,
    ] {
        let dir = Dir::new(&format!("mode{bad:o}"));
        load_or_create_with(dir.path(), &mut SeqEntropy(1)).unwrap();
        let file = dir.path().join(KEY_FILE_NAME);
        fs::set_permissions(&file, fs::Permissions::from_mode(bad)).unwrap();
        assert!(
            load_or_create_with(dir.path(), &mut SeqEntropy(1)).is_err(),
            "{bad:o}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_key_file_with_garbage_in_it_is_refused() {
    for (index, content) in [
        "",
        "not hex",
        &"zz".repeat(32),
        &"11".repeat(31),
        &"00".repeat(32),
    ]
    .into_iter()
    .enumerate()
    {
        let dir = Dir::new("garbage");
        let file = dir.path().join(KEY_FILE_NAME);
        fs::write(&file, content).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            load_or_create_with(dir.path(), &mut SeqEntropy(1)).is_err(),
            "accepted invalid key fixture {index}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_state_dir_that_is_not_0700_is_refused() {
    for bad in [0o755, 0o750, 0o770, 0o701, 0o777, 0o500] {
        let dir = Dir::new(&format!("dirmode{bad:o}"));
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(bad)).unwrap();
        let result = load_or_create_with(dir.path(), &mut SeqEntropy(1));
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(result.is_err(), "{bad:o}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_missing_or_symlinked_state_dir_is_refused() {
    let dir = Dir::new("missing");
    assert!(load_or_create_with(&dir.path().join("nope"), &mut SeqEntropy(1)).is_err());
    let real = dir.path().join("real");
    fs::create_dir(&real).unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
    let link = dir.path().join("link");
    symlink(&real, &link).unwrap();
    assert!(load_or_create_with(&link, &mut SeqEntropy(1)).is_err());
}

#[test]
fn the_fingerprint_is_public_and_matches_the_vectors() {
    // Independent vectors, starting with the key from BIP-340 test vector 0.
    for (index, (secret, public, fingerprint)) in [
        (
            "0000000000000000000000000000000000000000000000000000000000000003",
            "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
            "5d7c2467b25529cccc485b249d98ecdff887fad8476ed0d30f4e67fbbc896aae",
        ),
        (
            "1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f",
            "505f234a81fe3af88625ebda259dbaec44c72b181e2f64735f8b8ec8d7cf7377",
            "a1ad400e6948bee3bf50b6a7416909a853c91b1c73c1a153f748eeef190c7f52",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let keys = keys_from_secret_hex(secret).unwrap_or_else(|_| panic!("case {index}"));
        assert!(keys.public_hex().as_deref() == Ok(public), "case {index}");
        assert!(
            keys.fingerprint_hex().as_deref() == Ok(fingerprint),
            "case {index}"
        );
    }
}

#[test]
fn nothing_secret_reaches_debug_or_error_text() {
    let secret = "1f".repeat(32);
    let keys = keys_from_secret_hex(&secret).unwrap();
    let shown = format!("{keys:?} {keys:#?}");
    assert!(shown.contains("<redacted>"));
    assert!(!shown.contains(&secret));
    assert!(!shown.contains(&keys.public_hex().unwrap()));
    assert!(
        keys.fingerprint_hex().is_ok_and(|fp| !shown.contains(&fp)),
        "case 0"
    );
    // Error values for a bad key never echo the text they were given.
    let err = keys_from_secret_hex(&"zz".repeat(32)).unwrap_err();
    let text = format!("{err} {err:?}");
    assert!(!text.contains("zz"));
}

#[test]
fn zero_and_out_of_range_secrets_are_refused() {
    assert!(keys_from_secret_hex(&"00".repeat(32)).is_err());
    assert!(keys_from_secret_hex(&"ff".repeat(32)).is_err());
    assert!(keys_from_secret_hex("abcd").is_err());
}

#[cfg(not(target_os = "linux"))]
#[test]
fn the_key_store_refuses_off_linux() {
    let dir = Dir::new("off-linux");
    let err = load_or_create(dir.path()).unwrap_err();
    assert_eq!(err, gd_notify::NotifyError::UnsupportedPlatform);
    assert!(err.to_string().contains("runs only on Linux"), "{err}");
    // Nothing was created: not a key, not a probe, not a temporary.
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

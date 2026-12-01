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
use gd_notify::keyfile::{KEY_FILE_NAME, load_or_create};
use gd_notify::test_support::keys_from_secret_hex;
#[cfg(target_os = "linux")]
use gd_notify::test_support::load_or_create_with;
use std::fs;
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
    assert_eq!(text.trim().len(), 64);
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
fn nothing_secret_reaches_debug_or_error_text() {
    let secret = "1f".repeat(32);
    let keys = keys_from_secret_hex(&secret).unwrap();
    let shown = format!("{keys:?} {keys:#?}");
    assert!(shown.contains("<redacted>"));
    assert!(!shown.contains(&secret));
    assert!(!shown.contains(&keys.public_hex().unwrap()));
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

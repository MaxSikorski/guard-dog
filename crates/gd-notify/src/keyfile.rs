//! Where Guard Dog's own key lives: `<state_dir>/notify.key`.
//!
//! Created on first use from the OS random generator, as hex, with
//! `create_new` and mode 0600. Reading refuses a symlink, anything that is not
//! a regular file, a file another user could read or write, and a state folder
//! that is not exactly 0700. The folder and the file must both belong to the
//! user running Guard Dog, so a key planted by anyone else (root included) is
//! refused.
//!
//! Linux only. The entry points ([`load_or_create`]) refuse on every other
//! system with [`NotifyError::UnsupportedPlatform`], before touching the
//! filesystem. The reason is extended access lists. On Linux, POSIX ACL
//! entries are bounded by the group-class mask shown in the mode bits, so the
//! exact 0700 and 0600 checks leave no hidden grant, and that includes the
//! folders above the state folder, which are judged by owner and mode bits:
//! the mask covers them too. macOS and the BSDs have NFSv4-style extended ACLs
//! that the mode bits do not show (for example `everyone allow search`), and
//! Guard Dog cannot prove their absence without parsing another tool's
//! output, so those systems are refused.
//! The pure helpers (path text, mount table, sysfs rule) compile on every unix target, so their unit tests run on a Mac too; every filesystem call is in `keyfile/linux.rs`.
//!
//! The state folder is opened one name at a time, starting from `/`, with `openat2(O_PATH | O_NOFOLLOW, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV)`. Every descriptor is checked (`statx`: owner, mode, type, mount id) before the next name is opened through it. No symlink is followed anywhere: the state path must be the folder's real path. When a name is a mount point, the kernel refuses with `EXDEV` without entering it; Guard Dog then looks that exact path up in `/proc/self/mountinfo`, and crosses only when every mount listed there is a trusted local filesystem on a disk proven local (below). After crossing, the new descriptor's mount id, device and filesystem magic must match one of the mounts it checked. The key file, temporaries, the hard link, the folder sync and stale cleanup all work relative to the checked state-folder descriptor, again with `RESOLVE_NO_XDEV`, so a mount at `notify.key` or anywhere inside the folder is refused at its name and never entered.
//!
//! Directories above the state folder may also be on overlay, btrfs, ZFS or devtmpfs, which keep their bytes on this machine; the state folder and the key are held to the strict list.
//!
//! A filesystem is trusted only if it is ext2/3/4, xfs or f2fs on a block device proven local, or tmpfs (no block device). A block device is proven local only from the kernel's own sysfs view: its `/sys/dev/block/<major>:<minor>` link must lead to a physical bus path that passes through a known local disk controller (SATA, USB other than USB/IP, NVMe on PCIe, SD/eMMC, virtio, Hyper-V, Xen); device-mapper and md devices count only when every device below them is proven local. Everything else is refused with `NotLocalFilesystem`: network filesystems, FUSE, btrfs, overlay, ZFS, loop, nbd, rbd, zram, iSCSI, Fibre Channel, NVMe over fabrics, NVMe multipath heads and any disk on an unknown controller.
//!
//! ZFS is local on Linux, but its device numbers do not name a disk, so it is outside the list rather than distrusted.
//! A mount made inside the state folder after it was checked needs root, which is outside this threat model; the link step re-checks that the key landed on the folder's own filesystem.
//!
//! What this does not prove is listed in the pull request and in `crates/README.md`.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use crate::{Entropy, Keys, NotifyError};
use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;

/// The key file's name inside the state folder.
pub const KEY_FILE_NAME: &str = "notify.key";

/// Filesystems whose mode bits the kernel enforces here AND whose backing
/// Guard Dog can prove local. btrfs (anonymous device numbers hide the disk),
/// overlay (its layers can sit on any filesystem) and ZFS are not on it.
const LOCAL_FILESYSTEMS: [&[u8]; 6] = [b"ext2", b"ext3", b"ext4", b"xfs", b"f2fs", b"tmpfs"];

/// Only directories above the state folder may use the additional types.
const ANCESTOR_FILESYSTEMS: [&[u8]; 10] = [
    b"ext2",
    b"ext3",
    b"ext4",
    b"xfs",
    b"f2fs",
    b"tmpfs",
    b"overlay",
    b"btrfs",
    b"zfs",
    b"devtmpfs",
];

/// The `statfs` magic the kernel reports for each trusted type.
fn magic_for(fstype: &[u8]) -> Option<u32> {
    Some(match fstype {
        b"ext2" | b"ext3" | b"ext4" => 0xEF53,
        b"xfs" => 0x5846_5342,
        b"f2fs" => 0xF2F5_2010,
        b"tmpfs" | b"devtmpfs" => 0x0102_1994,
        b"overlay" => 0x794C_7630,
        b"btrfs" => 0x9123_683E,
        b"zfs" => 0x2FC1_2FC1,
        _ => return None,
    })
}

/// The low 32 bits of `statfs.f_type` (i32 on 32-bit ARM, where f2fs's magic is negative).
fn fs_magic(f_type: i128) -> u32 {
    u32::try_from(f_type & 0xffff_ffff).unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Mount {
    id: u64,
    dev: (u32, u32),
    mount_point: Vec<u8>,
    fstype: Vec<u8>,
}

impl Mount {
    fn is_local_type(&self) -> bool {
        LOCAL_FILESYSTEMS.contains(&self.fstype.as_slice())
    }
}

/// Undoes the octal escapes (`\040` for a space and so on) of a mountinfo field.
fn unescape_mount_field(field: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(field.len());
    let mut i = 0;
    while let Some(&b) = field.get(i) {
        if b == b'\\'
            && let Some(digits) = field.get(i + 1..i + 4)
            && digits.iter().all(|d| (b'0'..=b'7').contains(d))
        {
            let value = digits
                .iter()
                .fold(0u32, |acc, d| acc * 8 + u32::from(d - b'0'));
            if let Ok(byte) = u8::try_from(value) {
                out.push(byte);
                i += 4;
                continue;
            }
        }
        out.push(b);
        i += 1;
    }
    out
}

/// Parses `major:minor` (decimal numbers).
fn parse_dev(field: &[u8]) -> Option<(u32, u32)> {
    let text = std::str::from_utf8(field).ok()?;
    let (major, minor) = text.split_once(':')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

fn refuse(message: &'static str) -> NotifyError {
    NotifyError::KeyFile(message)
}

const BAD_PATH: &str =
    "the state folder must be an absolute path without ., .. or a trailing slash";

/// The state path, as raw bytes, must be absolute, must not end in `/` (other
/// than `/` itself) and must have no `.` or `..` segment. Checked on the bytes,
/// not on `Path::components`, which quietly drops a trailing `/` and `/.`
/// and so would hide exactly the forms that make a symlink look like a folder.
fn check_path_text(dir: &Path) -> Result<(), NotifyError> {
    let bytes = dir.as_os_str().as_bytes();
    if bytes.first() != Some(&b'/') || (bytes.len() > 1 && bytes.last() == Some(&b'/')) {
        return Err(refuse(BAD_PATH));
    }
    if bytes.split(|b| *b == b'/').any(|s| s == b"." || s == b"..") {
        return Err(refuse(BAD_PATH));
    }
    Ok(())
}

/// The non-empty names in a path, in order.
fn segments(path: &OsStr) -> VecDeque<OsString> {
    path.as_bytes()
        .split(|b| *b == b'/')
        .filter(|s| !s.is_empty())
        .map(|s| OsString::from_vec(s.to_vec()))
        .collect()
}

/// The key file must belong to the user running Guard Dog.
fn owners_match(file_uid: u32, euid: u32) -> bool {
    file_uid == euid
}

const TEMP_PREFIX: &str = ".notify-key-tmp-";
/// A temporary this old is from a run that was killed; a live run needs
/// milliseconds. The age is wall-clock time against the file's mtime. If the
/// clock jumps forward, a live temporary can look stale and be removed; that
/// run's hard link then fails with `NotFound` and returns an error, never a
/// wrong key. If the clock jumps back, cleanup just waits. Both fail safe.
const STALE_AFTER: std::time::Duration = std::time::Duration::from_secs(60);

/// Bytes of randomness in a temporary's name (shown as twice as many hex
/// characters).
const TEMP_SUFFIX_BYTES: usize = 8;

/// True only for the exact shape Guard Dog makes: the prefix, then
/// `TEMP_SUFFIX_BYTES * 2` lowercase hex characters and nothing else. A file
/// such as `.notify-key-tmp-backup` is somebody else's and is never removed.
fn is_temp_name(name: &OsStr) -> bool {
    name.as_bytes()
        .strip_prefix(TEMP_PREFIX.as_bytes())
        .is_some_and(|s| {
            s.len() == TEMP_SUFFIX_BYTES * 2
                && s.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

/// A malformed line makes the whole mount table an error.
fn parse_mountinfo(mountinfo: &[u8]) -> Result<Vec<Mount>, NotifyError> {
    let refused = NotifyError::NotLocalFilesystem;
    let mut table = Vec::new();
    for line in mountinfo
        .split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
    {
        let mut fields = line.split(|b| *b == b' ');
        let id = parse_mount_id(fields.next()).ok_or(refused)?;
        parse_mount_id(fields.next()).ok_or(refused)?;
        let dev = fields.next().and_then(parse_dev).ok_or(refused)?;
        // The mount point follows the mount's own root. Skip both that root
        // and, after the mount point, the options and any optional fields.
        let point = fields.nth(1).ok_or(refused)?;
        let mount_point = unescape_mount_field(point);
        if mount_point.first() != Some(&b'/') {
            return Err(refused);
        }
        let mut tail = fields.skip(1).skip_while(|f| *f != b"-").skip(1);
        let fstype = tail.next().filter(|f| !f.is_empty()).ok_or(refused)?;
        tail.next().filter(|f| !f.is_empty()).ok_or(refused)?;
        tail.next().filter(|f| !f.is_empty()).ok_or(refused)?;
        table.push(Mount {
            id,
            dev,
            mount_point,
            fstype: fstype.to_vec(),
        });
    }
    if table.is_empty() {
        return Err(refused);
    }
    Ok(table)
}

fn parse_mount_id(field: Option<&[u8]>) -> Option<u64> {
    std::str::from_utf8(field?).ok()?.parse().ok()
}

/// Every mount whose mount point is exactly `point` (stacked mounts give several).
fn mounts_at<'a>(table: &'a [Mount], point: &[u8]) -> Vec<&'a Mount> {
    table.iter().filter(|m| m.mount_point == point).collect()
}

/// sysfs, as Guard Dog reads it. Tests inject a fixture.
trait SysView {
    /// The target text of the symlink at this absolute /sys path, or None.
    fn read_link(&self, path: &[u8]) -> Option<Vec<u8>>;
    /// The names inside this absolute /sys folder (no "." or ".."), or None.
    fn list_dir(&self, path: &[u8]) -> Option<Vec<Vec<u8>>>;
}

/// Joins a relative sysfs link target to the folder holding the link, as text.
/// Refuses absolute targets, climbs above "/" and results outside "/sys/".
fn resolve_sys_link(dir: &[u8], target: &[u8]) -> Option<Vec<u8>> {
    if target.starts_with(b"/") {
        return None;
    }
    let mut parts = Vec::new();
    for part in dir
        .split(|b| *b == b'/')
        .chain(target.split(|b| *b == b'/'))
    {
        match part {
            b"" | b"." => {}
            b".." => {
                parts.pop()?;
            }
            _ => parts.push(part),
        }
    }
    let mut path = Vec::new();
    for part in parts {
        path.push(b'/');
        path.extend_from_slice(part);
    }
    path.strip_prefix(b"/sys/")?;
    Some(path)
}

#[derive(Debug, PartialEq, Eq)]
enum Backing {
    Local,
    Stacked(Vec<u8>),
    Refused,
}

fn all_digits(text: &[u8]) -> bool {
    !text.is_empty() && text.iter().all(u8::is_ascii_digit)
}

/// Checks the namespace and optional partition below an NVMe controller.
fn is_pci_nvme_path(parts: &[&[u8]]) -> bool {
    let Some(i) = parts.iter().position(|p| *p == b"nvme") else {
        return false;
    };
    let Some((before, tail)) = parts.split_at_checked(i) else {
        return false;
    };
    let [_, controller, namespace, rest @ ..] = tail else {
        return false;
    };
    if !before.iter().any(|p| is_pci_bus(p))
        || !controller.strip_prefix(b"nvme").is_some_and(all_digits)
        || !namespace
            .strip_prefix(*controller)
            .and_then(|n| n.strip_prefix(b"n"))
            .is_some_and(all_digits)
    {
        return false;
    }
    match rest {
        [] => true,
        [partition] => partition
            .strip_prefix(*namespace)
            .and_then(|p| p.strip_prefix(b"p"))
            .is_some_and(all_digits),
        _ => false,
    }
}

fn is_pci_bus(part: &[u8]) -> bool {
    let Some(bus) = part.strip_prefix(b"pci") else {
        return false;
    };
    let mut fields = bus.splitn(2, |b| *b == b':');
    let (Some(domain), Some(number)) = (fields.next(), fields.next()) else {
        return false;
    };
    domain.len() == 4 && number.len() == 2 && domain.iter().chain(number).all(u8::is_ascii_hexdigit)
}

/// Judges one canonical sysfs device path (`/sys/devices/...`).
fn classify_device_path(path: &[u8]) -> Backing {
    let Some(path) = path.strip_prefix(b"/sys/devices/") else {
        return Backing::Refused;
    };
    let parts: Vec<&[u8]> = path.split(|b| *b == b'/').collect();
    if parts.iter().any(|p| p.is_empty()) {
        return Backing::Refused;
    }
    let virtual_device = parts.first() == Some(&b"virtual".as_slice());
    if parts.iter().any(|p| {
        [
            b"session".as_slice(),
            b"rport-",
            b"vhci_hcd",
            b"nvme-fabrics",
            b"nvme-subsystem",
        ]
        .iter()
        .any(|prefix| p.starts_with(prefix))
    }) {
        return Backing::Refused;
    }
    if parts.contains(&b"nvme".as_slice()) {
        return if !virtual_device && is_pci_nvme_path(&parts) {
            Backing::Local
        } else {
            Backing::Refused
        };
    }
    let mut fields = parts.splitn(2, |p| *p == b"block");
    let (Some(before), Some([name, ..])) = (fields.next(), fields.next()) else {
        return Backing::Refused;
    };
    if virtual_device {
        return if before.len() == 1 && (name.starts_with(b"dm-") || name.starts_with(b"md")) {
            Backing::Stacked(name.to_vec())
        } else {
            Backing::Refused
        };
    }
    if before.iter().any(|p| {
        *p == b"mmc_host"
            || p.starts_with(b"VMBUS:")
            || p.starts_with(b"MSFT1000:")
            || [b"ata".as_slice(), b"usb", b"virtio"]
                .iter()
                .any(|prefix| p.strip_prefix(*prefix).is_some_and(all_digits))
    }) || before
        .first()
        .is_some_and(|p| p.strip_prefix(b"vbd-").is_some_and(all_digits))
    {
        Backing::Local
    } else {
        Backing::Refused
    }
}

const MAX_STACK_DEPTH: u8 = 4;

/// The block device major:minor is proven local (see the module doc).
fn block_device_is_local(sys: &dyn SysView, major: u32, minor: u32) -> bool {
    sys.read_link(format!("/sys/dev/block/{major}:{minor}").as_bytes())
        .and_then(|target| resolve_sys_link(b"/sys/dev/block", &target))
        .is_some_and(|path| device_is_local(sys, &path, 0))
}

fn device_is_local(sys: &dyn SysView, path: &[u8], depth: u8) -> bool {
    match classify_device_path(path) {
        Backing::Local => true,
        Backing::Refused => false,
        Backing::Stacked(name) => {
            if depth >= MAX_STACK_DEPTH {
                return false;
            }
            let slaves = [b"/sys/devices/virtual/block/".as_slice(), &name, b"/slaves"].concat();
            let Some(names) = sys.list_dir(&slaves) else {
                return false;
            };
            !names.is_empty()
                && names.iter().all(|name| {
                    !name.is_empty()
                        && !name.contains(&b'/')
                        && name != b"."
                        && name != b".."
                        && sys
                            .read_link(&[slaves.as_slice(), b"/", name].concat())
                            .and_then(|target| resolve_sys_link(&slaves, &target))
                            .is_some_and(|path| device_is_local(sys, &path, depth + 1))
                })
        }
    }
}

/// A key-tier mount: tmpfs with major 0, or a trusted type on a proven local disk.
fn mount_is_trusted(m: &Mount, sys: &dyn SysView) -> bool {
    let (major, minor) = m.dev;
    m.is_local_type()
        && if m.fstype == b"tmpfs" {
            major == 0
        } else {
            major != 0 && block_device_is_local(sys, major, minor)
        }
}

/// Before entering `point`: every listed mount there must be trusted.
fn crossing_allowed<'a>(
    table: &'a [Mount],
    point: &[u8],
    sys: &dyn SysView,
) -> Result<Vec<&'a Mount>, NotifyError> {
    checked_crossing(table, point, |m| mount_is_trusted(m, sys))
}

fn ancestor_crossing_allowed<'a>(
    table: &'a [Mount],
    point: &[u8],
) -> Result<Vec<&'a Mount>, NotifyError> {
    checked_crossing(table, point, |m| {
        ANCESTOR_FILESYSTEMS.contains(&m.fstype.as_slice())
    })
}

fn checked_crossing<'a>(
    table: &'a [Mount],
    point: &[u8],
    allowed: impl Fn(&Mount) -> bool,
) -> Result<Vec<&'a Mount>, NotifyError> {
    let mounts = mounts_at(table, point);
    if mounts.is_empty() || !mounts.iter().all(|m| allowed(m)) {
        return Err(NotifyError::NotLocalFilesystem);
    }
    Ok(mounts)
}

fn check_state_mount(checked: &[&Mount], id: u64, sys: &dyn SysView) -> Result<(), NotifyError> {
    if checked
        .iter()
        .any(|m| m.id == id && mount_is_trusted(m, sys))
    {
        return Ok(());
    }
    Err(NotifyError::NotLocalFilesystem)
}

/// After entering, the mount id, device and magic must agree with a checked mount.
fn landed_on(
    checked: &[&Mount],
    mnt_id: u64,
    dev: (u32, u32),
    magic: u32,
) -> Result<(), NotifyError> {
    if checked
        .iter()
        .any(|m| m.id == mnt_id && m.dev == dev && magic_for(&m.fstype) == Some(magic))
    {
        return Ok(());
    }
    Err(NotifyError::NotLocalFilesystem)
}

const ABOVE_UNREADABLE: &str = "cannot look at a folder above the state folder";
const ABOVE_OTHER_USER: &str = "a folder above the state folder belongs to another user";
const ABOVE_OPEN: &str = "a folder above the state folder can be changed by other users";
const SYMLINK_ON_PATH: &str = "the path to the state folder holds a symlink; give the folder's real path (no symlink is followed)";
const STATE_MISSING: &str = "the state folder does not exist";
const STATE_NOT_DIR: &str = "the state folder is not a real folder";
const STATE_MODE: &str = "the state folder must have mode 0700";
const STATE_OWNER: &str = "the state folder does not belong to the user running Guard Dog";
const OLD_KERNEL: &str =
    "this Linux kernel cannot prove where the key lives (Linux 5.8 or newer is needed)";
const KEY_OTHER_FS: &str = "the key file is on a different filesystem than the state folder";
const DIR_CHANGED_INSTALL: &str = "the state folder changed while the key was being installed";

/// Root's or ours, and not group/other-writable unless sticky.
fn check_passed_dir(uid: u32, mode: u32, euid: u32) -> Result<(), NotifyError> {
    if uid != 0 && uid != euid {
        return Err(refuse(ABOVE_OTHER_USER));
    }
    if mode & 0o022 != 0 && mode & 0o1000 == 0 {
        return Err(refuse(ABOVE_OPEN));
    }
    Ok(())
}

/// The state folder itself must have mode 0700 and be owned by `euid`.
fn check_state_dir_meta(is_dir: bool, uid: u32, mode: u32, euid: u32) -> Result<(), NotifyError> {
    if !is_dir {
        return Err(refuse(STATE_NOT_DIR));
    }
    if mode & 0o7777 != 0o700 {
        return Err(refuse(STATE_MODE));
    }
    if uid != euid {
        return Err(refuse(STATE_OWNER));
    }
    Ok(())
}

fn check_new_link(
    folder: (u64, (u32, u32)),
    temp_ino: u64,
    actual: (u64, (u32, u32), u64),
) -> Result<(), NotifyError> {
    if actual == (folder.0, folder.1, temp_ino) {
        return Ok(());
    }
    Err(refuse(DIR_CHANGED_INSTALL))
}

#[cfg(target_os = "linux")]
mod linux;

/// Reads Guard Dog's key, creating it on first use. `state_dir` must already
/// exist with mode 0700 and belong to the user running Guard Dog, and must be
/// an absolute path whose folders above it are not open to other users.
/// `state_dir` must be the folder's real path: no symlink anywhere on it.
#[cfg(target_os = "linux")]
pub fn load_or_create(state_dir: &Path, entropy: &mut dyn Entropy) -> Result<Keys, NotifyError> {
    linux::load_or_create(state_dir, entropy)
}

/// The key store is available on Linux only.
#[cfg(not(target_os = "linux"))]
pub fn load_or_create(_state_dir: &Path, _entropy: &mut dyn Entropy) -> Result<Keys, NotifyError> {
    Err(NotifyError::UnsupportedPlatform)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    const MOUNTINFO: &[u8] = b"\
22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
30 22 0:27 / /srv/nfs rw,relatime shared:5 - nfs4 host:/export rw,vers=4.2
31 30 0:28 / /srv/nfs/local rw,relatime - xfs /dev/sdb1 rw
32 22 0:29 / /mnt/share rw,relatime - cifs //host/share rw
33 22 0:30 / /mnt/my\\040disk rw,relatime - xfs /dev/sdc1 rw
";
    const SATA: &str =
        "../../devices/pci0000:00/0000:00:1f.2/ata1/host0/target0:0:0/0:0:0:0/block/sda/sda1";
    const USB: &str = "../../devices/pci0000:00/0000:00:14.0/usb2/2-1/2-1:1.0/host1/target1:0:0/1:0:0:0/block/sdb/sdb1";
    const NBD: &str = "../../devices/virtual/block/nbd0";
    const DM_SLAVES: &str = "/sys/devices/virtual/block/dm-0/slaves";
    const SATA_SLAVE: &str =
        "../../../../pci0000:00/0000:00:1f.2/ata1/host0/target0:0:0/0:0:0:0/block/sda/sda3";

    #[derive(Default)]
    struct FakeSys {
        links: Vec<(&'static str, &'static str)>,
        dirs: Vec<(&'static str, Vec<&'static str>)>,
    }

    impl SysView for FakeSys {
        fn read_link(&self, path: &[u8]) -> Option<Vec<u8>> {
            self.links
                .iter()
                .find(|(p, _)| p.as_bytes() == path)
                .map(|(_, target)| target.as_bytes().to_vec())
        }

        fn list_dir(&self, path: &[u8]) -> Option<Vec<Vec<u8>>> {
            self.dirs
                .iter()
                .find(|(p, _)| p.as_bytes() == path)
                .map(|(_, names)| names.iter().map(|n| n.as_bytes().to_vec()).collect())
        }
    }

    #[test]
    fn mountinfo_lines_are_read_whole_and_a_truncated_line_is_refused() {
        let mounts = parse_mountinfo(MOUNTINFO).unwrap();
        let expected = [
            (22, (8, 1), b"/".as_slice(), b"ext4".as_slice()),
            (30, (0, 27), b"/srv/nfs", b"nfs4"),
            (31, (0, 28), b"/srv/nfs/local", b"xfs"),
            (32, (0, 29), b"/mnt/share", b"cifs"),
            (33, (0, 30), b"/mnt/my disk", b"xfs"),
        ];
        assert_eq!(mounts.len(), expected.len());
        for (m, (id, dev, point, kind)) in mounts.iter().zip(expected) {
            assert_eq!(m.id, id);
            assert_eq!(m.dev, dev);
            assert!(
                m.mount_point == point && m.fstype == kind,
                "wrong mount fields"
            );
        }
        for (index, text) in [
            "",
            "garbage",
            "22 1 8:1 / / rw - ",
            "22 1 8:1 / / rw,relatime shared:1 ext4 /dev/sda1 rw",
            "22 1 8:1 / relative rw - ext4 /dev/sda1 rw",
            "22 1 8:1 / / rw - ext4",
            "22 1 8:1 / / rw - ext4 /dev/sda1",
            "x 1 8:1 / / rw - ext4 /dev/sda1 rw",
            "22 y 8:1 / / rw - ext4 /dev/sda1 rw",
            "22 1 8:1 / / rw - ext4  rw",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                matches!(
                    parse_mountinfo(text.as_bytes()),
                    Err(NotifyError::NotLocalFilesystem)
                ),
                "mountinfo index {index}"
            );
        }
    }

    #[test]
    fn only_ext_xfs_f2fs_and_tmpfs_are_trusted_and_each_has_its_magic() {
        for (kind, magic) in [
            ("ext2", 0xEF53),
            ("ext3", 0xEF53),
            ("ext4", 0xEF53),
            ("xfs", 0x5846_5342),
            ("f2fs", 0xF2F5_2010),
            ("tmpfs", 0x0102_1994),
            ("overlay", 0x794C_7630),
            ("btrfs", 0x9123_683E),
            ("zfs", 0x2FC1_2FC1),
            ("devtmpfs", 0x0102_1994),
        ] {
            assert_eq!(magic_for(kind.as_bytes()), Some(magic));
        }
        for kind in ["nfs4", "cifs", "fuse.sshfs", "autofs", "proc", "9p"] {
            assert_eq!(magic_for(kind.as_bytes()), None);
        }
        assert_eq!(fs_magic(i128::from(-218_816_496i32)), 0xF2F5_2010);
        assert_eq!(fs_magic(0xEF53), 0xEF53);
    }

    #[test]
    fn a_mount_is_crossed_only_when_every_mount_at_that_point_is_trusted() {
        let table = parse_mountinfo(
            b"\
22 1 8:1 / / rw - ext4 /dev/sda1 rw
30 22 0:27 / /srv rw - nfs4 host:/e rw
31 22 8:17 / /data rw - ext4 /dev/sdb1 rw
32 22 8:1 / /stack rw - ext4 /dev/sda1 rw
33 32 0:29 / /stack rw - cifs //host/share rw
34 22 0:40 / /mnt/t rw - tmpfs tmpfs rw
35 22 0:41 / /mnt/b rw - btrfs /dev/sdc1 rw
36 22 0:42 / /mnt/o rw - overlay overlay rw
37 22 0:43 / /mnt/z rw - ext4 /dev/sdd1 rw
38 22 43:0 / /nbd rw - ext4 /dev/nbd0 rw
",
        )
        .unwrap();
        let sys = FakeSys {
            links: vec![
                ("/sys/dev/block/8:1", SATA),
                ("/sys/dev/block/8:17", USB),
                ("/sys/dev/block/43:0", NBD),
            ],
            ..FakeSys::default()
        };
        for point in ["/", "/data", "/mnt/t"] {
            assert!(crossing_allowed(&table, point.as_bytes(), &sys).is_ok());
        }
        for (index, point) in [
            "/srv", "/stack", "/mnt/b", "/mnt/o", "/mnt/z", "/nbd", "/nothing",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                matches!(
                    crossing_allowed(&table, point.as_bytes(), &sys),
                    Err(NotifyError::NotLocalFilesystem)
                ),
                "key tier mount index {index}"
            );
        }
    }

    #[test]
    fn block_devices_are_local_only_on_a_known_local_bus() {
        let sys = FakeSys {
            links: vec![
                ("/sys/dev/block/8:1", SATA),
                (
                    "/sys/dev/block/8:2",
                    "../../devices/platform/scb/fd500000.pcie/pci0000:01/0000:01:00.0/usb2/2-1/2-1:1.0/host0/target0:0:0/0:0:0:0/block/sda/sda2",
                ),
                (
                    "/sys/dev/block/8:3",
                    "../../devices/platform/emmc2bus/fe340000.mmc/mmc_host/mmc0/mmc0:aaaa/block/mmcblk0/mmcblk0p2",
                ),
                (
                    "/sys/dev/block/8:4",
                    "../../devices/pci0000:00/0000:00:01.1/0000:01:00.0/nvme/nvme0/nvme0n1",
                ),
                (
                    "/sys/dev/block/8:5",
                    "../../devices/pci0000:00/0000:00:01.1/0000:01:00.0/nvme/nvme0/nvme0n1/nvme0n1p1",
                ),
                (
                    "/sys/dev/block/8:6",
                    "../../devices/pci0000:00/0000:00:04.0/virtio1/block/vda/vda1",
                ),
                (
                    "/sys/dev/block/8:7",
                    "../../devices/LNXSYSTM:00/LNXSYBUS:00/ACPI0004:00/VMBUS:00/f8b3781b-1e82-4818-a1c3-63d806ec15bb/host0/target0:0:0/0:0:0:0/block/sda/sda1",
                ),
                (
                    "/sys/dev/block/8:8",
                    "../../devices/vbd-51712/block/xvda/xvda1",
                ),
                ("/sys/dev/block/9:1", NBD),
                ("/sys/dev/block/9:2", "../../devices/virtual/block/rbd0"),
                ("/sys/dev/block/9:3", "../../devices/virtual/block/loop0"),
                ("/sys/dev/block/9:4", "../../devices/virtual/block/zram0"),
                (
                    "/sys/dev/block/9:5",
                    "../../devices/platform/host3/session1/target3:0:0/3:0:0:0/block/sdb/sdb1",
                ),
                (
                    "/sys/dev/block/9:6",
                    "../../devices/pci0000:00/0000:00:03.0/0000:05:00.0/host1/rport-1:0-0/target1:0:0/1:0:0:0/block/sdc",
                ),
                (
                    "/sys/dev/block/9:7",
                    "../../devices/platform/vhci_hcd.0/usb3/3-1/3-1:1.0/host4/target4:0:0/4:0:0:0/block/sdd",
                ),
                (
                    "/sys/dev/block/9:8",
                    "../../devices/virtual/nvme-fabrics/ctl/nvme1/nvme1n1",
                ),
                (
                    "/sys/dev/block/9:9",
                    "../../devices/virtual/nvme-subsystem/nvme-subsys0/nvme0n1",
                ),
                (
                    "/sys/dev/block/9:10",
                    "../../devices/pci0000:00/0000:00:02.0/0000:03:00.0/host0/target0:2:0/0:2:0:0/block/sda",
                ),
                (
                    "/sys/dev/block/9:11",
                    "/sys/devices/pci0000:00/0000:00:1f.2/ata1/host0/target0:0:0/0:0:0:0/block/sda",
                ),
                ("/sys/dev/block/9:12", "../../../../../x"),
                (
                    "/sys/dev/block/9:13",
                    "../../devices/platform/nvme/nvme0/nvme0n1",
                ),
                (
                    "/sys/dev/block/9:14",
                    "../../devices/platform/ata1/nvme/nvme0/block/nvme0n1",
                ),
            ],
            ..FakeSys::default()
        };
        for minor in 1..=8 {
            assert!(
                block_device_is_local(&sys, 8, minor),
                "local device index {minor}"
            );
        }
        for minor in 1..=15 {
            assert!(
                !block_device_is_local(&sys, 9, minor),
                "refused device index {minor}"
            );
        }
    }

    #[test]
    fn stacked_devices_are_local_only_when_every_disk_below_them_is() {
        let mut sys = FakeSys {
            links: vec![
                ("/sys/dev/block/253:0", "../../devices/virtual/block/dm-0"),
                (
                    "/sys/dev/block/9:1",
                    "../../devices/virtual/block/md0/md0p1",
                ),
                ("/sys/devices/virtual/block/dm-0/slaves/sda3", SATA_SLAVE),
                ("/sys/devices/virtual/block/dm-0/slaves/nbd0", "../../nbd0"),
                ("/sys/devices/virtual/block/md0/slaves/sda1", SATA_SLAVE),
                (
                    "/sys/devices/virtual/block/md0/slaves/sdb1",
                    "../../../../pci0000:00/0000:00:1f.2/ata2/host1/target1:0:0/1:0:0:0/block/sdb/sdb1",
                ),
            ],
            dirs: vec![
                (DM_SLAVES, vec!["sda3"]),
                (
                    "/sys/devices/virtual/block/md0/slaves",
                    vec!["sda1", "sdb1"],
                ),
            ],
        };
        assert!(block_device_is_local(&sys, 253, 0));
        assert!(block_device_is_local(&sys, 9, 1));
        for (index, names) in [vec!["nbd0"], vec!["sda3", "nbd0"], vec![], vec!["../x"]]
            .into_iter()
            .enumerate()
        {
            sys.dirs[0].1 = names;
            assert!(
                !block_device_is_local(&sys, 253, 0),
                "stacked device index {index}"
            );
        }
        sys.dirs.clear();
        assert!(!block_device_is_local(&sys, 253, 0));
        sys.dirs.extend([
            (DM_SLAVES, vec!["dm-1"]),
            ("/sys/devices/virtual/block/dm-1/slaves", vec!["dm-2"]),
            ("/sys/devices/virtual/block/dm-2/slaves", vec!["dm-3"]),
            ("/sys/devices/virtual/block/dm-3/slaves", vec!["sda3"]),
            ("/sys/devices/virtual/block/dm-4/slaves", vec!["sda3"]),
        ]);
        sys.links.extend([
            ("/sys/devices/virtual/block/dm-0/slaves/dm-1", "../../dm-1"),
            ("/sys/devices/virtual/block/dm-1/slaves/dm-2", "../../dm-2"),
            ("/sys/devices/virtual/block/dm-2/slaves/dm-3", "../../dm-3"),
            ("/sys/devices/virtual/block/dm-3/slaves/dm-4", "../../dm-4"),
            ("/sys/devices/virtual/block/dm-3/slaves/sda3", SATA_SLAVE),
            ("/sys/devices/virtual/block/dm-4/slaves/sda3", SATA_SLAVE),
        ]);
        assert!(block_device_is_local(&sys, 253, 0));
        sys.dirs[3].1 = vec!["dm-4"];
        assert!(!block_device_is_local(&sys, 253, 0));
    }

    #[test]
    fn a_sysfs_link_is_resolved_as_text_and_may_not_escape() {
        for target in [
            b"../../devices/a/block/sda".as_slice(),
            b"./../../devices//a/./block/sda",
        ] {
            assert!(
                resolve_sys_link(b"/sys/dev/block", target).as_deref()
                    == Some(b"/sys/devices/a/block/sda")
            );
        }
        for target in [
            b"/sys/devices/a".as_slice(),
            b"../../../../x",
            b"../../../etc",
        ] {
            assert!(resolve_sys_link(b"/sys/dev/block", target).is_none());
        }
    }

    #[test]
    fn the_mount_landed_on_must_be_one_that_was_checked() {
        let table = parse_mountinfo(
            b"\
40 22 8:2 / /a rw - ext4 /dev/sda2 rw
42 40 0:50 / /a rw - tmpfs tmpfs rw
",
        )
        .unwrap();
        let checked = mounts_at(&table, b"/a");
        assert_eq!(landed_on(&checked, 40, (8, 2), 0xEF53), Ok(()));
        assert_eq!(landed_on(&checked, 42, (0, 50), 0x0102_1994), Ok(()));
        for (id, dev, magic) in [
            (99, (8, 2), 0xEF53),
            (40, (8, 9), 0xEF53),
            (40, (8, 2), 0x0102_1994),
        ] {
            assert_eq!(
                landed_on(&checked, id, dev, magic),
                Err(NotifyError::NotLocalFilesystem)
            );
        }
    }

    #[test]
    fn passed_folders_must_be_root_or_ours_and_not_open_unless_sticky() {
        for (uid, mode) in [(0, 0o40755), (1000, 0o40700), (0, 0o41777), (1000, 0o41757)] {
            assert_eq!(check_passed_dir(uid, mode, 1000), Ok(()));
        }
        assert_eq!(
            check_passed_dir(1001, 0o40755, 1000),
            Err(refuse(ABOVE_OTHER_USER))
        );
        for (uid, mode) in [(0, 0o40775), (0, 0o40757), (1000, 0o40770)] {
            assert_eq!(check_passed_dir(uid, mode, 1000), Err(refuse(ABOVE_OPEN)));
        }
        assert_eq!(
            check_state_dir_meta(false, 1001, 0o40755, 1000),
            Err(refuse(STATE_NOT_DIR))
        );
        assert_eq!(
            check_state_dir_meta(true, 1000, 0o40755, 1000),
            Err(refuse(STATE_MODE))
        );
        assert_eq!(
            check_state_dir_meta(true, 1001, 0o40700, 1000),
            Err(refuse(STATE_OWNER))
        );
        assert_eq!(check_state_dir_meta(true, 1000, 0o40700, 1000), Ok(()));
    }

    #[test]
    fn a_relative_or_dotted_state_path_is_refused() {
        for bad in [
            "rel/state",
            "/tmp/gd-x/x/../state",
            "/tmp/gd-x/x/./state",
            "/tmp/gd-x/",
            "/tmp/gd-x/.",
            "/tmp/gd-x/..",
            "",
        ] {
            assert_eq!(check_path_text(Path::new(bad)), Err(refuse(BAD_PATH)));
        }
        assert!(check_path_text(Path::new("/")).is_ok());
    }

    #[test]
    fn guard_dogs_temporary_name_has_one_exact_shape() {
        assert!(is_temp_name(OsStr::new(&format!(
            "{TEMP_PREFIX}0123456789abcdef"
        ))));
        for name in [
            format!("{TEMP_PREFIX}backup"),
            format!("{TEMP_PREFIX}0123456789abcde"),
            format!("{TEMP_PREFIX}0123456789abcdef0"),
            format!("{TEMP_PREFIX}ABCDEF0123456789"),
            format!("{TEMP_PREFIX}0123456789abcdeg"),
            TEMP_PREFIX.to_owned(),
            format!("x{TEMP_PREFIX}0123456789abcdef"),
        ] {
            assert!(!is_temp_name(OsStr::new(&name)));
        }
    }

    #[test]
    fn the_refusal_message_names_no_path() {
        let message = NotifyError::NotLocalFilesystem.to_string();
        assert!(message.contains("local disk") && !message.contains('/'));
        assert!(message.contains("network block device"));
        assert!(message.contains("btrfs, overlay or another kind"));
    }

    #[test]
    fn an_overlay_root_with_an_ext4_state_volume_is_accepted() {
        let table = parse_mountinfo(
            b"\
1 0 0:40 / / rw - overlay overlay rw
50 1 8:1 / /var/lib/guard-dog rw - ext4 /dev/sda1 rw
",
        )
        .unwrap();
        let sys = FakeSys {
            links: vec![("/sys/dev/block/8:1", SATA)],
            ..FakeSys::default()
        };
        let root = ancestor_crossing_allowed(&table, b"/").unwrap();
        assert_eq!(landed_on(&root, 1, (0, 40), 0x794C_7630), Ok(()));
        let state = crossing_allowed(&table, b"/var/lib/guard-dog", &sys).unwrap();
        assert_eq!(landed_on(&state, 50, (8, 1), 0xEF53), Ok(()));
    }

    #[test]
    fn an_overlay_state_folder_is_refused() {
        let table = parse_mountinfo(b"1 0 0:40 / / rw - overlay overlay rw\n").unwrap();
        let sys = FakeSys::default();
        let root = ancestor_crossing_allowed(&table, b"/").unwrap();
        assert_eq!(
            check_state_mount(&root, 1, &sys),
            Err(NotifyError::NotLocalFilesystem)
        );
    }

    #[test]
    fn a_network_ancestor_is_refused() {
        let table = parse_mountinfo(
            b"\
1 0 8:1 / / rw - ext4 /dev/sda1 rw
20 1 0:30 / /srv rw - nfs4 host:/e rw
50 20 8:1 / /srv/state rw - ext4 /dev/sda1 rw
",
        )
        .unwrap();
        let sys = FakeSys {
            links: vec![("/sys/dev/block/8:1", SATA)],
            ..FakeSys::default()
        };
        assert!(crossing_allowed(&table, b"/srv/state", &sys).is_ok());
        assert!(matches!(
            ancestor_crossing_allowed(&table, b"/srv"),
            Err(NotifyError::NotLocalFilesystem)
        ));
    }

    #[test]
    fn the_new_link_must_match_the_folders_mount_and_device_and_the_temporarys_inode() {
        assert_eq!(check_new_link((50, (8, 1)), 7, (50, (8, 1), 7)), Ok(()));
        for actual in [(51, (8, 1), 7), (50, (8, 2), 7), (50, (8, 1), 8)] {
            assert_eq!(
                check_new_link((50, (8, 1)), 7, actual),
                Err(refuse(DIR_CHANGED_INSTALL))
            );
        }
    }
}

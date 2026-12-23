//! Where Guard Dog's own key lives: `<state_dir>/notify.key`.
//!
//! Guard Dog creates its sender key on first use with OS randomness and
//! saves it in a version 2 file with mode 0600. Reading refuses a symlink,
//! anything that is not a regular file, a file another user could read or
//! write, and a state folder that is not exactly 0700. The folder and the file
//! must both belong to the user running Guard Dog, so a key planted by anyone
//! else (root included) is refused.
//!
//! The five lines give the version, algorithm (`secp256k1-bip340`), creation
//! time in Unix seconds (0 if unknown), SHA-256 fingerprint and secret in hex.
//! On each read, Guard Dog checks whether it can safely upgrade a valid
//! hex-only file through a private 0600 temporary and one atomic rename.
//! While waiting, or if writing or renaming fails, the old key still works
//! and the next start tries again.
//!
//! A paused older installer can delete a replacement if its final inode
//! check fails. Guard Dog leaves a hex-only key and its temporaries alone
//! until it sees exactly one link. Another old process can remove the extra
//! link after 60 seconds while the installer still has the file open for
//! writing. Guard Dog checks for writers running as the same user. An
//! ID-mapped mount can show the folder to another user and hide an older
//! copy running as that user, so stop older copies before switching versions.
//!
//! A possible writer or an incomplete process check delays the upgrade.
//! Containers, login sessions and Linux kernels before 5.14 often limit
//! what Guard Dog can check, so the file can stay in the old format
//! indefinitely. The old key keeps working. Guard Dog does not yet report
//! a pending upgrade.
//!
//! A process under the same user can replace the file between the last
//! check and the rename without detection. Guard Dog never writes a different
//! key there today. Future key rotation and this upgrade must both hold the
//! same exclusive lock on the state folder descriptor while reading and
//! replacing the file. Any run opening the file during another run's rename,
//! including one checking its own upgrade, can get “the key file changed
//! while it was being opened”. Its next start reads the new file.
//!
//! Before it reads or makes the key, the notifier marks itself not dumpable, so
//! a core dump of the notifier never holds the key.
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
//! Every filesystem on the path is judged before it is entered. A block-backed filesystem anywhere on the path (ext2/3/4 or xfs) must sit on a block device proven local. Directories above the state folder may also be on overlay, ZFS, devtmpfs or tmpfs; Guard Dog does not look at where overlay layers or ZFS pools keep their bytes. The state folder, and every mount crossed to reach it from its nearest ancestor, must be tmpfs mounted with `noswap` (Linux 6.4 or newer), or ext2/3/4 or xfs where every device the filesystem writes to is proven local. Ext2, ext3 and ext4 need an internal journal (the kernel names it `<device>-<inode>` in `/proc/fs/jbd2`). Journal-less ext2 and ext4 are refused on purpose. XFS must have no separate log (`logdev=`) or realtime device (`rtdev=`).
//!
//! A block device is proven local only from the kernel's own sysfs view: its `/sys/dev/block/<major>:<minor>` link must lead to a physical bus path that passes through a known local disk controller (SATA, USB below a physical host controller on PCI or a board's own `….usb` controller such as the Raspberry Pi's, NVMe on PCIe, SD/eMMC, virtio, Hyper-V, Xen). Software USB controllers such as `dummy_hcd` and USB/IP are refused. Board controllers named with another suffix, such as `….ehci`, are also refused. Device-mapper and md devices count only when every device below them is proven local; an NVMe multipath head counts only when every controller in its subsystem is an NVMe controller on PCIe. Everything else is refused with `NotLocalFilesystem`: network filesystems, FUSE, btrfs, f2fs, loop, nbd, rbd, zram, iSCSI, Fibre Channel, NVMe over fabrics (tcp, rdma, fc, loop) and any disk on an unknown controller.
//!
//! The mount table is read through a `/proc` descriptor whose filesystem magic was checked first; `self` and `mountinfo` are opened relative to it without crossing a mount.
//! `/proc/fs/jbd2` is read the same way, except that when `/proc/fs` is a separate procfs mount (container runtimes bind-mount it read-only), that one step crosses it and then checks procfs's magic.
//!
//! ZFS and overlay are allowed above the state folder only; the state folder itself is never on them.
//!
//! Guard Dog trusts the host with swap and disk backing. The key in Guard Dog's
//! memory can be paged to swap and can leave the machine if swap is on a network
//! device. Locking that memory is on the backlog. The local-disk check proves how
//! the machine reaches the disk. A USB gadget plugged into a real port or a
//! virtual machine disk can still keep its bytes in a network file.
//!
//! A mount made inside the state folder after it was checked needs root, which is outside this threat model; the link step re-checks that the key landed on the folder's own filesystem.
//!
//! What this does not prove is listed in the pull request and in `crates/README.md`.
//!
//! ```compile_fail,E0061
//! let path = std::path::Path::new("state");
//! let _ = gd_notify::keyfile::load_or_create(path, &mut gd_notify::OsEntropy);
//! ```

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use crate::{NotifyError, SenderKey};
use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;

/// The key file's name inside the state folder.
pub const KEY_FILE_NAME: &str = "notify.key";

/// The `statfs` magic the kernel reports for each trusted type.
fn magic_for(fstype: &[u8]) -> Option<u32> {
    Some(match fstype {
        b"ext2" | b"ext3" | b"ext4" => 0xEF53,
        b"xfs" => 0x5846_5342,
        b"tmpfs" | b"devtmpfs" => 0x0102_1994,
        b"overlay" => 0x794C_7630,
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
    super_opts: Vec<u8>,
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
/// Cleanup uses wall-clock time against the file's mtime. A paused run or
/// clock jump can make a live temporary look stale. Only clean up after a
/// key is installed and a version 1 creator no longer needs its other link.
const STALE_AFTER: std::time::Duration = std::time::Duration::from_secs(60);

fn is_stale(mtime: Option<i64>, now_secs: u64) -> bool {
    mtime.is_some_and(|mtime| {
        i128::from(now_secs) - i128::from(mtime) >= i128::from(STALE_AFTER.as_secs())
    })
}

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
        let super_opts = tail.next().filter(|f| !f.is_empty()).ok_or(refused)?;
        table.push(Mount {
            id,
            dev,
            mount_point,
            fstype: fstype.to_vec(),
            super_opts: super_opts.to_vec(),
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

/// True when /proc/fs is its own mount and every mount there is procfs
/// (container runtimes bind-mount it read-only onto itself).
fn proc_fs_may_be_crossed(table: &[Mount]) -> bool {
    let at = mounts_at(table, b"/proc/fs");
    !at.is_empty() && at.iter().all(|m| m.fstype == b"proc")
}

/// sysfs, as Guard Dog reads it. Tests inject a fixture.
trait SysView {
    /// The target text of the symlink at this absolute /sys path, or None.
    fn read_link(&self, path: &[u8]) -> Option<Vec<u8>>;
    /// The names inside this absolute /sys folder (no "." or ".."), or None.
    fn list_dir(&self, path: &[u8]) -> Option<Vec<Vec<u8>>>;
    /// The names in /proc/fs/jbd2, or None.
    fn journals(&self) -> Option<Vec<Vec<u8>>>;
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
    NvmeHead(Vec<u8>),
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
        || !is_controller_name(controller)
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

fn is_usb_root_hub(part: &[u8]) -> bool {
    part.strip_prefix(b"usb").is_some_and(all_digits)
}

fn is_pci_function(part: &[u8]) -> bool {
    part.len() == 12
        && part.iter().enumerate().all(|(index, byte)| match index {
            4 | 7 => *byte == b':',
            10 => *byte == b'.',
            _ => byte.is_ascii_hexdigit(),
        })
}

fn is_platform_usb_node(part: &[u8]) -> bool {
    part.strip_suffix(b".usb")
        .is_some_and(|address| !address.is_empty() && address.iter().all(u8::is_ascii_hexdigit))
}

fn is_dwc3_xhci(part: &[u8]) -> bool {
    part.strip_prefix(b"xhci-hcd.")
        .is_some_and(|id| all_digits(id.strip_suffix(b".auto").unwrap_or(id)))
}

fn usb_hosts_are_physical(before: &[&[u8]]) -> bool {
    let on_platform = before.first() == Some(&b"platform".as_slice());
    let mut hubs = before
        .iter()
        .enumerate()
        .filter(|(_, part)| is_usb_root_hub(part))
        .peekable();
    hubs.peek().is_some()
        && hubs.all(|(index, _)| {
            let Some(parent_index) = index.checked_sub(1) else {
                return false;
            };
            let Some(parent) = before.get(parent_index) else {
                return false;
            };
            (is_pci_function(parent)
                && before
                    .get(..parent_index)
                    .is_some_and(|above| above.iter().any(|part| is_pci_bus(part))))
                || (on_platform
                    && (is_platform_usb_node(parent)
                        || (is_dwc3_xhci(parent)
                            && parent_index
                                .checked_sub(1)
                                .and_then(|i| before.get(i))
                                .is_some_and(|node| is_platform_usb_node(node)))))
        })
}

fn is_controller_name(name: &[u8]) -> bool {
    name.strip_prefix(b"nvme").is_some_and(all_digits)
}

fn is_pci_nvme_controller(path: &[u8], name: &[u8]) -> bool {
    let Some(path) = path.strip_prefix(b"/sys/devices/") else {
        return false;
    };
    let parts: Vec<&[u8]> = path.split(|b| *b == b'/').collect();
    let [bus @ .., b"nvme", controller] = parts.as_slice() else {
        return false;
    };
    *controller == name
        && bus.first() != Some(&b"virtual".as_slice())
        && bus.iter().any(|part| is_pci_bus(part))
}

fn is_nvme_head(name: &[u8]) -> bool {
    let Some(namespace) = name.strip_prefix(b"nvme") else {
        return false;
    };
    let mut fields = namespace.splitn(2, |b| *b == b'n');
    fields.next().is_some_and(all_digits) && fields.next().is_some_and(all_digits)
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
            b"dummy_hcd",
            b"nvme-fabrics",
        ]
        .iter()
        .any(|prefix| p.starts_with(prefix))
    }) {
        return Backing::Refused;
    }
    if parts.contains(&b"nvme-subsystem".as_slice()) {
        let [b"virtual", b"nvme-subsystem", subsys, head, rest @ ..] = parts.as_slice() else {
            return Backing::Refused;
        };
        let valid_partition = match rest {
            [] => true,
            [partition] => partition
                .strip_prefix(*head)
                .and_then(|p| p.strip_prefix(b"p"))
                .is_some_and(all_digits),
            _ => false,
        };
        return if subsys.strip_prefix(b"nvme-subsys").is_some_and(all_digits)
            && is_nvme_head(head)
            && valid_partition
        {
            Backing::NvmeHead([b"/sys/devices/virtual/nvme-subsystem/".as_slice(), subsys].concat())
        } else {
            Backing::Refused
        };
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
    if before.iter().any(|p| is_usb_root_hub(p)) {
        return if usb_hosts_are_physical(before) {
            Backing::Local
        } else {
            Backing::Refused
        };
    }
    if before.iter().any(|p| {
        *p == b"mmc_host"
            || p.starts_with(b"VMBUS:")
            || p.starts_with(b"MSFT1000:")
            || [b"ata".as_slice(), b"virtio"]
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
    block_device_path(sys, major, minor).is_some_and(|path| device_is_local(sys, &path, 0))
}

fn block_device_path(sys: &dyn SysView, major: u32, minor: u32) -> Option<Vec<u8>> {
    let target = sys.read_link(format!("/sys/dev/block/{major}:{minor}").as_bytes())?;
    resolve_sys_link(b"/sys/dev/block", &target)
}

fn device_name(sys: &dyn SysView, major: u32, minor: u32) -> Option<Vec<u8>> {
    let path = block_device_path(sys, major, minor)?;
    path.rsplit(|b| *b == b'/').next().map(<[u8]>::to_vec)
}

fn device_is_local(sys: &dyn SysView, path: &[u8], depth: u8) -> bool {
    match classify_device_path(path) {
        Backing::Local => true,
        Backing::Refused => false,
        Backing::NvmeHead(dir) => {
            let Some(names) = sys.list_dir(&dir) else {
                return false;
            };
            let mut controllers = names
                .iter()
                .filter(|name| is_controller_name(name))
                .peekable();
            controllers.peek().is_some()
                && controllers.all(|name| {
                    sys.read_link(&[dir.as_slice(), b"/", name].concat())
                        .and_then(|target| resolve_sys_link(&dir, &target))
                        .is_some_and(|path| is_pci_nvme_controller(&path, name))
                })
        }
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

fn has_option(opts: &[u8], prefixes: &[&[u8]]) -> bool {
    opts.split(|b| *b == b',')
        .any(|item| prefixes.iter().any(|prefix| item.starts_with(prefix)))
}

fn has_flag(opts: &[u8], flag: &[u8]) -> bool {
    opts.split(|b| *b == b',').any(|item| item == flag)
}

fn journal_is_internal(device: &[u8], journals: &[Vec<u8>]) -> bool {
    journals.iter().any(|name| {
        name.strip_prefix(device)
            .and_then(|suffix| suffix.strip_prefix(b"-"))
            .is_some_and(all_digits)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Trusted,
    TmpfsHasDevice,
    TmpfsSwappable,
    DiskNotLocal,
    JournalOption,
    JournalsUnavailable,
    JournalNotInternal,
    XfsSecondDevice,
    TypeNotAllowed,
}

impl Verdict {
    #[cfg(test)]
    fn code(self) -> &'static str {
        match self {
            Self::Trusted => "ok",
            Self::TmpfsHasDevice => "tmpfs-has-a-device",
            Self::TmpfsSwappable => "tmpfs-without-noswap",
            Self::DiskNotLocal => "disk-not-proven-local",
            Self::JournalOption => "journal-option",
            Self::JournalsUnavailable => "journal-list-unavailable",
            Self::JournalNotInternal => "journal-not-internal",
            Self::XfsSecondDevice => "xfs-log-or-realtime-device",
            Self::TypeNotAllowed => "type-not-allowed",
        }
    }
}

fn key_mount_verdict(m: &Mount, sys: &dyn SysView) -> Verdict {
    let (major, minor) = m.dev;
    let local_disk = || major != 0 && block_device_is_local(sys, major, minor);
    match m.fstype.as_slice() {
        b"tmpfs" if major != 0 => Verdict::TmpfsHasDevice,
        b"tmpfs" if !has_flag(&m.super_opts, b"noswap") => Verdict::TmpfsSwappable,
        b"tmpfs" => Verdict::Trusted,
        b"ext2" | b"ext3" | b"ext4" => {
            if !local_disk() {
                return Verdict::DiskNotLocal;
            }
            if has_option(&m.super_opts, &[b"journal_dev=", b"journal_path="]) {
                return Verdict::JournalOption;
            }
            let Some(journals) = sys.journals() else {
                return Verdict::JournalsUnavailable;
            };
            let Some(name) = device_name(sys, major, minor) else {
                return Verdict::DiskNotLocal;
            };
            if journal_is_internal(&name, &journals) {
                Verdict::Trusted
            } else {
                Verdict::JournalNotInternal
            }
        }
        b"xfs" if !local_disk() => Verdict::DiskNotLocal,
        b"xfs" if has_option(&m.super_opts, &[b"logdev=", b"rtdev="]) => Verdict::XfsSecondDevice,
        b"xfs" => Verdict::Trusted,
        _ => Verdict::TypeNotAllowed,
    }
}

fn ancestor_verdict(m: &Mount, sys: &dyn SysView) -> Verdict {
    let (major, minor) = m.dev;
    match m.fstype.as_slice() {
        b"tmpfs" | b"devtmpfs" if major != 0 => Verdict::TmpfsHasDevice,
        b"tmpfs" | b"devtmpfs" | b"overlay" | b"zfs" => Verdict::Trusted,
        b"ext2" | b"ext3" | b"ext4" | b"xfs" => {
            if major != 0 && block_device_is_local(sys, major, minor) {
                Verdict::Trusted
            } else {
                Verdict::DiskNotLocal
            }
        }
        _ => Verdict::TypeNotAllowed,
    }
}

/// A key-tier mount must keep every device it writes to local.
fn mount_is_trusted(m: &Mount, sys: &dyn SysView) -> bool {
    key_mount_verdict(m, sys) == Verdict::Trusted
}

fn ancestor_is_trusted(m: &Mount, sys: &dyn SysView) -> bool {
    ancestor_verdict(m, sys) == Verdict::Trusted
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
    sys: &dyn SysView,
) -> Result<Vec<&'a Mount>, NotifyError> {
    checked_crossing(table, point, |m| ancestor_is_trusted(m, sys))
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

// A version 1 creator still checking its link will unlink notify.key if
// we replace the inode. Age cannot tell us whether that check has finished.
fn should_upgrade(legacy: bool, links: Option<u32>) -> bool {
    legacy && links == Some(1)
}

fn can_replace_legacy(legacy: bool, links: Option<u32>, writer: Option<bool>) -> bool {
    should_upgrade(legacy, links) && writer == Some(false)
}

// Linux reserves these inode numbers for its initial PID and user namespaces.
// A private namespace or a filtered procfs can hide an older installer.
fn full_process_view(pid: &[u8], user: &[u8], options: &[u8]) -> bool {
    pid == b"pid:[4026531836]"
        && user == b"user:[4026531837]"
        && options.split(|b| *b == b',').all(|option| {
            !option.starts_with(b"hidepid") || matches!(option, b"hidepid=0" | b"hidepid=off")
        })
}

// Only use complete lines from a bounded procfs read.
fn proc_field<'a>(bytes: &'a [u8], field: &[u8]) -> Option<&'a str> {
    let line = bytes
        .split_inclusive(|b| *b == b'\n')
        .find_map(|line| line.strip_suffix(b"\n")?.strip_prefix(field))?;
    std::str::from_utf8(line.trim_ascii()).ok()
}

fn writes_inode(info: &[u8], inode: u64) -> Option<bool> {
    let flags = u32::from_str_radix(proc_field(info, b"flags:")?, 8).ok()?;
    let ino = proc_field(info, b"ino:")?.parse::<u64>().ok()?;
    // Comparing only inode numbers also covers a writer on a bind mount.
    // An equal number on another device can only postpone the upgrade.
    Some(flags & 3 != 0 && ino == inode)
}

// A descriptor opened under the temporary name keeps that name after
// unlink. Bind mounts can show the same directory under different paths.
// Only look at the basename in memory, never follow the link.
fn deleted_temporary(target: &[u8]) -> bool {
    target
        .strip_suffix(b" (deleted)")
        .and_then(|path| path.rsplit(|&b| b == b'/').next())
        .is_some_and(|name| is_temp_name(OsStr::from_bytes(name)))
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

pub(crate) mod format;

#[cfg(target_os = "linux")]
mod linux;

// Only lib.rs's test_support helper calls this. The public store always
// checks for a real writer, even when Cargo unifies the test feature.
#[cfg(all(target_os = "linux", feature = "test-support"))]
pub(crate) use linux::load_fixture_with as load_or_create_with;

/// Reads Guard Dog's key, creating it on first use. `state_dir` must already
/// exist with mode 0700 and belong to the user running Guard Dog, and must be
/// an absolute path whose folders above it are not open to other users.
/// `state_dir` must be the folder's real path: no symlink anywhere on it.
#[cfg(target_os = "linux")]
pub fn load_or_create(state_dir: &Path) -> Result<SenderKey, NotifyError> {
    linux::load_or_create_with(state_dir, &mut crate::OsEntropy).map(SenderKey::new)
}

/// The key store is available on Linux only.
#[cfg(not(target_os = "linux"))]
pub fn load_or_create(_state_dir: &Path) -> Result<SenderKey, NotifyError> {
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
        links: Vec<(String, String)>,
        dirs: Vec<(String, Vec<&'static str>)>,
        journals: Option<Vec<&'static str>>,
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

        fn journals(&self) -> Option<Vec<Vec<u8>>> {
            self.journals
                .as_ref()
                .map(|names| names.iter().map(|n| n.as_bytes().to_vec()).collect())
        }
    }

    fn sata_link(minor: u32) -> (String, String) {
        (
            format!("/sys/dev/block/8:{minor}"),
            format!("{}{minor}", SATA.strip_suffix('1').unwrap()),
        )
    }

    #[test]
    fn a_separate_proc_mount_at_proc_fs_may_be_crossed_and_nothing_else() {
        let base = "\
1 0 0:40 / / rw - overlay overlay rw
500 1 0:60 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
";
        let proc_bind =
            "600 500 0:60 /fs /proc/fs ro,nosuid,nodev,noexec,relatime - proc proc rw\n";
        for (index, (extra, expected)) in [
            (vec![], false),
            (vec![proc_bind], true),
            (
                vec![proc_bind, "601 600 0:61 / /proc/fs rw - tmpfs tmpfs rw\n"],
                false,
            ),
            (vec!["602 500 0:61 / /proc/fs rw - tmpfs tmpfs rw\n"], false),
            (
                vec!["603 500 0:60 /fs/jbd2 /proc/fs/jbd2 ro - proc proc rw\n"],
                false,
            ),
            (
                vec!["604 500 0:60 /fs /proc/fsx ro - proc proc rw\n"],
                false,
            ),
            (
                vec![proc_bind, "605 600 0:60 /fs /proc/fs ro - proc proc rw\n"],
                true,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let table = parse_mountinfo((base.to_owned() + &extra.concat()).as_bytes()).unwrap();
            assert_eq!(proc_fs_may_be_crossed(&table), expected, "index {index}");
        }
    }

    #[test]
    fn every_key_tier_refusal_has_its_own_fixed_reason_code() {
        use Verdict::*;
        let table = parse_mountinfo(
            b"\
1 0 8:1 / /a rw - ext4 /dev/sda1 rw
2 0 8:3 / /b rw - ext4 /dev/sda3 rw
3 0 8:4 / /c rw - ext4 /dev/sda4 rw,journal_path=/dev/nbd0
4 0 43:0 / /d rw - ext4 /dev/nbd0 rw
5 0 8:6 / /e rw - xfs /dev/sda6 rw,logdev=/dev/nbd1
6 0 0:50 / /f rw - tmpfs tmpfs rw,size=1m
7 0 0:51 / /g rw - tmpfs tmpfs rw,size=1m,noswap
8 0 8:9 / /h rw - tmpfs tmpfs rw,noswap
9 0 0:52 / /i rw - nfs4 host:/e rw
10 0 8:10 / /j rw - ext2 /dev/sda10 rw
",
        )
        .unwrap();
        let mut sys = FakeSys {
            links: [1, 3, 4, 6, 10]
                .into_iter()
                .map(sata_link)
                .chain([("/sys/dev/block/43:0".into(), NBD.into())])
                .collect(),
            journals: Some(vec!["sda1-8"]),
            ..FakeSys::default()
        };
        let expected = [
            Trusted,
            JournalNotInternal,
            JournalOption,
            DiskNotLocal,
            XfsSecondDevice,
            TmpfsSwappable,
            Trusted,
            TmpfsHasDevice,
            TypeNotAllowed,
            JournalNotInternal,
        ];
        assert_eq!(table.len(), expected.len(), "table length");
        for (index, (m, verdict)) in table.iter().zip(expected).enumerate() {
            assert_eq!(key_mount_verdict(m, &sys), verdict, "index {index}");
        }
        sys.journals = None;
        assert_eq!(
            key_mount_verdict(&table[0], &sys),
            JournalsUnavailable,
            "index 10"
        );

        let mut codes = std::collections::BTreeSet::new();
        for (index, verdict) in [
            Trusted,
            TmpfsHasDevice,
            TmpfsSwappable,
            DiskNotLocal,
            JournalOption,
            JournalsUnavailable,
            JournalNotInternal,
            XfsSecondDevice,
            TypeNotAllowed,
        ]
        .into_iter()
        .enumerate()
        {
            let code = verdict.code();
            assert!(
                !code.is_empty() && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'),
                "index {index}"
            );
            assert!(codes.insert(code), "index {index}");
        }
    }

    #[test]
    fn a_filesystem_whose_second_device_cannot_be_proven_local_is_refused_for_the_key() {
        let table = parse_mountinfo(
            b"\
22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw
50 22 8:3 / /k/ext4-extjournal rw,relatime - ext4 /dev/sda3 rw,data=journal
51 22 8:4 / /k/xfs-rt rw,relatime - xfs /dev/sda4 rw,attr2,inode64,logbufs=8,logbsize=32k,rtdev=/dev/nbd0,noquota
52 22 8:5 / /k/xfs-log rw,relatime - xfs /dev/sda5 rw,attr2,inode64,logdev=/dev/nbd1,noquota
53 22 8:6 / /k/xfs rw,relatime - xfs /dev/sda6 rw,attr2,inode64,logbufs=8,logbsize=32k,noquota
54 22 8:7 / /k/ext4 rw,relatime - ext4 /dev/sda7 rw
55 22 8:8 / /k/ext4-nojournal rw,relatime - ext4 /dev/sda8 rw
56 22 8:9 / /k/f2fs rw,relatime - f2fs /dev/sda9 rw,lazytime,background_gc=on
57 22 8:10 / /k/ext2 rw,relatime - ext2 /dev/sda10 rw
58 22 8:11 / /k/ext4-jpath rw,relatime - ext4 /dev/sda11 rw,journal_path=/dev/nbd2
59 22 8:12 / /k/ext2-journal rw,relatime - ext2 /dev/sda12 rw
60 22 8:13 / /k/ext2-extjournal rw,relatime - ext2 /dev/sda13 rw
",
        ).unwrap();
        let mut sys = FakeSys {
            links: [1].into_iter().chain(3..=13).map(sata_link).collect(),
            journals: Some(vec![
                "sda1-8", "nbd0", "sda7-8", "sda11-8", "sda12-8", "nbd3",
            ]),
            ..FakeSys::default()
        };
        let refused = Err(NotifyError::NotLocalFilesystem);
        for (index, (point, id, expected)) in [
            ("/k/ext4-extjournal", 50, refused),
            ("/k/xfs-rt", 51, refused),
            ("/k/xfs-log", 52, refused),
            ("/k/xfs", 53, Ok(())),
            ("/k/ext4", 54, Ok(())),
            ("/k/ext4-nojournal", 55, refused),
            ("/k/f2fs", 56, refused),
            ("/k/ext2", 57, refused),
            ("/k/ext4-jpath", 58, refused),
            ("/k/ext2-journal", 59, Ok(())),
            ("/k/ext2-extjournal", 60, refused),
        ]
        .into_iter()
        .enumerate()
        {
            let point = point.as_bytes();
            assert_eq!(
                crossing_allowed(&table, point, &sys).map(|_| ()),
                expected,
                "index {index}"
            );
            assert_eq!(
                check_state_mount(&mounts_at(&table, point), id, &sys),
                expected,
                "index {index}"
            );
        }
        sys.journals = None;
        assert_eq!(
            crossing_allowed(&table, b"/k/ext4", &sys).map(|_| ()),
            refused,
            "tail 0"
        );
        assert_eq!(
            crossing_allowed(&table, b"/k/ext2-journal", &sys).map(|_| ()),
            refused,
            "tail 1"
        );
        assert!(crossing_allowed(&table, b"/k/xfs", &sys).is_ok(), "tail 2");
    }

    #[test]
    fn a_journal_belongs_only_to_its_exact_device() {
        for (index, (device, journals, expected)) in [
            ("sda1", &["sda1-8"][..], true),
            ("sda1", &["nbd0", "sda1-12"], true),
            ("sda1", &["sda10-8"], false),
            ("sda1", &["sda1"], false),
            ("sda1", &["sda1-"], false),
            ("sda1", &["sda1-8x"], false),
            ("sda1", &["sda-8"], false),
            ("sda1", &[], false),
            ("dm-1", &["dm-1-8"], true),
            ("dm-1", &["dm-10-8"], false),
            ("dm-1", &["dm-1"], false),
        ]
        .into_iter()
        .enumerate()
        {
            let journals: Vec<_> = journals
                .iter()
                .map(|name| name.as_bytes().to_vec())
                .collect();
            assert_eq!(
                journal_is_internal(device.as_bytes(), &journals),
                expected,
                "index {index}"
            );
        }
    }

    #[test]
    fn a_block_backed_ancestor_on_a_network_disk_is_refused() {
        let table = parse_mountinfo(
            b"\
1 0 8:1 / / rw,relatime - ext4 /dev/sda1 rw
20 1 43:0 / /srv rw,relatime - ext4 /dev/nbd0 rw
50 20 8:3 /state /srv/state rw,relatime - ext4 /dev/sda3 rw
",
        )
        .unwrap();
        let sys = FakeSys {
            links: vec![
                sata_link(1),
                sata_link(3),
                ("/sys/dev/block/43:0".into(), NBD.into()),
            ],
            journals: Some(vec!["sda1-8", "sda3-8", "nbd0-8"]),
            ..FakeSys::default()
        };
        assert!(ancestor_crossing_allowed(&table, b"/", &sys).is_ok());
        assert!(matches!(
            ancestor_crossing_allowed(&table, b"/srv", &sys),
            Err(NotifyError::NotLocalFilesystem)
        ));
        assert!(crossing_allowed(&table, b"/srv/state", &sys).is_ok());
    }

    #[test]
    fn ancestors_without_a_disk_follow_amendment_a_and_btrfs_and_f2fs_are_refused() {
        let table = parse_mountinfo(
            b"\
1 0 0:40 / / rw - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w
30 1 0:45 /@home /home rw - btrfs /dev/sda2 rw,subvol=/@home
31 1 0:46 / /tank rw - zfs tank rw,xattr,noacl
32 1 0:5 / /dev rw - devtmpfs devtmpfs rw,size=4096k,mode=755
33 1 0:47 / /run rw - tmpfs tmpfs rw,mode=755
34 1 8:9 / /f rw - f2fs /dev/sda9 rw
35 1 8:4 / /x rw - xfs /dev/sda4 rw,attr2,inode64,rtdev=/dev/nbd0,noquota
36 1 8:6 / /e rw - ext4 /dev/sda6 rw
",
        )
        .unwrap();
        let sys = FakeSys {
            links: [4, 6, 9].into_iter().map(sata_link).collect(),
            journals: Some(vec![]),
            ..FakeSys::default()
        };
        for (index, point) in ["/", "/tank", "/dev", "/run", "/x", "/e"]
            .into_iter()
            .enumerate()
        {
            assert!(
                ancestor_crossing_allowed(&table, point.as_bytes(), &sys).is_ok(),
                "index {index}"
            );
        }
        for (index, point) in ["/home", "/f"].into_iter().enumerate() {
            assert!(
                matches!(
                    ancestor_crossing_allowed(&table, point.as_bytes(), &sys),
                    Err(NotifyError::NotLocalFilesystem)
                ),
                "index {index}"
            );
        }
        for (index, point) in ["/x", "/e"].into_iter().enumerate() {
            assert!(
                matches!(
                    crossing_allowed(&table, point.as_bytes(), &sys),
                    Err(NotifyError::NotLocalFilesystem)
                ),
                "index {index}"
            );
        }
    }

    #[test]
    fn an_nvme_multipath_head_is_local_only_when_every_controller_is_on_pcie() {
        let base = "/sys/devices/virtual/nvme-subsystem";
        let links = [
            "0/nvme0n1",
            "0/nvme0n1/nvme0n1p1",
            "1/nvme1n1/nvme1n1p2",
            "2/nvme2n1",
            "3/nvme3n1",
            "4/nvme4n1",
            "5/nvme5n1",
            "0/nvme0n1/extra",
            "6/nvme6n1",
        ]
        .into_iter()
        .enumerate()
        .map(|(minor, head)| {
            (
                format!("/sys/dev/block/259:{minor}"),
                format!("../../devices/virtual/nvme-subsystem/nvme-subsys{head}"),
            )
        });
        let controllers = [
            (
                "0/nvme0",
                "../../../pci0000:00/0000:00:1d.0/0000:3d:00.0/nvme/nvme0",
            ),
            (
                "1/nvme1",
                "../../../pci0000:00/0000:00:01.0/0000:01:00.0/nvme/nvme1",
            ),
            (
                "1/nvme2",
                "../../../pci0000:00/0000:00:01.1/0000:02:00.0/nvme/nvme2",
            ),
            (
                "2/nvme3",
                "../../../pci0000:00/0000:00:02.0/0000:04:00.0/nvme/nvme3",
            ),
            ("2/nvme4", "../../nvme-fabrics/ctl/nvme4"),
            (
                "4/nvme5",
                "../../../pci0000:00/0000:00:03.0/0000:05:00.0/nvme/nvme9",
            ),
            (
                "5/nvme6",
                "/sys/devices/pci0000:00/0000:00:03.0/0000:06:00.0/nvme/nvme6",
            ),
        ]
        .into_iter()
        .map(|(path, target)| (format!("{base}/nvme-subsys{path}"), target.into()));
        let dirs = [
            vec![
                "firmware_rev",
                "iopolicy",
                "model",
                "nvme0",
                "nvme0n1",
                "power",
                "serial",
                "subsysnqn",
                "subsystype",
                "uevent",
            ],
            vec!["model", "nvme1", "nvme1n1", "nvme2"],
            vec!["model", "nvme2n1", "nvme3", "nvme4"],
            vec!["model", "nvme3n1"],
            vec!["nvme4n1", "nvme5"],
            vec!["nvme5n1", "nvme6"],
        ]
        .into_iter()
        .enumerate()
        .map(|(index, names)| (format!("{base}/nvme-subsys{index}"), names));
        let sys = FakeSys {
            links: links.chain(controllers).collect(),
            dirs: dirs.collect(),
            ..FakeSys::default()
        };
        for minor in 0..=8 {
            assert_eq!(
                block_device_is_local(&sys, 259, minor),
                minor <= 2,
                "index {minor}"
            );
        }
    }

    #[test]
    fn a_temporary_without_a_reported_mtime_is_never_stale() {
        const NOW: i64 = 1_000_000;
        for (index, (mtime, expected)) in [
            (None, false),
            (Some(0), true),
            (Some(NOW - 60), true),
            (Some(NOW - 59), false),
            (Some(NOW), false),
            (Some(NOW + 10), false),
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(
                is_stale(mtime, u64::try_from(NOW).unwrap()),
                expected,
                "index {index}"
            );
        }
    }

    #[test]
    fn mountinfo_lines_are_read_whole_and_a_truncated_line_is_refused() {
        let mounts = parse_mountinfo(MOUNTINFO).unwrap();
        let expected = [
            (
                22,
                (8, 1),
                b"/".as_slice(),
                b"ext4".as_slice(),
                b"rw".as_slice(),
            ),
            (30, (0, 27), b"/srv/nfs", b"nfs4", b"rw,vers=4.2"),
            (31, (0, 28), b"/srv/nfs/local", b"xfs", b"rw"),
            (32, (0, 29), b"/mnt/share", b"cifs", b"rw"),
            (33, (0, 30), b"/mnt/my disk", b"xfs", b"rw"),
        ];
        assert_eq!(mounts.len(), expected.len());
        for (m, (id, dev, point, kind, opts)) in mounts.iter().zip(expected) {
            assert_eq!(m.id, id);
            assert_eq!(m.dev, dev);
            assert!(
                m.mount_point == point && m.fstype == kind && m.super_opts == opts,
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
    fn only_ext_xfs_and_tmpfs_are_trusted_and_each_has_its_magic() {
        for (kind, magic) in [
            ("ext2", 0xEF53),
            ("ext3", 0xEF53),
            ("ext4", 0xEF53),
            ("xfs", 0x5846_5342),
            ("tmpfs", 0x0102_1994),
            ("overlay", 0x794C_7630),
            ("zfs", 0x2FC1_2FC1),
            ("devtmpfs", 0x0102_1994),
        ] {
            assert_eq!(magic_for(kind.as_bytes()), Some(magic));
        }
        for kind in [
            "nfs4",
            "cifs",
            "fuse.sshfs",
            "autofs",
            "proc",
            "9p",
            "f2fs",
            "btrfs",
        ] {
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
34 22 0:40 / /mnt/t rw - tmpfs tmpfs rw,noswap
35 22 0:41 / /mnt/b rw - btrfs /dev/sdc1 rw
36 22 0:42 / /mnt/o rw - overlay overlay rw
37 22 0:43 / /mnt/z rw - ext4 /dev/sdd1 rw
38 22 43:0 / /nbd rw - ext4 /dev/nbd0 rw
39 22 0:44 / /mnt/s rw - tmpfs tmpfs rw,size=1m
40 22 0:45 / /mnt/n rw - tmpfs tmpfs rw,noswapx
",
        )
        .unwrap();
        let sys = FakeSys {
            links: vec![
                ("/sys/dev/block/8:1".into(), SATA.into()),
                ("/sys/dev/block/8:17".into(), USB.into()),
                ("/sys/dev/block/43:0".into(), NBD.into()),
            ],
            journals: Some(vec!["sda1-8", "sdb1-8"]),
            ..FakeSys::default()
        };
        for point in ["/", "/data", "/mnt/t"] {
            assert!(crossing_allowed(&table, point.as_bytes(), &sys).is_ok());
        }
        for (index, point) in [
            "/srv", "/stack", "/mnt/b", "/mnt/o", "/mnt/z", "/nbd", "/nothing", "/mnt/s", "/mnt/n",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                matches!(
                    crossing_allowed(&table, point.as_bytes(), &sys),
                    Err(NotifyError::NotLocalFilesystem)
                ),
                "index {index}"
            );
        }
    }

    #[test]
    fn usb_storage_counts_only_below_a_physical_host_controller() {
        let mut sys = FakeSys::default();
        let local = [
            "platform/scb/fd500000.pcie/pci0000:01/0000:01:00.0/usb2/2-1/2-1:1.0",
            "platform/soc/3f980000.usb/usb1/1-1/1-1.3/1-1.3:1.0",
            "platform/axi/1000120000.pcie/1f00200000.usb/xhci-hcd.0/usb1/1-1/1-1:1.0",
            "platform/fc000000.usb/xhci-hcd.0.auto/usb2/2-1/2-1:1.0",
            "pci0000:00/0000:00:14.0/usb2/2-1/2-1:1.0",
        ];
        let refused = [
            "platform/dummy_hcd.0/usb1/1-1/1-1:1.0",
            "platform/vhci_hcd.0/usb3/3-1/3-1:1.0",
            "usb1/1-1/1-1:1.0",
            "platform/0000:00:14.0/usb2/2-1/2-1:1.0",
            "soc/3f980000.usb/usb1/1-1/1-1:1.0",
            "platform/soc/dummy/xhci-hcd.0/usb1/1-1/1-1:1.0",
            "platform/dummy_hcd.1/usb2/2-1/2-1:1.0/ata3",
            "platform/soc/xyz.usb/usb1/1-1/1-1:1.0",
            "pci0000:00/0000:00:14.0/dummy_hcd.0/usb3/3-1/3-1:1.0",
        ];
        for (major, paths, expected) in
            [(8, local.as_slice(), true), (9, refused.as_slice(), false)]
        {
            for (index, path) in paths.iter().enumerate() {
                let minor = u32::try_from(index + 1).unwrap();
                sys.links.push((
                    format!("/sys/dev/block/{major}:{minor}"),
                    format!("../../devices/{path}/host0/target0:0:0/0:0:0:0/block/sda/sda1"),
                ));
                assert_eq!(
                    block_device_is_local(&sys, major, minor),
                    expected,
                    "index {minor}"
                );
            }
        }
    }

    #[test]
    fn block_devices_are_local_only_on_a_known_local_bus() {
        let sys = FakeSys {
            links: vec![
                ("/sys/dev/block/8:1".into(), SATA.into()),
                (
                    "/sys/dev/block/8:2".into(),
                    "../../devices/platform/scb/fd500000.pcie/pci0000:01/0000:01:00.0/usb2/2-1/2-1:1.0/host0/target0:0:0/0:0:0:0/block/sda/sda2".into(),
                ),
                (
                    "/sys/dev/block/8:3".into(),
                    "../../devices/platform/emmc2bus/fe340000.mmc/mmc_host/mmc0/mmc0:aaaa/block/mmcblk0/mmcblk0p2".into(),
                ),
                (
                    "/sys/dev/block/8:4".into(),
                    "../../devices/pci0000:00/0000:00:01.1/0000:01:00.0/nvme/nvme0/nvme0n1".into(),
                ),
                (
                    "/sys/dev/block/8:5".into(),
                    "../../devices/pci0000:00/0000:00:01.1/0000:01:00.0/nvme/nvme0/nvme0n1/nvme0n1p1".into(),
                ),
                (
                    "/sys/dev/block/8:6".into(),
                    "../../devices/pci0000:00/0000:00:04.0/virtio1/block/vda/vda1".into(),
                ),
                (
                    "/sys/dev/block/8:7".into(),
                    "../../devices/LNXSYSTM:00/LNXSYBUS:00/ACPI0004:00/VMBUS:00/f8b3781b-1e82-4818-a1c3-63d806ec15bb/host0/target0:0:0/0:0:0:0/block/sda/sda1".into(),
                ),
                (
                    "/sys/dev/block/8:8".into(),
                    "../../devices/vbd-51712/block/xvda/xvda1".into(),
                ),
                ("/sys/dev/block/9:1".into(), NBD.into()),
                ("/sys/dev/block/9:2".into(), "../../devices/virtual/block/rbd0".into()),
                ("/sys/dev/block/9:3".into(), "../../devices/virtual/block/loop0".into()),
                ("/sys/dev/block/9:4".into(), "../../devices/virtual/block/zram0".into()),
                (
                    "/sys/dev/block/9:5".into(),
                    "../../devices/platform/host3/session1/target3:0:0/3:0:0:0/block/sdb/sdb1".into(),
                ),
                (
                    "/sys/dev/block/9:6".into(),
                    "../../devices/pci0000:00/0000:00:03.0/0000:05:00.0/host1/rport-1:0-0/target1:0:0/1:0:0:0/block/sdc".into(),
                ),
                (
                    "/sys/dev/block/9:7".into(),
                    "../../devices/platform/vhci_hcd.0/usb3/3-1/3-1:1.0/host4/target4:0:0/4:0:0:0/block/sdd".into(),
                ),
                (
                    "/sys/dev/block/9:8".into(),
                    "../../devices/virtual/nvme-fabrics/ctl/nvme1/nvme1n1".into(),
                ),
                // No subsystem folder is listed, so this head has no proven controller.
                (
                    "/sys/dev/block/9:9".into(),
                    "../../devices/virtual/nvme-subsystem/nvme-subsys0/nvme0n1".into(),
                ),
                (
                    "/sys/dev/block/9:10".into(),
                    "../../devices/pci0000:00/0000:00:02.0/0000:03:00.0/host0/target0:2:0/0:2:0:0/block/sda".into(),
                ),
                (
                    "/sys/dev/block/9:11".into(),
                    "/sys/devices/pci0000:00/0000:00:1f.2/ata1/host0/target0:0:0/0:0:0:0/block/sda".into(),
                ),
                ("/sys/dev/block/9:12".into(), "../../../../../x".into()),
                (
                    "/sys/dev/block/9:13".into(),
                    "../../devices/platform/nvme/nvme0/nvme0n1".into(),
                ),
                (
                    "/sys/dev/block/9:14".into(),
                    "../../devices/platform/ata1/nvme/nvme0/block/nvme0n1".into(),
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
            // 9:15 is missing.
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
                ("/sys/dev/block/253:0".into(), "../../devices/virtual/block/dm-0".into()),
                (
                    "/sys/dev/block/9:1".into(),
                    "../../devices/virtual/block/md0/md0p1".into(),
                ),
                ("/sys/devices/virtual/block/dm-0/slaves/sda3".into(), SATA_SLAVE.into()),
                ("/sys/devices/virtual/block/dm-0/slaves/nbd0".into(), "../../nbd0".into()),
                ("/sys/devices/virtual/block/md0/slaves/sda1".into(), SATA_SLAVE.into()),
                (
                    "/sys/devices/virtual/block/md0/slaves/sdb1".into(),
                    "../../../../pci0000:00/0000:00:1f.2/ata2/host1/target1:0:0/1:0:0:0/block/sdb/sdb1".into(),
                ),
            ],
            dirs: vec![
                (DM_SLAVES.into(), vec!["sda3"]),
                (
                    "/sys/devices/virtual/block/md0/slaves".into(),
                    vec!["sda1", "sdb1"],
                ),
            ],
            ..FakeSys::default()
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
            (DM_SLAVES.into(), vec!["dm-1"]),
            (
                "/sys/devices/virtual/block/dm-1/slaves".into(),
                vec!["dm-2"],
            ),
            (
                "/sys/devices/virtual/block/dm-2/slaves".into(),
                vec!["dm-3"],
            ),
            (
                "/sys/devices/virtual/block/dm-3/slaves".into(),
                vec!["sda3"],
            ),
            (
                "/sys/devices/virtual/block/dm-4/slaves".into(),
                vec!["sda3"],
            ),
        ]);
        sys.links.extend([
            (
                "/sys/devices/virtual/block/dm-0/slaves/dm-1".into(),
                "../../dm-1".into(),
            ),
            (
                "/sys/devices/virtual/block/dm-1/slaves/dm-2".into(),
                "../../dm-2".into(),
            ),
            (
                "/sys/devices/virtual/block/dm-2/slaves/dm-3".into(),
                "../../dm-3".into(),
            ),
            (
                "/sys/devices/virtual/block/dm-3/slaves/dm-4".into(),
                "../../dm-4".into(),
            ),
            (
                "/sys/devices/virtual/block/dm-3/slaves/sda3".into(),
                SATA_SLAVE.into(),
            ),
            (
                "/sys/devices/virtual/block/dm-4/slaves/sda3".into(),
                SATA_SLAVE.into(),
            ),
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
        assert!(message.contains("f2fs, btrfs, overlay or ZFS for the state folder itself"));
        assert!(message.contains("tmpfs mounted with noswap"));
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
            links: vec![("/sys/dev/block/8:1".into(), SATA.into())],
            journals: Some(vec!["sda1-8"]),
            ..FakeSys::default()
        };
        let root = ancestor_crossing_allowed(&table, b"/", &sys).unwrap();
        assert_eq!(landed_on(&root, 1, (0, 40), 0x794C_7630), Ok(()));
        let state = crossing_allowed(&table, b"/var/lib/guard-dog", &sys).unwrap();
        assert_eq!(landed_on(&state, 50, (8, 1), 0xEF53), Ok(()));
    }

    #[test]
    fn an_overlay_state_folder_is_refused() {
        let table = parse_mountinfo(b"1 0 0:40 / / rw - overlay overlay rw\n").unwrap();
        let sys = FakeSys::default();
        let root = ancestor_crossing_allowed(&table, b"/", &sys).unwrap();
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
            links: vec![("/sys/dev/block/8:1".into(), SATA.into())],
            journals: Some(vec!["sda1-8"]),
            ..FakeSys::default()
        };
        assert!(crossing_allowed(&table, b"/srv/state", &sys).is_ok());
        assert!(matches!(
            ancestor_crossing_allowed(&table, b"/srv", &sys),
            Err(NotifyError::NotLocalFilesystem)
        ));
    }

    #[test]
    fn only_a_version_1_key_with_one_known_link_can_be_upgraded() {
        for (i, links) in [Some(2), Some(3), None, Some(0), Some(1)]
            .into_iter()
            .enumerate()
        {
            assert!(
                should_upgrade(true, links) == (links == Some(1)),
                "case {i}"
            );
            assert!(!should_upgrade(false, links), "case {i}");
        }
    }

    #[test]
    fn a_single_link_does_not_rule_out_an_unfinished_installation() {
        // An old process can remove the temporary link while the creator
        // still holds its writable descriptor. An incomplete view cannot
        // distinguish that case from a finished installation either.
        for (i, writer) in [Some(true), None, Some(false)].into_iter().enumerate() {
            let upgrade = can_replace_legacy(true, Some(1), writer);
            assert!(upgrade == (writer == Some(false)), "case {i}");
            assert!(!can_replace_legacy(false, Some(1), writer), "case {i}");
            assert!(!can_replace_legacy(true, None, writer), "case {i}");
            assert!(!can_replace_legacy(true, Some(2), writer), "case {i}");
        }
    }

    #[test]
    fn a_deleted_installers_temporary_can_have_another_mount_path() {
        for (i, target) in [
            "/other/.notify-key-tmp-0123456789abcdef (deleted)",
            "/nested/bind/.notify-key-tmp-0123456789abcdef (deleted)",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(deleted_temporary(target.as_bytes()), "case {i}");
        }
    }

    #[test]
    fn a_writer_check_needs_an_unrestricted_process_view_and_complete_fields() {
        for (i, (name, expected)) in [
            ("/state/.notify-key-tmp-0123456789abcdef (deleted)", true),
            ("/state2/.notify-key-tmp-0123456789abcdef (deleted)", true),
            ("/state/.notify-key-tmp-0123456789abcdef", false),
            ("/state/.notify-key-tmp-0123456789abcdeg (deleted)", false),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(deleted_temporary(name.as_bytes()) == expected, "case {i}");
        }
        for (i, (pid, user, options, expected)) in [
            ("pid:[4026531836]", "user:[4026531837]", "rw", true),
            (
                "pid:[4026531836]",
                "user:[4026531837]",
                "rw,hidepid=off",
                true,
            ),
            (
                "pid:[4026531836]",
                "user:[4026531837]",
                "rw,hidepid=2",
                false,
            ),
            (
                "pid:[4026531836]",
                "user:[4026531837]",
                "hidepid=invisible,rw",
                false,
            ),
            (
                "pid:[4026531836]",
                "user:[4026531837]",
                "rw,hidepid=other",
                false,
            ),
            ("pid:[42]", "user:[4026531837]", "rw", false),
            ("pid:[4026531836]", "user:[42]", "rw", false),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                full_process_view(pid.as_bytes(), user.as_bytes(), options.as_bytes()) == expected,
                "case {i}"
            );
        }
        for (i, (info, expected)) in [
            (
                "pos:\t65\nflags:\t02100001\nmnt_id:\t1\nino:\t42\n",
                Some(true),
            ),
            ("flags:\t0100002\nino:\t42\n", Some(true)),
            ("flags:\t0100000\nino:\t42\n", Some(false)),
            ("flags:\t0100001\nino:\t43\n", Some(false)),
            ("flags:\t0100001\nino:\t42", None),
            ("flags:\t0100001\n", None),
            ("flags:\t8\nino:\t42\n", None),
            ("ino:\t42\n", None),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(writes_inode(info.as_bytes(), 42) == expected, "case {i}");
        }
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

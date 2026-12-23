use super::format;
use super::{
    ABOVE_UNREADABLE, DIR_CHANGED_INSTALL, KEY_FILE_NAME, KEY_OTHER_FS, Mount, OLD_KERNEL,
    STATE_MISSING, STATE_MODE, SYMLINK_ON_PATH, SysView, TEMP_PREFIX, TEMP_SUFFIX_BYTES,
    all_digits, ancestor_crossing_allowed, can_replace_legacy, check_new_link, check_passed_dir,
    check_path_text, check_state_dir_meta, check_state_mount, crossing_allowed, deleted_temporary,
    fs_magic, full_process_view, is_stale, is_temp_name, landed_on, owners_match, parse_mountinfo,
    proc_field, proc_fs_may_be_crossed, refuse, segments, should_upgrade, writes_inode,
};
use crate::encoding::hex_encode;
use crate::{Entropy, Keys, NotifyError};
use rustix::fs::{
    AtFlags, Dir, Mode, OFlags, ResolveFlags, Statx, StatxFlags, fchmod, fstatfs, fsync, linkat,
    open, openat2, readlinkat, statx, unlinkat,
};
use rustix::io::Errno;
use rustix::process::{DumpableBehavior, set_dumpable_behavior};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const SYSFS_MAGIC: u32 = 0x6265_6572;
const PROC_MAGIC: u32 = 0x9fa0;
const PROC_DIR: OFlags = OFlags::PATH.union(OFlags::DIRECTORY).union(OFlags::CLOEXEC);
const OPENAT2_BLOCKED: &str = "this system blocks the openat2 call Guard Dog needs to prove where the key lives (an old container runtime or seccomp profile)";
const S_IFMT: u32 = 0o170_000;
const S_IFDIR: u32 = 0o040_000;
const S_IFREG: u32 = 0o100_000;
const S_IFLNK: u32 = 0o120_000;
const CROSS: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);
const WALK: ResolveFlags = CROSS.union(ResolveFlags::NO_XDEV);
const STAT_MASK: StatxFlags = StatxFlags::BASIC_STATS.union(StatxFlags::MNT_ID);
const REQUIRED_STATS: StatxFlags = StatxFlags::MNT_ID
    .union(StatxFlags::TYPE)
    .union(StatxFlags::MODE)
    .union(StatxFlags::UID)
    .union(StatxFlags::INO);

/// What was checked about one descriptor.
struct Seen {
    mnt_id: u64,
    dev: (u32, u32),
    ino: u64,
    uid: u32,
    mode: u32,
    links: Option<u32>,
    mtime: Option<i64>,
}

impl Seen {
    fn from_statx(s: Statx) -> Result<Self, NotifyError> {
        let reported = StatxFlags::from_bits_retain(s.stx_mask);
        if !reported.contains(REQUIRED_STATS) {
            return Err(refuse(OLD_KERNEL));
        }
        Ok(Self {
            mnt_id: s.stx_mnt_id,
            dev: (s.stx_dev_major, s.stx_dev_minor),
            ino: s.stx_ino,
            uid: s.stx_uid,
            mode: u32::from(s.stx_mode),
            links: reported.contains(StatxFlags::NLINK).then_some(s.stx_nlink),
            mtime: reported
                .contains(StatxFlags::MTIME)
                .then_some(s.stx_mtime.tv_sec),
        })
    }
}

fn seen(fd: BorrowedFd<'_>) -> Result<Seen, NotifyError> {
    let s = statx(
        fd,
        "",
        AtFlags::EMPTY_PATH | AtFlags::SYMLINK_NOFOLLOW,
        STAT_MASK,
    )
    .map_err(|e| {
        refuse(if e == Errno::NOSYS {
            OLD_KERNEL
        } else {
            ABOVE_UNREADABLE
        })
    })?;
    Seen::from_statx(s)
}

fn magic_of(fd: BorrowedFd<'_>) -> Result<u32, NotifyError> {
    fstatfs(fd)
        .map(|s| fs_magic(i128::from(s.f_type)))
        .map_err(|_| NotifyError::NotLocalFilesystem)
}

/// Opens /proc once by path (the one crossing that cannot be judged first: the
/// mount table is inside it) and requires procfs's magic on that descriptor.
fn open_proc() -> Result<OwnedFd, NotifyError> {
    let refused = NotifyError::NotLocalFilesystem;
    let proc = open("/proc", PROC_DIR | OFlags::NOFOLLOW, Mode::empty()).map_err(|_| refused)?;
    if magic_of(proc.as_fd())? != PROC_MAGIC {
        return Err(refused);
    }
    Ok(proc)
}

fn bootstrap_error(e: Errno) -> NotifyError {
    match e {
        Errno::NOSYS => refuse(OLD_KERNEL),
        Errno::PERM => refuse(OPENAT2_BLOCKED),
        _ => NotifyError::NotLocalFilesystem,
    }
}

fn read_mount_table(proc: BorrowedFd<'_>) -> Result<Vec<Mount>, NotifyError> {
    const MAX_BYTES: u64 = 4 * 1024 * 1024;
    let refused = NotifyError::NotLocalFilesystem;
    if magic_of(proc)? != PROC_MAGIC {
        return Err(refused);
    }
    // Procfs resolves self to the caller's PID in this procfs's namespace.
    // BENEATH keeps that lookup inside the checked /proc.
    let me = openat2(
        proc,
        "self",
        PROC_DIR,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV,
    )
    .map_err(bootstrap_error)?;
    if magic_of(me.as_fd())? != PROC_MAGIC {
        return Err(refused);
    }
    let file = openat2(
        me,
        "mountinfo",
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        WALK,
    )
    .map_err(|_| refused)?;
    if magic_of(file.as_fd())? != PROC_MAGIC {
        return Err(refused);
    }
    let file = fs::File::from(file);
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| refused)?;
    if !u64::try_from(bytes.len()).is_ok_and(|len| len <= MAX_BYTES) {
        return Err(refused);
    }
    parse_mountinfo(&bytes)
}

/// Kernel filesystem views accessed through checked descriptors.
struct RealSys {
    sys: OwnedFd,
    proc: OwnedFd,
    cross_proc_fs: bool,
}

impl RealSys {
    fn open(proc: OwnedFd, table: &[Mount]) -> Result<Self, NotifyError> {
        let sys = open(
            "/sys",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| NotifyError::NotLocalFilesystem)?;
        if magic_of(sys.as_fd())? != SYSFS_MAGIC {
            return Err(NotifyError::NotLocalFilesystem);
        }
        Ok(Self {
            sys,
            proc,
            cross_proc_fs: proc_fs_may_be_crossed(table),
        })
    }
}

impl SysView for RealSys {
    fn read_link(&self, path: &[u8]) -> Option<Vec<u8>> {
        let rel = OsStr::from_bytes(path.strip_prefix(b"/sys/")?);
        let fd = open_name(self.sys.as_fd(), rel, WALK).ok()?;
        Some(readlinkat(fd, "", Vec::new()).ok()?.into_bytes())
    }

    fn list_dir(&self, path: &[u8]) -> Option<Vec<Vec<u8>>> {
        let rel = OsStr::from_bytes(path.strip_prefix(b"/sys/")?);
        let fd = openat2(
            &self.sys,
            rel,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            WALK,
        )
        .ok()?;
        list_names(fd)
    }

    fn journals(&self) -> Option<Vec<Vec<u8>>> {
        let step = if self.cross_proc_fs { CROSS } else { WALK };
        let fs = openat2(
            &self.proc,
            "fs",
            PROC_DIR | OFlags::NOFOLLOW,
            Mode::empty(),
            step,
        )
        .ok()?;
        if magic_of(fs.as_fd()).ok()? != PROC_MAGIC {
            return None;
        }
        let jbd2 = openat2(
            &fs,
            "jbd2",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            WALK,
        )
        .ok()?;
        if magic_of(jbd2.as_fd()).ok()? != PROC_MAGIC {
            return None;
        }
        list_names(jbd2)
    }
}

fn list_names(fd: OwnedFd) -> Option<Vec<Vec<u8>>> {
    let mut names = Vec::new();
    for entry in Dir::new(fd).ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            names.push(name.to_vec());
        }
    }
    Some(names)
}

fn open_name(dir: BorrowedFd<'_>, name: &OsStr, resolve: ResolveFlags) -> Result<OwnedFd, Errno> {
    openat2(
        dir,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        resolve,
    )
}

fn walk_error(e: Errno, last: bool) -> NotifyError {
    refuse(match e {
        Errno::NOSYS => OLD_KERNEL,
        Errno::LOOP => SYMLINK_ON_PATH,
        Errno::NOENT if last => STATE_MISSING,
        _ => ABOVE_UNREADABLE,
    })
}

/// The checked state folder, open for directory sync.
struct StateDir {
    fd: OwnedFd,
    mnt_id: u64,
    dev: (u32, u32),
    ino: u64,
}

fn open_state_dir(
    state_dir: &Path,
    table: &[Mount],
    sys: &dyn SysView,
    euid: u32,
) -> Result<StateDir, NotifyError> {
    check_path_text(state_dir)?;
    let mut checked = ancestor_crossing_allowed(table, b"/", sys)?;
    let mut cur = open(
        "/",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| refuse(ABOVE_UNREADABLE))?;
    let mut s = seen(cur.as_fd())?;
    landed_on(&checked, s.mnt_id, s.dev, magic_of(cur.as_fd())?)?;
    check_passed_dir(s.uid, s.mode, euid)?;

    let names = segments(state_dir.as_os_str());
    let count = names.len();
    if count == 0 {
        return Err(refuse(STATE_MODE));
    }
    let mut text = Vec::new();
    for (i, name) in names.into_iter().enumerate() {
        let last = i + 1 == count;
        text.push(b'/');
        text.extend_from_slice(name.as_bytes());
        let (fd, crossed) = match open_name(cur.as_fd(), &name, WALK) {
            Ok(fd) => {
                let next = seen(fd.as_fd())?;
                if next.mnt_id != s.mnt_id {
                    return Err(NotifyError::NotLocalFilesystem);
                }
                s = next;
                (fd, false)
            }
            Err(Errno::XDEV) => {
                checked = if last {
                    crossing_allowed(table, &text, sys)?
                } else {
                    ancestor_crossing_allowed(table, &text, sys)?
                };
                let fd = open_name(cur.as_fd(), &name, CROSS).map_err(|e| walk_error(e, last))?;
                s = seen(fd.as_fd())?;
                landed_on(&checked, s.mnt_id, s.dev, magic_of(fd.as_fd())?)?;
                (fd, true)
            }
            Err(e) => return Err(walk_error(e, last)),
        };
        let kind = s.mode & S_IFMT;
        if kind == S_IFLNK {
            return Err(refuse(SYMLINK_ON_PATH));
        }
        if last {
            check_state_dir_meta(kind == S_IFDIR, s.uid, s.mode, euid)?;
            if !crossed {
                check_state_mount(&checked, s.mnt_id, sys)?;
            }
        } else {
            if kind != S_IFDIR {
                return Err(refuse(ABOVE_UNREADABLE));
            }
            check_passed_dir(s.uid, s.mode, euid)?;
        }
        cur = fd;
    }

    let dir = StateDir {
        fd: openat2(
            cur,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            WALK,
        )
        .map_err(|_| refuse(ABOVE_UNREADABLE))?,
        mnt_id: s.mnt_id,
        dev: s.dev,
        ino: s.ino,
    };
    let d = seen(dir.fd.as_fd())?;
    if (d.mnt_id, d.dev, d.ino) != (dir.mnt_id, dir.dev, dir.ino) {
        return Err(refuse(
            "the state folder changed while it was being checked",
        ));
    }
    Ok(dir)
}

const KEY_NOT_REGULAR: &str = "the key file is a symlink or not a regular file";

fn key_probe_error(e: Errno) -> Result<Option<Seen>, NotifyError> {
    Err(refuse(match e {
        Errno::NOENT => return Ok(None),
        Errno::XDEV => KEY_OTHER_FS,
        Errno::LOOP => KEY_NOT_REGULAR,
        _ => "cannot look at the key file",
    }))
}

fn probe_key(dir: &StateDir) -> Result<Option<Seen>, NotifyError> {
    match open_name(dir.fd.as_fd(), OsStr::new(KEY_FILE_NAME), WALK) {
        Ok(fd) => seen(fd.as_fd()).map(Some),
        Err(e) => key_probe_error(e),
    }
}

const KEY_MODE: &str = "the key file must be readable and writable by its owner only (0600)";

fn read_key(dir: &StateDir, euid: u32) -> Result<Keys, NotifyError> {
    read_key_file(dir, euid).map(|loaded| loaded.keys)
}

struct Loaded {
    keys: Keys,
    file: Seen,
    // Pin the inode through the upgrade so its number cannot be reused.
    _opened: fs::File,
    legacy: bool,
    original: Zeroizing<[u8; 32]>,
}

fn read_key_file(dir: &StateDir, euid: u32) -> Result<Loaded, NotifyError> {
    let before = probe_key(dir)?.ok_or(refuse("cannot look at the key file"))?;
    if before.mode & S_IFMT != S_IFREG {
        return Err(refuse(KEY_NOT_REGULAR));
    }
    if before.mode & 0o7177 != 0 {
        return Err(refuse(KEY_MODE));
    }
    let fd = openat2(
        &dir.fd,
        KEY_FILE_NAME,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
        WALK,
    )
    .map_err(|e| {
        refuse(if e == Errno::XDEV {
            KEY_OTHER_FS
        } else {
            "cannot open the key file"
        })
    })?;
    let after = seen(fd.as_fd())?;
    if (after.mnt_id, after.ino) != (before.mnt_id, before.ino) || after.mode & S_IFMT != S_IFREG {
        return Err(refuse("the key file changed while it was being opened"));
    }
    if (after.mnt_id, after.dev) != (dir.mnt_id, dir.dev) {
        return Err(refuse(KEY_OTHER_FS));
    }
    if !owners_match(after.uid, euid) {
        return Err(refuse(
            "the key file does not belong to the user running Guard Dog",
        ));
    }
    if after.mode & 0o7177 != 0 {
        return Err(refuse(KEY_MODE));
    }
    let mut file = fs::File::from(fd);
    // One byte beyond the limit lets the parser detect an oversized file.
    let mut buf = Zeroizing::new([0u8; format::READ_BUF_BYTES]);
    let mut len = 0usize;
    while len < buf.len() {
        let room = buf
            .get_mut(len..)
            .ok_or(refuse("the key file is not text"))?;
        match file.read(room) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return Err(refuse("the key file is not text")),
        }
    }
    let bytes = buf.get(..len).ok_or(refuse("the key file is not text"))?;
    let parsed = format::parse(bytes)?;
    Ok(Loaded {
        keys: Keys::from_key_file(&parsed)?,
        file: after,
        _opened: file,
        legacy: parsed.form == format::Form::V1,
        original: parsed.secret,
    })
}

fn remove_stale_temporaries(dir: &StateDir) {
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return;
    };
    let Ok(entries) = Dir::read_from(&dir.fd) else {
        return;
    };
    for entry in entries.map_while(Result::ok) {
        let name = OsStr::from_bytes(entry.file_name().to_bytes());
        if !is_temp_name(name) {
            continue;
        }
        let Ok(fd) = open_name(dir.fd.as_fd(), name, WALK) else {
            continue;
        };
        let Ok(s) = seen(fd.as_fd()) else {
            continue;
        };
        if matches!(s.mode & S_IFMT, S_IFREG | S_IFLNK) && is_stale(s.mtime, now.as_secs()) {
            let _ = unlinkat(&dir.fd, name, AtFlags::empty());
        }
    }
}

fn write_new(
    dir: &StateDir,
    name: &OsStr,
    fill: impl FnOnce(&mut fs::File) -> io::Result<()>,
) -> io::Result<(fs::File, Seen)> {
    let mode = Mode::from_raw_mode(0o600);
    let fd = openat2(
        &dir.fd,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        mode,
        WALK,
    )
    .map_err(io::Error::from)?;
    let mut file = fs::File::from(fd);
    let result = (|| {
        fchmod(&file, mode)?;
        let s = seen(file.as_fd()).map_err(io::Error::other)?;
        if (s.mnt_id, s.dev) != (dir.mnt_id, dir.dev) {
            return Err(io::Error::other("different filesystem"));
        }
        fill(&mut file)?;
        Ok(s)
    })();
    match result {
        Ok(s) => Ok((file, s)),
        Err(e) => {
            drop(file);
            let _ = unlinkat(&dir.fd, name, AtFlags::empty());
            Err(e)
        }
    }
}

fn create_temporary(
    dir: &StateDir,
    mut next_name: impl FnMut() -> Result<String, NotifyError>,
    contents: &[u8],
) -> Result<(OsString, fs::File, Seen), NotifyError> {
    for _ in 0..4 {
        let name = OsString::from(next_name()?);
        match write_new(dir, &name, |file| {
            file.write_all(contents)?;
            file.sync_all()
        }) {
            Ok((file, s)) => return Ok((name, file, s)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(_) => break,
        }
    }
    Err(refuse("cannot create the key file"))
}

fn verify_installed(dir: &StateDir, temp: &Seen) -> Result<(), NotifyError> {
    fsync(&dir.fd).map_err(|_| refuse("cannot save the key file's folder entry"))?;
    match probe_key(dir) {
        Ok(Some(s))
            if s.mode & S_IFMT == S_IFREG && (s.mnt_id, s.ino) == (temp.mnt_id, temp.ino) =>
        {
            Ok(())
        }
        _ => Err(refuse(DIR_CHANGED_INSTALL)),
    }
}

fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn dumpability_error(_: Errno) -> NotifyError {
    refuse("could not stop this process from being dumped")
}

fn checked_system(state_dir: &Path) -> Result<(Vec<Mount>, RealSys), NotifyError> {
    set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(dumpability_error)?;
    check_path_text(state_dir)?;
    let proc = open_proc()?;
    let table = read_mount_table(proc.as_fd())?;
    let sys = RealSys::open(proc, &table)?;
    Ok((table, sys))
}

pub(crate) fn load_or_create_with(
    state_dir: &Path,
    entropy: &mut dyn Entropy,
) -> Result<Keys, NotifyError> {
    let (table, sys) = checked_system(state_dir)?;
    load_or_create_as(state_dir, entropy, euid(), &table, &sys)
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn load_fixture_with(
    state_dir: &Path,
    entropy: &mut dyn Entropy,
) -> Result<Keys, NotifyError> {
    let (table, sys) = checked_system(state_dir)?;
    load_or_create_at(
        state_dir,
        entropy,
        &crate::SystemClock,
        euid(),
        &table,
        &sys,
        |_, _| Some(false),
    )
}

fn load_or_create_as(
    state_dir: &Path,
    entropy: &mut dyn Entropy,
    euid: u32,
    table: &[Mount],
    sys: &dyn SysView,
) -> Result<Keys, NotifyError> {
    load_or_create_at(
        state_dir,
        entropy,
        &crate::SystemClock,
        euid,
        table,
        sys,
        legacy_writer,
    )
}

fn temporary_name(entropy: &mut dyn Entropy) -> Result<String, NotifyError> {
    let mut suffix = [0u8; TEMP_SUFFIX_BYTES];
    entropy.fill(&mut suffix)?;
    Ok(format!("{TEMP_PREFIX}{}", hex_encode(&suffix)))
}

fn load_or_create_at(
    state_dir: &Path,
    entropy: &mut dyn Entropy,
    clock: &dyn crate::Clock,
    euid: u32,
    table: &[Mount],
    sys: &dyn SysView,
    check_writer: fn(&Loaded, u32) -> Option<bool>,
) -> Result<Keys, NotifyError> {
    let dir = open_state_dir(state_dir, table, sys, euid)?;
    if probe_key(&dir)?.is_some() {
        let loaded = read_key_file(&dir, euid)?;
        let upgrade = should_upgrade(loaded.legacy, loaded.file.links);
        // Even a stale temporary may be the other name of a version 1
        // installation in progress. Preserve that evidence for later loads.
        if !loaded.legacy || upgrade {
            remove_stale_temporaries(&dir);
        }
        if !upgrade {
            return Ok(loaded.keys);
        }
        let writer = check_writer(&loaded, euid);
        return match upgrade_v1(&dir, &loaded, euid, entropy, writer)? {
            Upgrade::Done | Upgrade::NotWritten => Ok(loaded.keys),
            Upgrade::FileChanged => read_key(&dir, euid),
        };
    }
    let keys = Keys::generate(entropy)?;
    let created = clock
        .now_unix()
        .ok()
        .filter(|t| *t <= format::MAX_CREATED)
        .unwrap_or(0);
    let text = keys.key_file_text(created)?;
    let (temporary, _file, temp) =
        create_temporary(&dir, || temporary_name(entropy), text.as_bytes())?;
    // Install the complete, synced file without replacing another run's key.
    let linked = linkat(
        &dir.fd,
        &temporary,
        &dir.fd,
        KEY_FILE_NAME,
        AtFlags::empty(),
    );
    let installed = if linked.is_ok() {
        let checked = statx(&dir.fd, KEY_FILE_NAME, AtFlags::SYMLINK_NOFOLLOW, STAT_MASK)
            .map_err(|_| refuse(DIR_CHANGED_INSTALL))
            .and_then(Seen::from_statx)
            .and_then(|s| {
                check_new_link((dir.mnt_id, dir.dev), temp.ino, (s.mnt_id, s.dev, s.ino))
            });
        if checked.is_err() {
            let _ = unlinkat(&dir.fd, KEY_FILE_NAME, AtFlags::empty());
        }
        checked.map_err(|_| refuse(DIR_CHANGED_INSTALL))
    } else {
        Ok(())
    };
    let _ = unlinkat(&dir.fd, &temporary, AtFlags::empty());
    installed?;
    match linked {
        Ok(()) => {
            verify_installed(&dir, &temp)?;
            // Cleaning an empty store earlier could unlink a legacy writer's
            // temporary just after it linked it to notify.key.
            remove_stale_temporaries(&dir);
            Ok(keys)
        }
        Err(Errno::EXIST) => read_key(&dir, euid),
        Err(_) => Err(refuse("cannot create the key file")),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Upgrade {
    Done,
    NotWritten,
    FileChanged,
}

// An old creator holds its O_WRONLY descriptor from before linkat until
// after the last possible unlink. Once this particular inode is installed,
// no other Guard Dog can start creating it. Its number is pinned by Loaded.
// A second old loader can erase the temporary name, but not this descriptor.
fn legacy_writer(loaded: &Loaded, uid: u32) -> Option<bool> {
    let proc = open_proc().ok()?;
    let mount = seen(proc.as_fd()).ok()?.mnt_id;
    let table = read_mount_table(proc.as_fd()).ok()?;
    let root = table
        .iter()
        .find(|m| m.id == mount && m.fstype == b"proc")?;
    let me = openat2(
        &proc,
        "self",
        PROC_DIR,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV,
    )
    .ok()?;
    let namespace = |name: &str| {
        let fd = open_name(me.as_fd(), OsStr::new(name), WALK).ok()?;
        Some(readlinkat(fd, "", Vec::new()).ok()?.into_bytes())
    };
    if !full_process_view(
        &namespace("ns/pid")?,
        &namespace("ns/user")?,
        &root.super_opts,
    ) {
        return None;
    }

    // Bound the work on a busy host. Only kernel-generated numeric IDs
    // are used, never a descriptor's target path or a process name.
    let mut remaining = 65_536usize;
    if local_installer(me.as_fd(), &mut remaining).ok()? {
        return Some(true);
    }

    let mut found_self = false;
    let result = any_proc_entry(proc.as_fd(), ".", &mut remaining, |pid, remaining| {
        if pid == std::process::id() {
            found_self = true;
            return Ok(false);
        }
        let task = openat2(&proc, pid.to_string(), PROC_DIR, Mode::empty(), WALK)?;
        peer_writer(task.as_fd(), uid, loaded.file.ino, remaining)
    })
    .ok()?;
    (result || found_self).then_some(result)
}

fn local_installer(me: BorrowedFd<'_>, remaining: &mut usize) -> Result<bool, Errno> {
    // A non-dumpable process may lack access even to its own fdinfo.
    // Its fd links are accessible to the process itself. Never follow one.
    let local = openat2(me, "fd", PROC_DIR, Mode::empty(), WALK)?;
    any_proc_entry(local.as_fd(), ".", remaining, |number, _| {
        let name = number.to_string();
        let link = open_name(local.as_fd(), OsStr::new(&name), WALK)?;
        let s = statx(
            &link,
            "",
            AtFlags::EMPTY_PATH | AtFlags::SYMLINK_NOFOLLOW,
            STAT_MASK,
        )?;
        if !StatxFlags::from_bits_retain(s.stx_mask).contains(StatxFlags::MODE) {
            return Err(Errno::INVAL);
        }
        if s.stx_mode & 0o200 == 0 {
            return Ok(false);
        }
        let target = readlinkat(link, "", Vec::new())?;
        Ok(deleted_temporary(target.to_bytes()))
    })
}

fn peer_writer(
    task: BorrowedFd<'_>,
    uid: u32,
    inode: u64,
    remaining: &mut usize,
) -> Result<bool, Errno> {
    // A thread can have its own descriptor table.
    any_proc_entry(task, "task", remaining, |tid, remaining| {
        let thread = openat2(task, format!("task/{tid}"), PROC_DIR, Mode::empty(), WALK)?;
        let mut status = Zeroizing::new([0u8; 512]);
        let header = proc_header(thread.as_fd(), "status", status.as_mut_slice())?;
        let owner = proc_field(header, b"Uid:")
            .and_then(|ids| ids.split_ascii_whitespace().nth(1))
            .and_then(|id| id.parse::<u32>().ok())
            .ok_or(Errno::INVAL)?;
        if owner != uid {
            return Ok(false);
        }
        // An older Guard Dog normally forbids inspection. Permission
        // denied, missing fields and other incomplete evidence all defer.
        any_proc_entry(thread.as_fd(), "fdinfo", remaining, |number, _| {
            let mut info = Zeroizing::new([0u8; 128]);
            let name = format!("fdinfo/{number}");
            let header = proc_header(thread.as_fd(), &name, info.as_mut_slice())?;
            writes_inode(header, inode).ok_or(Errno::INVAL)
        })
    })
}

fn proc_header<'a>(dir: BorrowedFd<'_>, name: &str, buf: &'a mut [u8]) -> Result<&'a [u8], Errno> {
    let fd = openat2(
        dir,
        name,
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
        WALK,
    )?;
    let n = rustix::io::read(fd, &mut *buf)?;
    buf.get(..n).ok_or(Errno::INVAL)
}

fn any_proc_entry(
    parent: BorrowedFd<'_>,
    name: &str,
    remaining: &mut usize,
    mut check: impl FnMut(u32, &mut usize) -> Result<bool, Errno>,
) -> Result<bool, Errno> {
    let fd = openat2(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        WALK,
    )?;
    for entry in Dir::read_from(&fd)? {
        let entry = entry?;
        let id = entry.file_name().to_bytes();
        if !all_digits(id) {
            continue;
        }
        *remaining = remaining.checked_sub(1).ok_or(Errno::OVERFLOW)?;
        let number = std::str::from_utf8(id)
            .ok()
            .and_then(|v| v.parse().ok())
            .ok_or(Errno::INVAL)?;
        match check(number, remaining) {
            // A process that exited or a descriptor that closed can no
            // longer belong to an installer paused before its check.
            Ok(false) => {}
            Err(Errno::NOENT | Errno::SRCH) => {
                // A missing child (such as fdinfo) of a *live* task
                // instead means we couldn't inspect it.
                if !matches!(
                    entry.file_type(),
                    rustix::fs::FileType::RegularFile | rustix::fs::FileType::Symlink
                ) && !matches!(
                    open_name(fd.as_fd(), OsStr::new(&number.to_string()), WALK),
                    Err(Errno::NOENT | Errno::SRCH)
                ) {
                    return Err(Errno::INVAL);
                }
            }
            Ok(true) => return Ok(true),
            Err(err) => return Err(err),
        }
    }
    Ok(false)
}

fn upgrade_v1(
    dir: &StateDir,
    loaded: &Loaded,
    euid: u32,
    entropy: &mut dyn Entropy,
    writer: Option<bool>,
) -> Result<Upgrade, NotifyError> {
    let still_installed = || {
        matches!(
            probe_key(dir),
            Ok(Some(s)) if s.mode & S_IFMT == S_IFREG
                && (s.mnt_id, s.ino) == (loaded.file.mnt_id, loaded.file.ino)
                && should_upgrade(loaded.legacy, s.links)
        )
    };
    if !can_replace_legacy(loaded.legacy, loaded.file.links, writer) {
        return Ok(if still_installed() {
            Upgrade::NotWritten
        } else {
            Upgrade::FileChanged
        });
    }
    // Version 1 has no creation time. Zero makes concurrent upgrades identical.
    let Ok(text) = loaded.keys.upgraded_key_file_text(&loaded.original) else {
        return Ok(Upgrade::NotWritten);
    };
    let Ok((temporary, _file, _)) =
        create_temporary(dir, || temporary_name(entropy), text.as_bytes())
    else {
        return Ok(Upgrade::NotWritten);
    };
    if !still_installed() {
        let _ = unlinkat(&dir.fd, &temporary, AtFlags::empty());
        return Ok(Upgrade::FileChanged);
    }
    replace_and_confirm(dir, loaded, euid, &temporary)
}

fn replace_and_confirm(
    dir: &StateDir,
    loaded: &Loaded,
    euid: u32,
    temporary: &OsStr,
) -> Result<Upgrade, NotifyError> {
    if rustix::fs::renameat(&dir.fd, temporary, &dir.fd, KEY_FILE_NAME).is_err() {
        let _ = unlinkat(&dir.fd, temporary, AtFlags::empty());
        return Ok(Upgrade::NotWritten);
    }

    // After replacement, another upgrader can have installed the same key
    // under a different inode. Confirm the sender through a full checked read.
    fsync(&dir.fd).map_err(|_| refuse("cannot save the key file's folder entry"))?;
    let installed = read_key_file(dir, euid)?;
    if installed.legacy || installed.keys.public_x()? != loaded.keys.public_x()? {
        return Err(refuse(DIR_CHANGED_INSTALL));
    }
    Ok(Upgrade::Done)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )]

    use super::super::format::vectors::{
        PUBLIC_1F, PUBLIC_11, SECRET_1F, SECRET_11, V2_1F_0, V2_11_0,
    };
    use super::super::{
        ABOVE_OPEN, STATE_NOT_DIR, ancestor_verdict, has_flag, key_mount_verdict, mounts_at,
    };
    use super::*;
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink};

    struct Counter {
        seed: u64,
        calls: u64,
    }

    impl Entropy for Counter {
        fn fill(&mut self, buf: &mut [u8]) -> Result<(), NotifyError> {
            for chunk in buf.chunks_mut(32) {
                let block = Sha256::new()
                    .chain_update(self.seed.to_be_bytes())
                    .chain_update(self.calls.to_be_bytes())
                    .finalize();
                self.calls += 1;
                chunk.copy_from_slice(&block[..chunk.len()]);
            }
            Ok(())
        }
    }

    #[derive(Default)]
    struct NoEntropy {
        calls: u64,
    }

    impl Entropy for NoEntropy {
        fn fill(&mut self, _: &mut [u8]) -> Result<(), NotifyError> {
            self.calls += 1;
            Err(NotifyError::Entropy)
        }
    }

    struct FixedClock(Result<u64, NotifyError>);

    impl crate::Clock for FixedClock {
        fn now_unix(&self) -> Result<u64, NotifyError> {
            self.0
        }
    }

    fn real() -> (Vec<Mount>, RealSys) {
        let proc = open_proc().unwrap();
        let table = read_mount_table(proc.as_fd()).unwrap();
        let sys = RealSys::open(proc, &table).unwrap();
        (table, sys)
    }

    fn state(p: &Path, uid: u32) -> Result<StateDir, NotifyError> {
        let (table, sys) = real();
        open_state_dir(p, &table, &sys, uid)
    }

    fn make_dir(path: &Path, mode: u32) {
        fs::create_dir(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn loading_or_creating_a_key_leaves_the_process_not_dumpable() {
        let dir = temp_dir("not-dumpable");
        let keys = load_or_create_with(&dir, &mut crate::OsEntropy);
        assert!(keys.is_ok(), "key store must open");
        assert!(
            matches!(
                rustix::process::dumpable_behavior(),
                Ok(rustix::process::DumpableBehavior::NotDumpable)
            ),
            "the process must be not dumpable while it holds the key"
        );
        assert!(
            fs::remove_dir_all(&dir).is_ok(),
            "must remove the test folder"
        );
    }

    #[test]
    fn the_mount_table_is_read_only_through_a_checked_proc_descriptor() {
        let proc = open_proc().unwrap();
        assert!(!read_mount_table(proc.as_fd()).unwrap().is_empty());

        let dir = temp_dir("not-proc");
        let fd = open(dir.as_path(), PROC_DIR, Mode::empty()).unwrap();
        assert!(matches!(
            read_mount_table(fd.as_fd()),
            Err(NotifyError::NotLocalFilesystem)
        ));
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        fs::remove_dir_all(&dir).unwrap();

        let me = openat2(
            proc,
            "self",
            PROC_DIR,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV,
        )
        .unwrap();
        // NO_SYMLINKS alone refuses this trailing link.
        assert!(
            openat2(
                &me,
                "cwd",
                OFlags::PATH | OFlags::CLOEXEC,
                Mode::empty(),
                WALK
            )
            .is_err()
        );
        let result = openat2(
            me,
            "cwd",
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS,
        );
        // In nd_jump_link, the kernel checks NO_MAGICLINKS (ELOOP) before the
        // BENEATH scope check (EXDEV), so ELOOP proves NO_MAGICLINKS refused it.
        assert!(
            matches!(result, Err(Errno::LOOP)),
            "magic link must be refused by NO_MAGICLINKS"
        );

        assert_eq!(bootstrap_error(Errno::NOSYS), refuse(OLD_KERNEL));
        assert_eq!(bootstrap_error(Errno::PERM), refuse(OPENAT2_BLOCKED));
        assert_eq!(
            bootstrap_error(Errno::ACCESS),
            NotifyError::NotLocalFilesystem
        );
    }

    #[test]
    fn this_machines_temp_folder_is_on_a_disk_guard_dog_recognises() {
        let dir = temp_dir("diag");
        let result = state(&dir, euid());
        fs::remove_dir_all(&dir).unwrap();
        if let Err(err) = result {
            let (table, sys) = real();
            for (n, m) in table
                .iter()
                .filter(|m| dir.starts_with(OsStr::from_bytes(&m.mount_point)))
                .enumerate()
            {
                eprintln!(
                    "mount {n}: key={} ancestor={}",
                    key_mount_verdict(m, &sys).code(),
                    ancestor_verdict(m, &sys).code()
                );
            }
            eprintln!(
                "journals: {}",
                sys.journals()
                    .map_or_else(|| "unavailable".to_owned(), |j| j.len().to_string())
            );
            eprintln!("proc/fs crossed: {}", proc_fs_may_be_crossed(&table));
            panic!("temp folder failed the key store check: {err}");
        }
    }

    #[test]
    fn any_symlink_on_the_way_to_the_state_folder_is_refused() {
        let base = temp_dir("l2");
        let real = base.join("real");
        let dir = real.join("state");
        make_dir(&real, 0o700);
        make_dir(&dir, 0o700);
        let open = base.join("open");
        make_dir(&open, 0o777);
        symlink(&real, open.join("l2")).unwrap();
        symlink("open/l2", base.join("outer")).unwrap();
        symlink("real", base.join("inner")).unwrap();
        for link in ["outer", "inner"] {
            assert_eq!(
                load_or_create_with(&base.join(link).join("state"), &mut crate::OsEntropy)
                    .unwrap_err(),
                refuse(SYMLINK_ON_PATH)
            );
        }
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        fs::set_permissions(&open, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_folder_above_that_others_can_write_is_refused() {
        let base = temp_dir("anc");
        let open = base.join("open");
        let dir = open.join("state");
        make_dir(&open, 0o777);
        make_dir(&dir, 0o700);
        assert_eq!(
            load_or_create_with(&dir, &mut crate::OsEntropy).unwrap_err(),
            refuse(ABOVE_OPEN)
        );
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        fs::set_permissions(&open, fs::Permissions::from_mode(0o1777)).unwrap();
        assert!(load_or_create_with(&dir, &mut crate::OsEntropy).is_ok());
        fs::set_permissions(&open, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_missing_state_folder_gets_its_own_message() {
        let base = temp_dir("missing");
        fs::write(base.join("file"), b"x").unwrap();
        for (name, message) in [
            ("nope", STATE_MISSING),
            ("file", STATE_NOT_DIR),
            ("nope/deeper", ABOVE_UNREADABLE),
        ] {
            assert_eq!(
                load_or_create_with(&base.join(name), &mut crate::OsEntropy).unwrap_err(),
                refuse(message)
            );
        }
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn the_key_store_never_crosses_into_a_mount_it_does_not_trust() {
        assert_eq!(
            load_or_create_with(Path::new("/proc/self"), &mut crate::OsEntropy).unwrap_err(),
            NotifyError::NotLocalFilesystem
        );
        let (table, _) = real();
        if !matches!(mounts_at(&table, b"/dev").as_slice(), [m] if m.fstype == b"devtmpfs") {
            eprintln!("skipped the shared-memory case: /dev is not a single devtmpfs mount");
            return;
        }
        if !mounts_at(&table, b"/dev/shm")
            .iter()
            .any(|m| m.fstype == b"tmpfs" && m.dev.0 == 0)
        {
            eprintln!("skipped the shared-memory case: /dev/shm is not a tmpfs mount with major 0");
            return;
        }
        let dir = Path::new("/dev/shm").join(format!("gd-notify-kf-{}-shm", std::process::id()));
        if fs::DirBuilder::new().mode(0o700).create(&dir).is_err() {
            eprintln!("skipped the shared-memory case: /dev/shm could not be written");
            return;
        }
        let noswap = mounts_at(&table, b"/dev/shm")
            .iter()
            .all(|m| has_flag(&m.super_opts, b"noswap"));
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let result = load_or_create_with(&dir, &mut crate::OsEntropy);
        let made_key = dir.join(KEY_FILE_NAME).is_file();
        fs::remove_dir_all(&dir).unwrap();
        if noswap {
            assert!(
                result.is_ok() && made_key,
                "could not create the key in shared memory"
            );
        } else {
            assert!(
                matches!(result, Err(NotifyError::NotLocalFilesystem)) && !made_key,
                "shared memory without noswap must be refused"
            );
        }
    }

    #[test]
    fn a_dumpability_error_maps_to_a_fixed_refusal() {
        assert!(matches!(
            dumpability_error(Errno::PERM),
            NotifyError::KeyFile("could not stop this process from being dumped")
        ));
    }

    #[test]
    fn walk_and_key_errors_map_to_fixed_refusals() {
        for (errno, last, message) in [
            (Errno::NOSYS, true, OLD_KERNEL),
            (Errno::LOOP, false, SYMLINK_ON_PATH),
            (Errno::NOENT, true, STATE_MISSING),
            (Errno::NOENT, false, ABOVE_UNREADABLE),
            (Errno::ACCESS, true, ABOVE_UNREADABLE),
        ] {
            assert_eq!(walk_error(errno, last), refuse(message));
        }
        assert!(matches!(key_probe_error(Errno::NOENT), Ok(None)));
        assert!(matches!(
            key_probe_error(Errno::XDEV),
            Err(NotifyError::KeyFile(KEY_OTHER_FS))
        ));
        assert!(matches!(
            key_probe_error(Errno::LOOP),
            Err(NotifyError::KeyFile(
                "the key file is a symlink or not a regular file"
            ))
        ));
        assert!(matches!(
            key_probe_error(Errno::ACCESS),
            Err(NotifyError::KeyFile("cannot look at the key file"))
        ));
    }

    #[test]
    fn an_installed_key_must_be_the_temporarys_own_file() {
        let path = temp_dir("installed");
        let dir = state(&path, euid()).unwrap();
        let (_file, temp) =
            write_new(&dir, OsStr::new(KEY_FILE_NAME), |f| f.write_all(b"x")).unwrap();
        assert_eq!(verify_installed(&dir, &temp), Ok(()));
        assert_eq!(
            verify_installed(
                &dir,
                &Seen {
                    ino: temp.ino + 1,
                    ..temp
                }
            ),
            Err(refuse(DIR_CHANGED_INSTALL))
        );
        fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn a_new_temporary_is_0600_and_on_the_folders_own_mount() {
        let path = temp_dir("devmode");
        let dir = state(&path, euid()).unwrap();
        let (file, temp) = write_new(&dir, OsStr::new("f"), |f| f.write_all(b"x")).unwrap();
        assert_eq!(
            file.metadata().unwrap().permissions().mode() & 0o7777,
            0o600
        );
        assert_eq!((temp.mnt_id, temp.dev), (dir.mnt_id, dir.dev));
        let other = StateDir {
            fd: dir.fd.try_clone().unwrap(),
            mnt_id: dir.mnt_id + 1,
            ..dir
        };
        let mut wrote = false;
        let result = write_new(&other, OsStr::new("g"), |_| {
            wrote = true;
            Ok(())
        });
        assert!(result.is_err() && !wrote && !path.join("g").exists());
        fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn a_key_file_on_another_mount_than_its_folder_is_refused() {
        let path = temp_dir("keydev");
        let dir = state(&path, euid()).unwrap();
        write_new(&dir, OsStr::new(KEY_FILE_NAME), |f| {
            writeln!(f, "{}", "11".repeat(32))
        })
        .unwrap();
        assert!(read_key(&dir, euid()).is_ok());
        let other = StateDir {
            fd: dir.fd.try_clone().unwrap(),
            mnt_id: dir.mnt_id + 1,
            ..dir
        };
        assert_eq!(read_key(&other, euid()).unwrap_err(), refuse(KEY_OTHER_FS));
        fs::remove_dir_all(&path).unwrap();
    }

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("gd-notify-kf-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        p
    }

    fn private_file(path: &Path, text: &str) {
        let mut file = fs::File::create_new(path).unwrap();
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .unwrap();
        file.write_all(text.as_bytes()).unwrap();
    }

    fn make_hour_old(path: &Path) {
        let old = SystemTime::now() - std::time::Duration::from_secs(3600);
        fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(old)
            .unwrap();
    }

    fn load_at_fixed_time(dir: &Path, entropy: &mut dyn Entropy) -> Keys {
        let (table, sys) = real();
        load_or_create_at(
            dir,
            entropy,
            &FixedClock(Ok(1_795_000_000)),
            euid(),
            &table,
            &sys,
            |_, _| Some(false),
        )
        .unwrap()
    }

    fn key_bytes(path: &Path) -> Zeroizing<Vec<u8>> {
        let mut file = fs::File::open(path).unwrap();
        let len = usize::try_from(file.metadata().unwrap().len()).unwrap();
        assert!(len <= format::READ_BUF_BYTES);
        let mut bytes = Zeroizing::new(vec![0; len]);
        file.read_exact(&mut bytes).unwrap();
        bytes
    }

    fn assert_only_key(dir: &Path, expected: &str, i: u64) {
        let path = dir.join(KEY_FILE_NAME);
        assert!(
            key_bytes(&path).as_slice() == expected.as_bytes(),
            "case {i}"
        );
        assert!(
            fs::metadata(&path).unwrap().mode() & 0o7777 == 0o600,
            "case {i}"
        );
        assert!(fs::read_dir(dir).unwrap().count() == 1, "case {i}");
    }

    #[test]
    fn a_new_key_is_written_as_version_2_with_the_injected_time() {
        let (table, sys) = real();
        for (i, (time, expected, len)) in [
            (Ok(1_795_000_000), 1_795_000_000, 230),
            (Err(NotifyError::Refused("clock unavailable")), 0, 221),
            (Ok(1_000_000_000_000), 0, 221),
        ]
        .into_iter()
        .enumerate()
        {
            let dir = temp_dir(&format!("new-v2-{i}"));
            let mut entropy = Counter { seed: 1, calls: 0 };
            let keys = load_or_create_at(
                &dir,
                &mut entropy,
                &FixedClock(time),
                euid(),
                &table,
                &sys,
                legacy_writer,
            )
            .unwrap_or_else(|_| panic!("case {i}"));
            let path = dir.join(KEY_FILE_NAME);
            let bytes = key_bytes(&path);
            assert!(bytes.len() == len, "case {i}");
            assert!(
                fs::metadata(&path).unwrap().mode() & 0o7777 == 0o600,
                "case {i}"
            );
            assert!(fs::read_dir(&dir).unwrap().count() == 1, "case {i}");
            let parsed = format::parse(&bytes).unwrap_or_else(|_| panic!("case {i}"));
            let format::Form::V2 {
                created,
                fingerprint,
                ..
            } = parsed.form
            else {
                panic!("case {i}");
            };
            assert!(created == expected, "case {i}");
            assert!(
                keys.fingerprint_hex()
                    .is_ok_and(|fp| fp == hex_encode(&fingerprint)),
                "case {i}"
            );
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn a_crash_before_the_replace_leaves_the_old_file_and_the_next_start_upgrades_it() {
        let dir = temp_dir("before-replace");
        let path = dir.join(KEY_FILE_NAME);
        let temp = dir.join(format!("{TEMP_PREFIX}0123456789abcdef"));
        private_file(&path, &format!("{SECRET_1F}\n"));
        private_file(&temp, V2_1F_0);
        // Even a pause longer than the cleanup threshold must leave this
        // fixture fresh. The production cleanup clock is the system clock.
        fs::File::options()
            .write(true)
            .open(&temp)
            .unwrap()
            .set_modified(UNIX_EPOCH + std::time::Duration::from_secs(4_102_444_800))
            .unwrap();
        let key = load_at_fixed_time(&dir, &mut Counter { seed: 1, calls: 0 });
        assert!(key.public_hex().as_deref() == Ok(PUBLIC_1F), "case 0");
        assert!(key_bytes(&path).as_slice() == V2_1F_0.as_bytes(), "case 0");
        assert!(key_bytes(&temp).as_slice() == V2_1F_0.as_bytes(), "case 0");

        make_hour_old(&temp);
        let key = load_at_fixed_time(&dir, &mut Counter { seed: 2, calls: 0 });
        assert!(key.public_hex().as_deref() == Ok(PUBLIC_1F), "case 1");
        assert!(!temp.exists(), "case 1");
        assert_only_key(&dir, V2_1F_0, 1);
        fs::remove_dir_all(&dir).unwrap();

        let dir = temp_dir("before-replace-partial");
        let temp = dir.join(format!("{TEMP_PREFIX}0123456789abcdef"));
        private_file(&dir.join(KEY_FILE_NAME), &format!("{SECRET_11}\n"));
        private_file(&temp, &V2_1F_0[..100]);
        make_hour_old(&temp);
        let key = load_at_fixed_time(&dir, &mut Counter { seed: 3, calls: 0 });
        assert!(key.public_hex().as_deref() == Ok(PUBLIC_11), "case 2");
        assert!(!temp.exists(), "case 2");
        assert_only_key(&dir, V2_11_0, 2);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_crash_after_the_replace_leaves_a_version_2_file_that_loads_untouched() {
        let dir = temp_dir("after-replace");
        let path = dir.join(KEY_FILE_NAME);
        private_file(&path, V2_1F_0);
        let ino = fs::metadata(&path).unwrap().ino();
        let mut entropy = Counter { seed: 1, calls: 0 };
        let key = load_at_fixed_time(&dir, &mut entropy);
        assert!(key.public_hex().as_deref() == Ok(PUBLIC_1F), "case 0");
        assert!(entropy.calls == 0, "case 0");
        assert!(fs::metadata(&path).unwrap().ino() == ino, "case 0");
        assert_only_key(&dir, V2_1F_0, 0);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_unfinished_version_1_install_survives_repeated_loads_and_stale_cleanup() {
        for i in 0..2 {
            let path = temp_dir(&format!("v1-install-{i}"));
            let dir = state(&path, euid()).unwrap();
            let old = Zeroizing::new(format!("{SECRET_1F}\n"));
            let (name, writer, temp) = create_temporary(
                &dir,
                || Ok(format!("{TEMP_PREFIX}0123456789abcdef")),
                old.as_bytes(),
            )
            .unwrap();
            if i == 1 {
                writer.set_modified(UNIX_EPOCH).unwrap();
            }

            // Pause the version 1 creator after linking, before its inode check.
            linkat(&dir.fd, &name, &dir.fd, KEY_FILE_NAME, AtFlags::empty()).unwrap();
            let mut entropy = Counter { seed: 7, calls: 0 };
            for _ in 0..2 {
                let key = load_at_fixed_time(&path, &mut entropy);
                assert!(key.public_hex().as_deref() == Ok(PUBLIC_1F), "case {i}");
            }

            // A mismatch here would make the old binary unlink notify.key.
            let s = statx(&dir.fd, KEY_FILE_NAME, AtFlags::SYMLINK_NOFOLLOW, STAT_MASK).unwrap();
            let s = Seen::from_statx(s).unwrap();
            assert!(
                check_new_link((dir.mnt_id, dir.dev), temp.ino, (s.mnt_id, s.dev, s.ino)).is_ok(),
                "case {i}"
            );
            assert!(writer.metadata().unwrap().nlink() == 2, "case {i}");
            assert!(entropy.calls == 0, "case {i}");
            unlinkat(&dir.fd, &name, AtFlags::empty()).unwrap();
            assert!(verify_installed(&dir, &temp).is_ok(), "case {i}");
            drop(writer);
            assert_only_key(&path, &old, i);

            let key = load_at_fixed_time(&path, &mut entropy);
            assert!(key.public_hex().as_deref() == Ok(PUBLIC_1F), "case {i}");
            assert_only_key(&path, V2_1F_0, i);
            fs::remove_dir_all(&path).unwrap();
        }
    }

    #[test]
    fn legacy_cleanup_cannot_hide_a_creator_still_checking_its_key() {
        let path = temp_dir("v1-cleanup-during-install");
        let dir = state(&path, euid()).unwrap();
        let old = Zeroizing::new(format!("{SECRET_1F}\n"));
        let (name, writer, temp) = create_temporary(
            &dir,
            || Ok(format!("{TEMP_PREFIX}0123456789abcdef")),
            old.as_bytes(),
        )
        .unwrap();
        writer.set_modified(UNIX_EPOCH).unwrap();
        linkat(&dir.fd, &name, &dir.fd, KEY_FILE_NAME, AtFlags::empty()).unwrap();

        // A second old loader cleans before reading. The first still has
        // its writable descriptor and has yet to check the installed inode.
        remove_stale_temporaries(&dir);
        assert!(writer.metadata().unwrap().nlink() == 1, "case 0");
        assert!(
            read_key(&dir, euid()).unwrap().public_hex().as_deref() == Ok(PUBLIC_1F),
            "case 0"
        );
        let mut entropy = Counter { seed: 9, calls: 0 };
        for i in 0..2 {
            let key = load_or_create_with(&path, &mut entropy).unwrap();
            assert!(key.public_hex().as_deref() == Ok(PUBLIC_1F), "case {i}");
        }

        // Resume the old creator, including its unlink on mismatch.
        let installed = probe_key(&dir).unwrap().unwrap();
        if check_new_link(
            (dir.mnt_id, dir.dev),
            temp.ino,
            (installed.mnt_id, installed.dev, installed.ino),
        )
        .is_err()
        {
            fs::remove_file(path.join(KEY_FILE_NAME)).unwrap();
        }
        assert!(
            unlinkat(&dir.fd, &name, AtFlags::empty()) == Err(Errno::NOENT),
            "case 2"
        );
        assert!(verify_installed(&dir, &temp).is_ok(), "case 2");
        assert!(entropy.calls == 0, "case 2");
        drop(writer);
        assert_only_key(&path, &old, 2);
        let key = load_at_fixed_time(&path, &mut entropy);
        assert!(key.public_hex().as_deref() == Ok(PUBLIC_1F), "case 3");
        assert_only_key(&path, V2_1F_0, 3);
        fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn a_peer_writer_or_an_incomplete_descriptor_table_defers_the_upgrade() {
        let path = temp_dir("v1-writer-view");
        let dir = state(&path, euid()).unwrap();
        let thread = path.join("task/42");
        let table = thread.join("fdinfo");
        fs::create_dir_all(&table).unwrap();
        fs::write(thread.join("status"), b"Uid:\t7\t7\t7\t7\n").unwrap();
        let info = table.join("3");
        fs::write(&info, b"flags:\t02100001\nino:\t123\n").unwrap();
        let check = |mut limit| peer_writer(dir.fd.as_fd(), 7, 123, &mut limit);
        assert!(check(2) == Ok(true), "case 0");
        assert!(check(1).is_err(), "case 1");
        fs::write(&info, b"flags:\t0100000\nino:\t123\n").unwrap();
        assert!(check(2) == Ok(false), "case 2");
        fs::write(&info, b"flags:\t02100001\n").unwrap();
        assert!(check(2).is_err(), "case 3");
        fs::remove_dir_all(&table).unwrap();
        assert!(check(2).is_err(), "case 4");
        fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn only_a_known_other_user_can_skip_an_unreadable_descriptor_table() {
        let path = temp_dir("v1-peer-user");
        let uid = euid();
        let other = uid ^ 1;
        let dir = state(&path, uid).unwrap();
        let thread = path.join("task/42");
        fs::create_dir_all(&thread).unwrap();
        let status = thread.join("status");
        let table = thread.join("fdinfo");
        let check = || peer_writer(dir.fd.as_fd(), uid, 123, &mut 2);
        // Only the effective ID (second column) decides whose table we need.
        // Leave fdinfo absent so these checks also work as root.
        fs::write(&status, format!("Uid:\t{uid}\t{other}\t{uid}\t{uid}\n")).unwrap();
        assert!(check() == Ok(false), "case 0");
        let ours = format!("Uid:\t{other}\t{uid}\t{other}\t{other}\n");
        fs::write(&status, &ours).unwrap();
        assert!(check().is_err(), "case 1");

        // Even an empty table cannot clear a task whose owner is unknown.
        fs::create_dir(&table).unwrap();
        fs::remove_file(&status).unwrap();
        assert!(check().is_err(), "case 2");
        fs::write(&status, b"Pid:\t42\n").unwrap();
        assert!(check().is_err(), "case 3");
        fs::write(&status, format!("Uid:\t{other}\tbad\t{other}\t{other}\n")).unwrap();
        assert!(check().is_err(), "case 4");
        fs::write(&status, ours).unwrap();
        fs::write(table.join("3"), b"flags:\t02100001\n").unwrap();
        assert!(check().is_err(), "case 5");
        fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn a_live_peer_holding_the_unlinked_temporary_never_gets_an_all_clear() {
        use std::process::{Command, Stdio};

        let path = temp_dir("v1-live-peer");
        let dir = state(&path, euid()).unwrap();
        let old = Zeroizing::new(format!("{SECRET_1F}\n"));
        let (name, writer, temp) = create_temporary(
            &dir,
            || Ok(format!("{TEMP_PREFIX}0123456789abcdef")),
            old.as_bytes(),
        )
        .unwrap();
        linkat(&dir.fd, &name, &dir.fd, KEY_FILE_NAME, AtFlags::empty()).unwrap();
        unlinkat(&dir.fd, &name, AtFlags::empty()).unwrap();
        // The child is the sole writer. Its input stays open and empty
        // until wait closes it, so the child never writes a byte.
        let mut child = Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(writer)
            .spawn()
            .unwrap();
        let loaded = read_key_file(&dir, euid()).unwrap();
        let verdict = legacy_writer(&loaded, euid());
        let result = super::super::load_or_create(&path);
        let running = child.try_wait().unwrap().is_none();
        let finished = child.wait().unwrap().success();
        assert!(running && finished, "case 0");
        assert!(verdict != Some(false), "case 1");
        assert!(
            result.is_ok_and(|key| key.public_hex().as_deref() == Ok(PUBLIC_1F)),
            "case 2"
        );
        assert!(verify_installed(&dir, &temp).is_ok(), "case 3");
        assert_only_key(&path, &old, 4);
        fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn a_deferred_upgrade_detects_a_replaced_key_without_drawing_entropy() {
        let path = temp_dir("v1-changed-during-check");
        let key = path.join(KEY_FILE_NAME);
        private_file(&key, SECRET_1F);
        let dir = state(&path, euid()).unwrap();
        let loaded = read_key_file(&dir, euid()).unwrap();
        let replacement = path.join("replacement");
        private_file(&replacement, V2_11_0);
        fs::rename(replacement, &key).unwrap();
        let mut entropy = Counter { seed: 5, calls: 0 };
        for (i, writer) in [None, Some(true)].into_iter().enumerate() {
            assert!(
                upgrade_v1(&dir, &loaded, euid(), &mut entropy, writer) == Ok(Upgrade::FileChanged),
                "case {i}"
            );
            assert!(entropy.calls == 0, "case {i}");
        }
        assert_only_key(&path, V2_11_0, 0);
        fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn a_failed_upgrade_rename_cleans_its_temporary_and_leaves_the_destination() {
        let path = temp_dir("v1-rename-failed");
        let dir = state(&path, euid()).unwrap();
        let key = path.join(KEY_FILE_NAME);
        private_file(&key, SECRET_1F);
        let loaded = read_key_file(&dir, euid()).unwrap();
        let (name, _writer, _) = create_temporary(
            &dir,
            || Ok(format!("{TEMP_PREFIX}0123456789abcdef")),
            V2_1F_0.as_bytes(),
        )
        .unwrap();
        // Simulate a change between the last probe and rename. Even root
        // cannot replace a directory with a regular file.
        let saved = path.join("saved");
        fs::rename(&key, &saved).unwrap();
        make_dir(&key, 0o700);
        assert!(
            replace_and_confirm(&dir, &loaded, euid(), &name) == Ok(Upgrade::NotWritten),
            "case 0"
        );
        assert!(key.is_dir() && !path.join(name).exists(), "case 1");
        assert!(
            key_bytes(&saved).as_slice() == SECRET_1F.as_bytes(),
            "case 2"
        );
        fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn a_failed_folder_sync_after_an_upgrade_refuses_the_installed_file() {
        let path = temp_dir("v1-folder-sync");
        let mut dir = state(&path, euid()).unwrap();
        private_file(&path.join(KEY_FILE_NAME), SECRET_1F);
        let loaded = read_key_file(&dir, euid()).unwrap();
        // O_PATH permits descriptor-relative lookups and rename, but not fsync.
        dir.fd = open_name(dir.fd.as_fd(), OsStr::new("."), WALK).unwrap();
        let mut entropy = Counter { seed: 17, calls: 0 };
        assert!(
            upgrade_v1(&dir, &loaded, euid(), &mut entropy, Some(false))
                == Err(refuse("cannot save the key file's folder entry")),
            "case 0"
        );
        assert_only_key(&path, V2_1F_0, 1);
        fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn upgrade_read_back_requires_version_2_and_the_original_sender() {
        for (i, text) in [SECRET_1F, V2_11_0].into_iter().enumerate() {
            let path = temp_dir(&format!("v1-read-back-{i}"));
            let dir = state(&path, euid()).unwrap();
            private_file(&path.join(KEY_FILE_NAME), SECRET_1F);
            let loaded = read_key_file(&dir, euid()).unwrap();
            let (name, _writer, _) = create_temporary(
                &dir,
                || Ok(format!("{TEMP_PREFIX}0123456789abcdef")),
                text.as_bytes(),
            )
            .unwrap();
            assert!(
                replace_and_confirm(&dir, &loaded, euid(), &name)
                    == Err(refuse(DIR_CHANGED_INSTALL)),
                "case {i}"
            );
            assert_only_key(&path, text, i as u64);
            fs::remove_dir_all(&path).unwrap();
        }
    }

    #[test]
    fn an_upgrade_rechecks_the_link_count_before_replacing_a_key() {
        let path = temp_dir("upgrade-new-link");
        let key = path.join(KEY_FILE_NAME);
        private_file(&key, SECRET_1F);
        let dir = state(&path, euid()).unwrap();
        let loaded = read_key_file(&dir, euid()).unwrap();
        let alias = path.join("another-name");
        fs::hard_link(&key, &alias).unwrap();
        let mut entropy = Counter { seed: 8, calls: 0 };
        assert!(
            upgrade_v1(&dir, &loaded, euid(), &mut entropy, Some(false))
                == Ok(Upgrade::FileChanged),
            "case 0"
        );
        assert!(entropy.calls == 1, "case 0");
        assert!(fs::metadata(&alias).unwrap().nlink() == 2, "case 0");
        fs::remove_file(&alias).unwrap();
        assert_only_key(&path, SECRET_1F, 0);
        fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn an_upgrade_never_replaces_a_file_it_did_not_read() {
        let dir = temp_dir("upgrade-changed");
        let path = dir.join(KEY_FILE_NAME);
        private_file(&path, &format!("{SECRET_1F}\n"));
        let checked = state(&dir, euid()).unwrap();
        let loaded = read_key_file(&checked, euid()).unwrap();
        let replacement = dir.join("replacement");
        private_file(&replacement, V2_11_0);
        fs::rename(&replacement, &path).unwrap();
        let mut entropy = Counter { seed: 1, calls: 0 };
        assert!(
            upgrade_v1(&checked, &loaded, euid(), &mut entropy, Some(false))
                == Ok(Upgrade::FileChanged),
            "case 0"
        );
        assert!(entropy.calls == 1, "case 0");
        assert_only_key(&dir, V2_11_0, 0);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_upgrade_that_cannot_be_written_still_returns_the_key() {
        let dir = temp_dir("upgrade-unwritable");
        let old = format!("{SECRET_1F}\n");
        private_file(&dir.join(KEY_FILE_NAME), &old);
        let checked = state(&dir, euid()).unwrap();
        let loaded = read_key_file(&checked, euid()).unwrap();
        let mut failed = NoEntropy::default();
        assert!(
            upgrade_v1(&checked, &loaded, euid(), &mut failed, Some(false))
                == Ok(Upgrade::NotWritten),
            "case 0"
        );
        assert!(failed.calls == 1, "case 0");
        let key = load_at_fixed_time(&dir, &mut failed);
        assert!(failed.calls == 2, "case 0");
        assert!(key.public_hex().as_deref() == Ok(PUBLIC_1F), "case 0");
        assert_only_key(&dir, &old, 0);

        let key = load_at_fixed_time(&dir, &mut Counter { seed: 1, calls: 0 });
        assert!(key.public_hex().as_deref() == Ok(PUBLIC_1F), "case 1");
        assert_only_key(&dir, V2_1F_0, 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn upgrades_at_once_end_with_one_identical_version_2_file() {
        for round in 0..20 {
            let dir = temp_dir(&format!("upgrade-race-{round}"));
            private_file(&dir.join(KEY_FILE_NAME), &format!("{SECRET_1F}\n"));
            let start = std::sync::Barrier::new(4);
            std::thread::scope(|scope| {
                let handles: Vec<_> = (0..4)
                    .map(|t| {
                        let (dir, start) = (&dir, &start);
                        let mut entropy = Counter {
                            seed: 1000 * round + t,
                            calls: 0,
                        };
                        scope.spawn(move || {
                            start.wait();
                            load_fixture_with(dir, &mut entropy)
                        })
                    })
                    .collect();
                let mut successes = 0;
                for handle in handles {
                    match handle.join().unwrap() {
                        Ok(key) => {
                            assert!(key.public_hex().as_deref() == Ok(PUBLIC_1F), "case {round}");
                            successes += 1;
                        }
                        Err(NotifyError::KeyFile(
                            "the key file changed while it was being opened",
                        )) => {}
                        Err(_) => panic!("case {round}"),
                    }
                }
                assert!(successes > 0, "case {round}");
            });
            let mut failed = NoEntropy::default();
            let key = load_fixture_with(&dir, &mut failed).unwrap();
            assert!(failed.calls == 0, "case {round}");
            assert!(key.public_hex().as_deref() == Ok(PUBLIC_1F), "case {round}");
            assert_only_key(&dir, V2_1F_0, round);
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn a_symlinked_state_folder_is_refused_before_anything_is_written_in_its_target() {
        let base = temp_dir("symlink");
        // A target that cannot be written: if the owner probe ran first, the
        // refusal would be "cannot write", not the symlink refusal.
        let target = base.join("target");
        fs::create_dir(&target).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o500)).unwrap();
        let link = base.join("link");
        symlink(&target, &link).unwrap();
        let err = load_or_create_with(&link, &mut crate::OsEntropy).unwrap_err();
        assert!(
            matches!(err, NotifyError::KeyFile(m) if m.contains("symlink")),
            "{err}"
        );
        assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
        // And a loose folder is refused for its mode, again before any write.
        let loose = base.join("loose");
        fs::create_dir(&loose).unwrap();
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o755)).unwrap();
        let err = load_or_create_with(&loose, &mut crate::OsEntropy).unwrap_err();
        assert!(matches!(err, NotifyError::KeyFile(m) if m.contains("0700")));
        assert_eq!(fs::read_dir(&loose).unwrap().count(), 0);
        fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_symlink_that_looks_like_a_folder_by_its_spelling_is_refused() {
        let base = temp_dir("spell");
        let real = base.join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        let link = base.join("link");
        symlink(&real, &link).unwrap();
        let a = base.join("a");
        fs::create_dir(&a).unwrap();
        fs::set_permissions(&a, fs::Permissions::from_mode(0o700)).unwrap();
        symlink(&real, a.join("link")).unwrap();
        let shown = base.display().to_string();
        for bad in [
            format!("{shown}/link/"),
            format!("{shown}/link/."),
            format!("{shown}/a/./link"),
        ] {
            let err = load_or_create_with(Path::new(&bad), &mut crate::OsEntropy).unwrap_err();
            assert!(
                matches!(err, NotifyError::KeyFile(m) if m.contains("absolute path")),
                "{err}"
            );
        }
        // Nothing was written in the folder behind the link.
        assert_eq!(fs::read_dir(&real).unwrap().count(), 0);
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_folder_above_owned_by_another_user_is_refused() {
        let dir = temp_dir("anc2");
        let euid = euid();
        // As root every folder here is root's own, so there is no "other user".
        if euid == 0 {
            fs::remove_dir_all(&dir).unwrap();
            return;
        }
        // `dir` is the folder that "belongs to another user": the injected user
        // id is not ours, and the only folders above `inner` that are not root's
        // are `dir` and whatever holds it, so this never depends on TMPDIR
        // (a root-owned sticky /tmp passes, then `dir` is refused).
        let inner = dir.join("inner");
        fs::create_dir(&inner).unwrap();
        fs::set_permissions(&inner, fs::Permissions::from_mode(0o700)).unwrap();
        let err = state(&inner, euid + 1).err().unwrap();
        assert!(
            matches!(err, NotifyError::KeyFile(m) if m.contains("belongs to another user")),
            "{err}"
        );
        assert!(state(&inner, euid).is_ok());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_failed_write_leaves_no_key_file_behind() {
        let dir = temp_dir("partial");
        let path = dir.join(KEY_FILE_NAME);
        let result = write_new(
            &state(&dir, euid()).unwrap(),
            OsStr::new(KEY_FILE_NAME),
            |file| {
                file.write_all(b"half a ke")?;
                Err(io::Error::other("disk full"))
            },
        );
        assert!(result.is_err());
        assert!(!path.exists(), "a partial key file was left");
        // And the next run can create one normally.
        let keys = load_or_create_with(&dir, &mut crate::OsEntropy).unwrap();
        assert_eq!(keys.public_hex().unwrap().len(), 64);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_failed_sync_is_also_cleaned_up() {
        let dir = temp_dir("sync");
        let path = dir.join(KEY_FILE_NAME);
        assert!(
            write_new(
                &state(&dir, euid()).unwrap(),
                OsStr::new(KEY_FILE_NAME),
                |_| Err(io::Error::other("sync failed"))
            )
            .is_err()
        );
        assert!(!path.exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn two_first_uses_at_once_end_with_the_same_key_and_no_empty_file() {
        for round in 0..20 {
            let dir = temp_dir(&format!("race{round}"));
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    let dir = dir.clone();
                    std::thread::spawn(move || {
                        load_or_create_with(&dir, &mut crate::OsEntropy)
                            .unwrap()
                            .public_hex()
                            .unwrap()
                    })
                })
                .collect();
            let seen: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
            assert!(seen.iter().all(|k| k == &seen[0]), "different keys");
            let path = dir.join(KEY_FILE_NAME);
            let bytes = key_bytes(&path);
            assert!(
                matches!(format::parse(&bytes).unwrap().form, format::Form::V2 { created, .. }
                    if bytes.len() == 220 + created.to_string().len()),
                "case {round}"
            );
            // The key on disk is the one every caller got, and nothing else is left.
            assert_eq!(
                read_key(&state(&dir, euid()).unwrap(), euid())
                    .unwrap()
                    .public_hex()
                    .unwrap(),
                seen[0]
            );
            let names: Vec<_> = fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(names.len(), 1, "{names:?}");
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn a_stale_temporary_from_a_killed_run_is_removed_and_never_read_as_the_key() {
        let dir = temp_dir("stale");
        let stale = dir.join(format!("{TEMP_PREFIX}0123456789abcdef"));
        // A complete, valid-looking key in a temporary: it must not become the key.
        fs::write(&stale, format!("{}\n", "1f".repeat(32))).unwrap();
        fs::set_permissions(&stale, fs::Permissions::from_mode(0o600)).unwrap();
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        fs::File::options()
            .write(true)
            .open(&stale)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let keys = load_or_create_with(&dir, &mut crate::OsEntropy).unwrap();
        assert_ne!(
            keys.public_hex().unwrap(),
            Keys::from_secret_hex(&"1f".repeat(32))
                .unwrap()
                .public_hex()
                .unwrap()
        );
        assert!(!stale.exists(), "the stale temporary was left");
        assert!(dir.join(KEY_FILE_NAME).exists());
        // A fresh temporary (a live run's) is left alone.
        let fresh = dir.join(format!("{TEMP_PREFIX}fedcba9876543210"));
        fs::write(&fresh, b"x").unwrap();
        remove_stale_temporaries(&state(&dir, euid()).unwrap());
        assert!(fresh.exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_key_file_that_is_too_long_or_not_hex_is_refused_from_the_fixed_buffer() {
        let dir = temp_dir("fixed");
        let euid = euid();
        let checked = state(&dir, euid).unwrap();
        let path = dir.join(KEY_FILE_NAME);
        for body in [
            "1f".repeat(32) + "\n\n",
            "1f".repeat(33),
            "1f".repeat(1000),
            "zz".repeat(32),
            String::new(),
        ] {
            fs::write(&path, &body).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(read_key(&checked, euid).is_err());
        }
        // With and without the final newline, a good key is read.
        for body in ["1f".repeat(32), "1f".repeat(32) + "\n"] {
            fs::write(&path, &body).unwrap();
            assert!(read_key(&checked, euid).is_ok());
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_key_file_or_folder_of_another_user_is_refused_on_the_read_path() {
        let dir = temp_dir("owner");
        let euid = euid();
        let (table, sys) = real();
        load_or_create_with(&dir, &mut crate::OsEntropy).unwrap();
        let checked = state(&dir, euid).unwrap();
        // Same user: read back fine, through the real read path.
        assert!(read_key(&checked, euid).is_ok());
        assert!(load_or_create_as(&dir, &mut crate::OsEntropy, euid, &table, &sys).is_ok());
        // Someone else is "the user": the existing key file is refused ...
        let other = euid + 1;
        assert!(matches!(
            read_key(&checked, other),
            Err(NotifyError::KeyFile(m)) if m.contains("does not belong")
        ));
        // ... and so is the whole load, because the folder is not theirs either.
        assert!(matches!(
            load_or_create_as(&dir, &mut crate::OsEntropy, other, &table, &sys),
            Err(NotifyError::KeyFile(_))
        ));
        assert!(owners_match(euid, euid) && !owners_match(0, 501));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_guard_dogs_exact_temporary_name_is_ever_cleaned_up() {
        let dir = temp_dir("tempname");
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        let make = |name: String| {
            let p = dir.join(name);
            fs::write(&p, b"x").unwrap();
            fs::File::options()
                .write(true)
                .open(&p)
                .unwrap()
                .set_modified(old)
                .unwrap();
            p
        };
        let mine = make(format!("{TEMP_PREFIX}0123456789abcdef"));
        let others = [
            make(format!("{TEMP_PREFIX}backup")),
            make(format!("{TEMP_PREFIX}0123456789abcde")),
            make(format!("{TEMP_PREFIX}0123456789abcdef0")),
            make(format!("{TEMP_PREFIX}ABCDEF0123456789")),
            make(format!("{TEMP_PREFIX}0123456789abcdeg")),
            make(TEMP_PREFIX.to_owned()),
            make(format!("x{TEMP_PREFIX}0123456789abcdef")),
        ];
        remove_stale_temporaries(&state(&dir, euid()).unwrap());
        assert!(!mine.exists(), "Guard Dog's own old temporary was left");
        for p in &others {
            assert!(p.exists(), "removed a file that is not ours");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_stale_hard_link_to_an_installed_key_is_removed_on_the_read_path() {
        let dir = temp_dir("hardlink");
        let k = load_or_create_with(&dir, &mut crate::OsEntropy)
            .unwrap()
            .public_hex()
            .unwrap();
        let crashed = dir.join(format!("{TEMP_PREFIX}00ff00ff00ff00ff"));
        fs::hard_link(dir.join(KEY_FILE_NAME), &crashed).unwrap();
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        fs::File::options()
            .write(true)
            .open(&crashed)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let again = load_or_create_with(&dir, &mut crate::OsEntropy)
            .unwrap()
            .public_hex()
            .unwrap();
        assert!(again == k, "a different key was returned");
        assert!(!crashed.exists(), "the stale name was left");
        let meta = fs::metadata(dir.join(KEY_FILE_NAME)).unwrap();
        assert_eq!(meta.nlink(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_taken_temporary_name_is_skipped() {
        let dir = temp_dir("taken");
        let aa = dir.join(format!("{TEMP_PREFIX}aa"));
        fs::write(&aa, "x").unwrap();
        let mut names = ["aa", "bb"].into_iter();
        let checked = state(&dir, euid()).unwrap();
        let (name, _file, _) = create_temporary(
            &checked,
            || Ok(format!("{TEMP_PREFIX}{}", names.next().unwrap())),
            b"contents",
        )
        .unwrap();
        assert_eq!(name, OsStr::new(&format!("{TEMP_PREFIX}bb")));
        let path = dir.join(name);
        assert_eq!(fs::read_to_string(&aa).unwrap(), "x");
        assert_eq!(fs::read_to_string(&path).unwrap(), "contents");
        // Four collisions in a row give up.
        let result = create_temporary(&checked, || Ok(format!("{TEMP_PREFIX}aa")), b"y");
        assert!(result.is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}

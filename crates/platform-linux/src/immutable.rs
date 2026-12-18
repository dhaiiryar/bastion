//! Safe wrappers around Linux `FS_IOC_GETFLAGS` / `FS_IOC_SETFLAGS` immutable attributes.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

const FS_IMMUTABLE_FL: libc::c_long = 0x0000_0010;

#[cfg(target_pointer_width = "64")]
const FS_IOC_GETFLAGS_RAW: u32 = 0x8008_6601;
#[cfg(target_pointer_width = "64")]
const FS_IOC_SETFLAGS_RAW: u32 = 0x4008_6602;

#[cfg(not(target_pointer_width = "64"))]
const FS_IOC_GETFLAGS_RAW: u32 = 0x8004_6601;
#[cfg(not(target_pointer_width = "64"))]
const FS_IOC_SETFLAGS_RAW: u32 = 0x4004_6602;

#[allow(
    clippy::cast_lossless,
    clippy::cast_possible_wrap,
    reason = "libc::Ioctl is c_ulong on glibc and c_int on musl"
)]
const fn to_ioctl_request(raw: u32) -> libc::Ioctl {
    raw as libc::Ioctl
}

const FS_IOC_GETFLAGS: libc::Ioctl = to_ioctl_request(FS_IOC_GETFLAGS_RAW);
const FS_IOC_SETFLAGS: libc::Ioctl = to_ioctl_request(FS_IOC_SETFLAGS_RAW);

fn open_for_ioctl(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC).open(path)
}

fn get_flags(file: &File) -> io::Result<libc::c_long> {
    let mut flags: libc::c_long = 0;
    #[expect(unsafe_code, reason = "Read Linux inode flags via FS_IOC_GETFLAGS ioctl")]
    // SAFETY: `file` is a valid open fd and `flags` is an initialized `c_long` matching kernel `long` size.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_GETFLAGS, &raw mut flags) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(flags)
}

fn set_flags(file: &File, flags: libc::c_long) -> io::Result<()> {
    let mut value = flags;
    #[expect(unsafe_code, reason = "Update Linux inode flags via FS_IOC_SETFLAGS ioctl")]
    // SAFETY: `file` is a valid open fd and `value` is an initialized `c_long` matching kernel `long` size.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_SETFLAGS, &raw mut value) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Returns whether the Linux `FS_IMMUTABLE_FL` (`+i`) attribute is set on `path`.
pub fn get_immutable(path: &Path) -> io::Result<bool> {
    let file = open_for_ioctl(path)?;
    let flags = get_flags(&file)?;
    Ok((flags & FS_IMMUTABLE_FL) != 0)
}

/// Sets or clears the Linux `FS_IMMUTABLE_FL` (`+i`) attribute on `path`.
///
/// Returns `Ok(true)` if the immutable flag now matches `immutable`.
pub fn set_immutable(path: &Path, immutable: bool) -> io::Result<bool> {
    let file = open_for_ioctl(path)?;
    let flags = get_flags(&file)?;
    let desired = if immutable { flags | FS_IMMUTABLE_FL } else { flags & !FS_IMMUTABLE_FL };
    if desired != flags {
        set_flags(&file, desired)?;
    }
    Ok(true)
}

/// Attempts to set or clear `FS_IMMUTABLE_FL`, logging and returning `false` on error.
pub fn set_immutable_best_effort(path: &Path, immutable: bool) -> bool {
    match set_immutable(path, immutable) {
        Ok(matched) => matched,
        Err(err) => {
            if matches!(
                err.raw_os_error(),
                Some(libc::EPERM | libc::EACCES | libc::ENOTTY | libc::EOPNOTSUPP | libc::ENOENT | libc::EROFS)
            ) {
                tracing::debug!(path = %path.display(), immutable, %err, "immutable attribute update skipped");
            } else {
                tracing::warn!(path = %path.display(), immutable, %err, "failed to update immutable attribute");
            }
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;

    use tempfile::NamedTempFile;

    use super::*;

    #[test]
    fn missing_file_returns_not_found_and_best_effort_returns_false() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let missing = dir.path().join("does-not-exist");

        let get_err = get_immutable(&missing).expect_err("missing get_immutable must fail");
        assert_eq!(get_err.kind(), ErrorKind::NotFound);

        let set_err = set_immutable(&missing, true).expect_err("missing set_immutable must fail");
        assert_eq!(set_err.kind(), ErrorKind::NotFound);

        assert!(!set_immutable_best_effort(&missing, true));
        assert!(!set_immutable_best_effort(&missing, false));
    }

    #[test]
    fn best_effort_handles_temp_file_gracefully() {
        let temp = NamedTempFile::new().expect("create temp file");
        let path = temp.path();

        // Reading flags may succeed (`Ok(false)`) or fail with ENOTTY/EOPNOTSUPP on tmpfs.
        match get_immutable(path) {
            Ok(is_imm) => assert!(!is_imm),
            Err(err) => assert!(matches!(err.raw_os_error(), Some(libc::ENOTTY | libc::EOPNOTSUPP | libc::EINVAL))),
        }

        // Clearing `-i` when already unset is a no-op if `FS_IOC_GETFLAGS` is supported,
        // or returns `false` on unsupported filesystems.
        let cleared = set_immutable_best_effort(path, false);
        if get_immutable(path).is_ok() {
            assert!(cleared);
        } else {
            assert!(!cleared);
        }

        // Setting `+i` as unprivileged user returns `false` (EPERM/EACCES/ENOTTY/EOPNOTSUPP)
        // or `true` if running as root with CAP_LINUX_IMMUTABLE; either way it must not panic.
        let set_res = set_immutable_best_effort(path, true);
        if set_res {
            assert!(set_immutable_best_effort(path, false));
        }
    }
}

//! Shared Linux non-blocking wakeup pipe and `poll(2)` helpers.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

pub(crate) fn create_wakeup_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1 as libc::c_int; 2];
    #[expect(unsafe_code, reason = "Create non-blocking wakeup pipe with O_CLOEXEC")]
    // SAFETY: `fds` points to a 2-element `c_int` array writable by `pipe2`.
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    #[expect(unsafe_code, reason = "Take ownership of pipe2 read descriptor")]
    // SAFETY: `pipe2` succeeded and populated `fds[0]` with a valid new fd.
    let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    #[expect(unsafe_code, reason = "Take ownership of pipe2 write descriptor")]
    // SAFETY: `pipe2` succeeded and `fds[1]` is distinct from `fds[0]`.
    let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    Ok((read_fd, write_fd))
}

pub(crate) fn poll_two(fd_a: BorrowedFd<'_>, fd_b: BorrowedFd<'_>) -> io::Result<(bool, bool)> {
    let mut pfds = [
        libc::pollfd { fd: fd_a.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        libc::pollfd { fd: fd_b.as_raw_fd(), events: libc::POLLIN, revents: 0 },
    ];

    loop {
        #[expect(unsafe_code, reason = "Poll two file descriptors simultaneously")]
        // SAFETY: `pfds` is a valid 2-element `pollfd` array referencing open borrowed descriptors.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        let ready_a = (pfds[0].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) != 0;
        let ready_b = (pfds[1].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) != 0;
        return Ok((ready_a, ready_b));
    }
}

pub(crate) fn drain_pipe(fd: BorrowedFd<'_>) {
    let mut scratch = [0u8; 64];
    loop {
        #[expect(unsafe_code, reason = "Drain pending bytes from non-blocking wakeup pipe")]
        // SAFETY: `fd` is valid and `scratch` provides 64 writable bytes.
        let rc = unsafe { libc::read(fd.as_raw_fd(), scratch.as_mut_ptr().cast(), scratch.len()) };
        if rc == 0 {
            break;
        }
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            // Stops on `WouldBlock` (`EAGAIN`/`EWOULDBLOCK`) and any other read error.
            break;
        }
    }
}

pub(crate) fn write_wakeup(fd: BorrowedFd<'_>) {
    let byte = [1u8; 1];
    #[expect(unsafe_code, reason = "Signal wakeup pipe with 1 byte")]
    // SAFETY: `fd` is valid and `byte` points to 1 readable byte.
    let _ = unsafe { libc::write(fd.as_raw_fd(), byte.as_ptr().cast(), 1) };
}

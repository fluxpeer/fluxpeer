// DO WHAT THE FUCK YOU WANT TO PUBLIC LICENSE
// Version 2, December 2004
//
// Copyleft (ↄ) meh. <meh@schizofreni.co> | http://meh.schizofreni.co
//
// Everyone is permitted to copy and distribute verbatim or modified
// copies of this license document, and changing it is allowed as long
// as the name is changed.
//
// DO WHAT THE FUCK YOU WANT TO PUBLIC LICENSE
// TERMS AND CONDITIONS FOR COPYING, DISTRIBUTION AND MODIFICATION
//
// 0. You just DO WHAT THE FUCK YOU WANT TO.

use std::io::{self, Read, Write};
use std::os::unix::io::{AsRawFd, IntoRawFd, RawFd};

use crate::error::*;
use libc::{F_GETFL, F_SETFL, O_NONBLOCK, fcntl};

/// POSIX file descriptor support for `io` traits.
pub struct Fd(pub RawFd);

impl Fd {
    pub fn new(value: RawFd) -> Result<Self> {
        if value < 0 {
            return Err(Error::InvalidDescriptor);
        }

        Ok(Fd(value))
    }

    /// Enable non-blocking mode
    pub fn set_nonblock(&self) -> io::Result<()> {
        match unsafe { fcntl(self.0, F_SETFL, fcntl(self.0, F_GETFL) | O_NONBLOCK) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

/// Enlarge `SO_SNDBUF` / `SO_RCVBUF` on `SOCK_DGRAM` sockets (such as iOS
/// `AF_UNIX` `SOCK_DGRAM` packet bridges) so high-MTU frames (`> 2044B`) and
/// multi-megabyte bursts do not hit Darwin's 2 KiB / 4 KiB defaults (`EMSGSIZE`
/// / `ENOBUFS`). Falls back smoothly across decreasing sizes if a device caps
/// `kern.ipc.maxsockbuf`.
pub fn tune_dgram_socket_buffers(fd: RawFd) {
    unsafe {
        let mut sock_type: libc::c_int = 0;
        let mut opt_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        if libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut sock_type as *mut libc::c_int).cast(),
            &mut opt_len,
        ) != 0
            || sock_type != libc::SOCK_DGRAM
        {
            return;
        }
        for &size in &[1_048_576i32, 524_288, 262_144, 131_072] {
            if libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&size as *const i32).cast(),
                std::mem::size_of::<i32>() as libc::socklen_t,
            ) == 0
            {
                break;
            }
        }
        for &size in &[4_194_304i32, 2_097_152, 1_048_576, 524_288] {
            if libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&size as *const i32).cast(),
                std::mem::size_of::<i32>() as libc::socklen_t,
            ) == 0
            {
                break;
            }
        }
    }
}

impl Read for Fd {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        unsafe {
            let amount = libc::read(self.0, buf.as_mut_ptr() as *mut _, buf.len());

            if amount < 0 {
                return Err(io::Error::last_os_error());
            }

            Ok(amount as usize)
        }
    }

    fn read_vectored(&mut self, bufs: &mut [io::IoSliceMut<'_>]) -> io::Result<usize> {
        unsafe {
            // let mut msg: libc::msghdr = mem::zeroed();
            // // msg.msg_name: NULL
            // // msg.msg_namelen: 0
            // msg.msg_iov = bufs.as_mut_ptr().cast();
            // msg.msg_iovlen = bufs.len().min(libc::c_int::MAX as usize) as _;

            let iov = bufs.as_ptr().cast();
            let iovcnt = bufs.len().min(libc::c_int::MAX as usize) as _;

            // let n = libc::recvmsg(self.0, &mut msg, 0);
            let n = libc::readv(self.0, iov, iovcnt);
            if n < 0 {
                return Err(io::Error::last_os_error());
            }

            Ok(n as usize)
        }
    }
}

impl Write for Fd {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        unsafe {
            let amount = libc::write(self.0, buf.as_ptr() as *const _, buf.len());

            if amount < 0 {
                return Err(io::Error::last_os_error());
            }

            Ok(amount as usize)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        unsafe {
            // let mut msg: libc::msghdr = mem::zeroed();
            // // msg.msg_name = NULL
            // // msg.msg_namelen = 0
            // msg.msg_iov = bufs.as_ptr() as *mut _;
            // msg.msg_iovlen = bufs.len().min(libc::c_int::MAX as usize) as _;

            let iov = bufs.as_ptr().cast();
            let iovcnt = bufs.len().min(libc::c_int::MAX as usize) as _;

            // let n = libc::sendmsg(self.0, &msg, 0);
            let n = libc::writev(self.0, iov, iovcnt);
            if n < 0 {
                return Err(io::Error::last_os_error());
            }

            Ok(n as usize)
        }
    }
}

impl AsRawFd for Fd {
    fn as_raw_fd(&self) -> RawFd {
        self.0
    }
}

impl IntoRawFd for Fd {
    fn into_raw_fd(mut self) -> RawFd {
        let fd = self.0;
        self.0 = -1;
        fd
    }
}

impl Drop for Fd {
    fn drop(&mut self) {
        unsafe {
            if self.0 >= 0 {
                libc::close(self.0);
            }
        }
    }
}

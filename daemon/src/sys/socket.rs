/*
 * SPDX-License-Identifier: GPL-3.0-or-later AND LicenseRef-DCLPL-2.0
 *
 * This file is part of ZNNext.
 *
 * ZNNext is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * ZNNext is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with ZNNext. If not, see <https://www.gnu.org/licenses/>.
 *
 * Copyright (C) 2026 VeryBaaad <verybaaad@outlook.com>
 * Copyright (C) 2026 Rouyashiki Developers
 */

use std::io;
use std::mem::{self, MaybeUninit};
use std::os::fd::RawFd;
use std::ptr;

use super::fs;

#[repr(C)]
struct AlignedControlBuf {
    _align: [libc::cmsghdr; 0],
    bytes: [MaybeUninit<u8>; 64],
}

fn ensure_cloexec(fd: RawFd) {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags >= 0 && (flags & libc::FD_CLOEXEC) == 0 {
        unsafe {
            libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
}

pub fn recv_with_fd(socket: RawFd, payload: &mut [u8]) -> io::Result<(usize, Option<RawFd>)> {
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: payload.len(),
    };
    let space = unsafe { libc::CMSG_SPACE(mem::size_of::<RawFd>() as libc::c_uint) } as usize;
    let mut control = AlignedControlBuf {
        _align: [],
        bytes: [MaybeUninit::zeroed(); 64],
    };
    let control_len = space.min(control.bytes.len());

    let (read_bytes, flags, received_fds) = loop {
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.bytes.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = control_len;

        let rc = unsafe { libc::recvmsg(socket, &raw mut msg, libc::MSG_CMSG_CLOEXEC) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }

        let mut fds = Vec::new();
        let min_len = unsafe { libc::CMSG_LEN(mem::size_of::<RawFd>() as libc::c_uint) } as usize;
        let base_len = unsafe { libc::CMSG_LEN(0) } as usize;
        let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
        while !cmsg.is_null() {
            let hdr = unsafe { &*cmsg };
            let cmsg_len = hdr.cmsg_len;
            if hdr.cmsg_level == libc::SOL_SOCKET
                && hdr.cmsg_type == libc::SCM_RIGHTS
                && cmsg_len >= min_len
            {
                let count = (cmsg_len - base_len) / mem::size_of::<RawFd>();
                let data = unsafe { libc::CMSG_DATA(cmsg) }.cast::<u8>();
                for idx in 0..count {
                    let fd = unsafe {
                        ptr::read_unaligned(data.add(idx * mem::size_of::<RawFd>()).cast::<RawFd>())
                    };
                    if fd >= 0 {
                        fds.push(fd);
                    }
                }
            }
            cmsg = unsafe { libc::CMSG_NXTHDR(&raw const msg, cmsg) };
        }

        break (rc as usize, msg.msg_flags, fds);
    };

    if (flags & libc::MSG_CTRUNC) != 0 {
        for fd in received_fds {
            fs::close(fd);
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "control data was truncated",
        ));
    }

    if read_bytes == 0 {
        for fd in received_fds {
            fs::close(fd);
        }
        return Ok((0, None));
    }

    let mut iter = received_fds.into_iter();
    let first = iter.next();
    if let Some(fd) = first {
        ensure_cloexec(fd);
    }
    for extra in iter {
        fs::close(extra);
    }
    Ok((read_bytes, first))
}

pub fn peer_credentials(socket: RawFd) -> io::Result<(super::Pid, u32)> {
    let mut cred: libc::ucred = unsafe { mem::zeroed() };
    let mut len = mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            socket,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if (len as usize) < mem::size_of::<libc::ucred>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short SO_PEERCRED payload",
        ));
    }
    Ok((cred.pid, cred.uid))
}

pub fn peer_pid(socket: RawFd) -> io::Result<super::Pid> {
    peer_credentials(socket).map(|(pid, _)| pid)
}

pub fn send_with_fd(socket: RawFd, payload: &[u8], fd: RawFd) -> io::Result<()> {
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr().cast::<libc::c_void>().cast_mut(),
        iov_len: payload.len(),
    };
    let space = unsafe { libc::CMSG_SPACE(mem::size_of::<RawFd>() as libc::c_uint) } as usize;
    let mut control = AlignedControlBuf {
        _align: [],
        bytes: [MaybeUninit::zeroed(); 64],
    };
    if space > control.bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "control buffer is too small",
        ));
    }
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.bytes.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = space;
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
        if cmsg.is_null() {
            return Err(io::Error::other("control header is unavailable"));
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(mem::size_of::<RawFd>() as libc::c_uint) as usize;
        ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>(), fd);
    }
    loop {
        let sent = unsafe { libc::sendmsg(socket, &raw const msg, libc::MSG_NOSIGNAL) };
        if sent < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        return Ok(());
    }
}

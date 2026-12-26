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

use std::env;
use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use nix::{poll::PollFlags, unistd};

use crate::state_socket::{MAX_REPORT_BYTES, read_report, remaining, wait};
use crate::sys;

pub(crate) const ENV: &str = "ZNN_DAEMON_HANDOFF_V1";
const TRANSFER_TIMEOUT: Duration = Duration::from_millis(500);

pub(crate) fn channel(payload: &[u8]) -> io::Result<(UnixStream, UnixStream)> {
    if payload.len() > MAX_REPORT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "daemon state exceeds the handoff limit",
        ));
    }
    UnixStream::pair()
}

pub(crate) fn prepare_in_place(payload: &[u8]) -> io::Result<OwnedFd> {
    if payload.len() > MAX_REPORT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "daemon state exceeds the handoff limit",
        ));
    }
    let length = (payload.len() as u32).to_be_bytes();
    if let Ok((mut sender, receiver)) = UnixStream::pair()
        && sender.set_nonblocking(true).is_ok()
        && write_nonblocking_all(&mut sender, &length)
        && write_nonblocking_all(&mut sender, payload)
    {
        drop(sender);
        return Ok(OwnedFd::from(receiver));
    }

    let raw_fd = sys::memfd::memfd_create("znn-handoff", sys::memfd::MFD_CLOEXEC)?;
    let mut file = sys::fs::file_from_owned(raw_fd)?;
    file.write_all(&length)?;
    file.write_all(payload)?;
    file.rewind()?;
    Ok(OwnedFd::from(file))
}

fn write_nonblocking_all(stream: &mut UnixStream, mut bytes: &[u8]) -> bool {
    while !bytes.is_empty() {
        match stream.write(bytes) {
            Ok(0) => return false,
            Ok(written) => bytes = &bytes[written..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
    true
}

pub(crate) fn send(mut socket: UnixStream, payload: &[u8]) -> io::Result<()> {
    socket.set_nonblocking(true)?;
    let deadline = Instant::now() + TRANSFER_TIMEOUT;
    let length = (payload.len() as u32).to_be_bytes();
    for mut bytes in [length.as_slice(), payload] {
        while !bytes.is_empty() {
            remaining(deadline)?;
            match socket.write(bytes) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                Ok(written) => bytes = &bytes[written..],
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    wait(&socket, PollFlags::POLLOUT, deadline)?;
                }
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

fn read_regular_report(mut file: File) -> io::Result<Vec<u8>> {
    let mut header = [0u8; 4];
    file.read_exact(&mut header)?;
    let length = u32::from_be_bytes(header) as usize;
    if length > MAX_REPORT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "state report exceeds size limit",
        ));
    }
    let mut report = vec![0u8; length];
    file.read_exact(&mut report)?;
    Ok(report)
}

fn receive_from_fd(descriptor: OwnedFd) -> io::Result<Vec<u8>> {
    let probe = File::from(descriptor);
    if probe.metadata().is_ok_and(|meta| meta.is_file()) {
        return read_regular_report(probe);
    }
    let mut stream = UnixStream::from(OwnedFd::from(probe));
    stream.set_nonblocking(true)?;
    read_report(&mut stream, Instant::now() + TRANSFER_TIMEOUT)
}

pub(crate) fn receive() -> io::Result<Option<Vec<u8>>> {
    if env::var_os(ENV).as_deref() != Some("1".as_ref()) {
        return Ok(None);
    }
    let descriptor = unistd::dup(io::stdin())?;
    sys::process::install_as_stdin(OwnedFd::from(File::open("/dev/null")?))?;
    receive_from_fd(descriptor).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_place_handoff_roundtrips_small_and_large_payloads() {
        let small = b"{\"modules\":[]}";
        let fd = prepare_in_place(small).unwrap();
        assert_eq!(receive_from_fd(fd).unwrap(), small);

        let large = vec![b'a'; 512 * 1024];
        let fd_large = prepare_in_place(&large).unwrap();
        assert_eq!(receive_from_fd(fd_large).unwrap(), large);
    }
}

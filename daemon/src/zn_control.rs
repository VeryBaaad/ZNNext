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
 */

use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use nix::sys::socket::{self, AddressFamily, Backlog, SockFlag, SockType, UnixAddr, sockopt};

use crate::log::{logi, logw};
use crate::sys::{Pid, process, signal};

const ZN_STATE_DIR: &str = "/data/adb/zygisksu";
const MAGIC_FILE: &str = "/data/adb/zygisksu/.magic";
const MAGIC_LENGTH: usize = 22;

pub fn start() {
    if crate::zn::should_manage_zn() {
        logi!("znctl compatibility socket left to the original Zygisk Next daemon during takeover");
        return;
    }
    let Some(magic) = ensure_magic() else {
        return;
    };
    let Ok(listener) = bind(&magic) else {
        logw!("znctl compatibility socket is unavailable; another Zygisk Next daemon may own it");
        return;
    };
    thread::Builder::new()
        .name("znn-znctl".to_owned())
        .spawn(move || serve(listener))
        .ok();
}

fn ensure_magic() -> Option<String> {
    let _ = fs::create_dir_all(ZN_STATE_DIR);
    if let Ok(value) = fs::read_to_string(MAGIC_FILE) {
        let value = value.trim().to_owned();
        if valid_magic(&value) {
            return Some(value);
        }
    }
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut value = format!("{:x}{:x}", std::process::id(), seed);
    value.retain(|byte| byte.is_ascii_alphanumeric());
    value.truncate(MAGIC_LENGTH);
    while value.len() < MAGIC_LENGTH {
        value.push('0');
    }
    let temporary = format!("{MAGIC_FILE}.tmp.{}", std::process::id());
    if fs::write(&temporary, &value).is_err() || fs::rename(&temporary, MAGIC_FILE).is_err() {
        let _ = fs::remove_file(temporary);
        return None;
    }
    Some(value)
}

fn valid_magic(value: &str) -> bool {
    value.len() == MAGIC_LENGTH && value.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

fn bind(magic: &str) -> io::Result<UnixListener> {
    let fd = socket::socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC,
        None,
    )?;
    let address = UnixAddr::new_abstract(format!("zn_zygote_{magic}").as_bytes())?;
    socket::bind(fd.as_raw_fd(), &address)?;
    socket::listen(&fd, Backlog::new(8)?)?;
    Ok(UnixListener::from(fd))
}

fn serve(listener: UnixListener) {
    for stream in listener.incoming() {
        match stream {
            Ok(mut stream) => {
                let result = authorize(&stream).and_then(|()| handle(&mut stream));
                let _ = stream.write_all(&[u8::from(result.is_err())]);
            }
            Err(error) => {
                logw!("znctl compatibility socket stopped: {error}");
                break;
            }
        }
    }
}

fn authorize(stream: &UnixStream) -> io::Result<()> {
    let credentials = socket::getsockopt(stream, sockopt::PeerCredentials)?;
    if credentials.uid() != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "znctl peer is not root",
        ));
    }
    Ok(())
}

fn handle(stream: &mut UnixStream) -> io::Result<()> {
    let mut request = [0u8; 4096];
    let length = stream.read(&mut request)?;
    let request = &request[..length];
    let (action, target, service) = parse_request(request)?;
    match action {
        1 => {
            crate::ctl::apply_znmod("enable", &target, service.as_deref())
                .map_err(io::Error::other)?;
        }
        2 => {
            crate::ctl::apply_znmod("disable", &target, service.as_deref())
                .map_err(io::Error::other)?;
        }
        3 => {
            crate::ctl::apply_znmod("reload", &target, service.as_deref())
                .map_err(io::Error::other)?;
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unknown znmod action",
            ));
        }
    }
    request_reload()?;
    Ok(())
}

fn parse_request(request: &[u8]) -> io::Result<(u32, String, Option<String>)> {
    let mut cursor = 0;
    let command = take_u8(request, &mut cursor)?;
    if command != 0x0c {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unknown znctl command",
        ));
    }
    let action = take_u32(request, &mut cursor)?;
    let target = take_string(request, &mut cursor)?;
    let service = take_string(request, &mut cursor)?;
    Ok((action, target, (!service.is_empty()).then_some(service)))
}

fn take_u8(bytes: &[u8], cursor: &mut usize) -> io::Result<u8> {
    let value = *bytes
        .get(*cursor)
        .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
    *cursor += 1;
    Ok(value)
}

fn take_u32(bytes: &[u8], cursor: &mut usize) -> io::Result<u32> {
    let end = cursor.saturating_add(4);
    let slice = bytes
        .get(*cursor..end)
        .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
    *cursor = end;
    Ok(u32::from_le_bytes(slice.try_into().unwrap()))
}

fn take_string(bytes: &[u8], cursor: &mut usize) -> io::Result<String> {
    let length = usize::try_from(take_u32(bytes, cursor)?)
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    let end = cursor.saturating_add(length).saturating_add(1);
    let slice = bytes
        .get(*cursor..end)
        .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
    if slice[length] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unterminated znctl string",
        ));
    }
    *cursor = end;
    String::from_utf8(slice[..length].to_vec())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid znctl string"))
}

fn request_reload() -> io::Result<()> {
    process::kill(
        Pid::try_from(std::process::id()).unwrap_or_default(),
        signal::SIGHUP,
    )
    .map_err(io::Error::other)
}

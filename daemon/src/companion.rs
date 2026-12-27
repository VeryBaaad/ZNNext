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

use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read, Write};
#[cfg(target_os = "android")]
use std::os::android::net::SocketAddrExt;
use std::os::fd::{AsFd, AsRawFd, IntoRawFd, RawFd};
#[cfg(not(target_os = "android"))]
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::Path;
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::socket::{self as nix_socket, AddressFamily, SockFlag, SockType, UnixAddr};

use crate::daemon::Daemon;
use crate::log::{loge, logi, logw};
use crate::plan;
use crate::procfs;
use crate::sys;
use crate::sys::Pid;
use crate::sys::page;
use crate::sys::process::Forked;

const CONNECT: u8 = 1;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const RETRY_INTERVAL: Duration = Duration::from_millis(10);
const PROOF_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_PENDING_DIRECT: usize = 16;
const DIRECT_ACCEPT_BUDGET: usize = 8;
const MAX_PENDING_PER_PID: usize = 2;
const MAX_SPEC_BYTES: usize = 8192;
const STATE_FD_INDEX: u32 = u32::MAX;

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) enum CompanionKind {
    ZygiskNext,
    Zygisk,
}

enum CompanionHandler<'a> {
    ZygiskNext(sys::dlfcn::Companion<'a>),
    Zygisk(sys::dlfcn::ZygiskCompanion<'a>),
}

impl CompanionHandler<'_> {
    fn notify_loaded(&self) {
        if let CompanionHandler::ZygiskNext(companion) = self {
            companion.notify_loaded();
        }
    }

    fn notify_connected(&self, fd: RawFd) {
        match self {
            CompanionHandler::ZygiskNext(companion) => companion.notify_connected(fd),
            CompanionHandler::Zygisk(companion) => companion.notify_connected(fd),
        }
    }
}

struct PendingDirect {
    stream: UnixStream,
    peer_pid: Pid,
    proof: [u8; 16],
    filled: usize,
    deadline: Instant,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CompanionSpec {
    target_pid: Pid,
    target_start_ticks: Option<u64>,
    library: String,
    nonce: u32,
    index: u32,
    token: [u8; 16],
    kind: CompanionKind,
}

impl Daemon {
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_companion(
        &mut self,
        target_pid: Pid,
        is_64: bool,
        library: &str,
        nonce: u32,
        index: u32,
        token: [u8; 16],
        kind: CompanionKind,
    ) {
        let target_start_ticks = procfs::start_time_ticks(target_pid);
        let helper32 = (cfg!(target_pointer_width = "64") && !is_64)
            .then(|| self.module_dir.join("bin").join("znnd32"));
        match sys::process::fork() {
            Ok(Forked::Child) => {
                sys::signal::clear_wake_fd();
                sys::signal::reset_to_default(sys::signal::SIGCHLD);
                sys::signal::reset_to_default(sys::signal::SIGHUP);
                sys::signal::reset_to_default(sys::signal::SIGTERM);
                self.drop_daemon_fds_in_child();
                if let Some(znnd32) = helper32 {
                    let znnd32_file = match self.verified.open_verified_exec("bin/znnd32") {
                        Ok(file) => file,
                        Err(error) => {
                            loge!(
                                "companion: verified 32-bit helper {} is not available ({error}); cannot load {library}",
                                znnd32.display()
                            );
                            sys::process::exit_now(1);
                        }
                    };
                    let spec = CompanionSpec {
                        target_pid,
                        target_start_ticks,
                        library: library.to_owned(),
                        nonce,
                        index,
                        token,
                        kind,
                    };
                    let Ok(payload) = serde_json::to_vec(&spec) else {
                        sys::process::exit_now(1);
                    };
                    if payload.len() > MAX_SPEC_BYTES {
                        loge!("companion: helper spec exceeds {MAX_SPEC_BYTES} bytes");
                        sys::process::exit_now(1);
                    }
                    let error = sys::process::exec_fd_with_stdin(
                        znnd32_file.as_fd(),
                        znnd32.as_os_str(),
                        &[OsStr::new(crate::ctl::COMPANION_HELPER_FLAG)],
                        &payload,
                    );
                    loge!("companion: cannot exec {}: {error}", znnd32.display());
                    sys::process::exit_now(1);
                }
                sys::fs::close_fds_from(3);
                run_helper(
                    target_pid,
                    target_start_ticks,
                    library,
                    nonce,
                    index,
                    token,
                    kind,
                )
            }
            Ok(Forked::Parent(pid)) => {
                logi!("companion for {library} (module {index}) started as pid {pid}");
            }
            Err(error) => loge!("companion for {library}: cannot fork: {error}"),
        }
    }
}

pub fn run_from_stdin() -> ! {
    let mut payload = Vec::new();
    let read_ok = std::io::stdin()
        .take((MAX_SPEC_BYTES + 1) as u64)
        .read_to_end(&mut payload)
        .is_ok();
    sys::process::redirect_stdin_null();
    if !read_ok || payload.len() > MAX_SPEC_BYTES {
        loge!("companion: failed to read helper spec from stdin");
        sys::process::exit_now(1);
    }
    let Ok(spec) = serde_json::from_slice::<CompanionSpec>(&payload) else {
        loge!("companion: invalid helper spec on stdin");
        sys::process::exit_now(1);
    };
    run_helper(
        spec.target_pid,
        spec.target_start_ticks,
        &spec.library,
        spec.nonce,
        spec.index,
        spec.token,
        spec.kind,
    )
}

fn read_process_uid(pid: Pid) -> Option<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|uids| uids.split_whitespace().next())
        .and_then(|uid| uid.parse::<u32>().ok())
}

fn read_process_ppid(pid: Pid) -> Option<Pid> {
    let stat = fs::read(format!("/proc/{pid}/stat")).ok()?;
    let close = stat.iter().rposition(|&b| b == b')')?;
    let after = std::str::from_utf8(stat.get(close + 1..)?).ok()?;
    after.split_whitespace().nth(1)?.parse::<Pid>().ok()
}

fn is_descendant_of(mut pid: Pid, ancestor: Pid) -> bool {
    if pid <= 1 || ancestor <= 1 {
        return false;
    }
    for _ in 0..8 {
        if pid == ancestor {
            return true;
        }
        let Some(ppid) = read_process_ppid(pid) else {
            return false;
        };
        if ppid <= 1 || ppid == pid {
            return false;
        }
        pid = ppid;
    }
    false
}

fn peer_authorized_for_direct(
    peer_pid: Pid,
    peer_uid: u32,
    target_pid: Pid,
    target_uid: Option<u32>,
) -> bool {
    if peer_pid <= 0 {
        return false;
    }
    if peer_pid == target_pid || peer_uid == 0 {
        return true;
    }
    if target_uid.is_some_and(|uid| uid != 0 && peer_uid == uid) {
        return true;
    }
    is_descendant_of(peer_pid, target_pid)
}

fn connect_abstract_nonblocking(name: &str, deadline: Instant) -> io::Result<UnixStream> {
    let flags = SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC;
    let fd = nix_socket::socket(AddressFamily::Unix, SockType::Stream, flags, None)?;
    let addr = UnixAddr::new_abstract(name.as_bytes())?;
    let result = nix_socket::connect(fd.as_raw_fd(), &addr);
    let stream = UnixStream::from(fd);
    match result {
        Ok(()) => {}
        Err(Errno::EINPROGRESS | Errno::EINTR | Errno::EAGAIN) => loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let remaining = (deadline - now).clamp(Duration::from_millis(1), RETRY_INTERVAL);
            let timeout = PollTimeout::try_from(remaining).unwrap_or(PollTimeout::MAX);
            let mut fds = [PollFd::new(stream.as_fd(), PollFlags::POLLOUT)];
            match poll(&mut fds, timeout) {
                Ok(0) | Err(Errno::EINTR) => continue,
                Ok(_) => {
                    if let Some(error) = stream.take_error()? {
                        return Err(error);
                    }
                    break;
                }
                Err(error) => return Err(error.into()),
            }
        },
        Err(error) => return Err(error.into()),
    }
    stream.set_nonblocking(false)?;
    Ok(stream)
}

#[allow(clippy::too_many_arguments)]
fn connect_channel(
    target_pid: Pid,
    target_uid: Option<u32>,
    target_start_ticks: Option<u64>,
    nonce: u32,
    index: u32,
    direct: Option<&UnixListener>,
    pending_direct: &mut Vec<PendingDirect>,
    token: &[u8; 16],
    companion: &CompanionHandler<'_>,
) -> Option<UnixStream> {
    let name = plan::channel_name(nonce, index);
    let deadline = Instant::now() + CONNECT_TIMEOUT;

    loop {
        if !procfs::same_process(target_pid, target_start_ticks) {
            return None;
        }
        let attempt_deadline = (Instant::now() + Duration::from_millis(250)).min(deadline);
        match connect_abstract_nonblocking(&name, attempt_deadline) {
            Ok(stream) => match sys::socket::peer_pid(stream.as_raw_fd()) {
                Ok(peer) if peer == target_pid => return Some(stream),
                Ok(peer) => {
                    loge!(
                        "companion: rejected {name}: peer pid {peer} does not match target pid {target_pid}"
                    );
                    drop(stream);
                }
                Err(error) => {
                    loge!("companion: cannot verify peer credentials on {name}: {error}");
                    drop(stream);
                }
            },
            Err(error) => {
                if Instant::now() >= deadline {
                    loge!("companion: cannot reach {name}: {error}");
                    return None;
                }
                if let Some(listener) = direct {
                    let had_pending = !pending_direct.is_empty();
                    let accepted = accept_direct(listener, pending_direct, target_pid, target_uid);
                    advance_pending_direct(pending_direct, token, companion);
                    if (accepted > 0 || had_pending)
                        && error.kind() == io::ErrorKind::ConnectionRefused
                    {
                        logi!(
                            "companion: direct connection arrived after control channel closed; leaving retry loop"
                        );
                        return None;
                    }
                }
            }
        }
        if Instant::now() >= deadline {
            loge!("companion: timed out waiting for verified target pid {target_pid} on {name}");
            return None;
        }
        if let Some(listener) = direct {
            let mut descriptors = Vec::with_capacity(1 + pending_direct.len());
            if pending_direct.len() < MAX_PENDING_DIRECT {
                descriptors.push(PollFd::new(listener.as_fd(), PollFlags::POLLIN));
            }
            for entry in pending_direct.iter() {
                descriptors.push(PollFd::new(entry.stream.as_fd(), PollFlags::POLLIN));
            }
            let timeout = PollTimeout::try_from(RETRY_INTERVAL).unwrap_or(PollTimeout::MAX);
            if !descriptors.is_empty() && poll(&mut descriptors, timeout).is_ok_and(|n| n > 0) {
                let accepted = accept_direct(listener, pending_direct, target_pid, target_uid);
                advance_pending_direct(pending_direct, token, companion);
                if accepted > 0
                    && connect_abstract_nonblocking(&name, Instant::now() + RETRY_INTERVAL).is_err()
                {
                    return None;
                }
            } else if descriptors.is_empty() {
                std::thread::sleep(RETRY_INTERVAL);
            }
        } else {
            std::thread::sleep(RETRY_INTERVAL);
        }
    }
}

fn bind_direct(nonce: u32, index: u32) -> Option<UnixListener> {
    let name = plan::direct_channel_name(nonce, index);
    let address = SocketAddr::from_abstract_name(name.as_bytes()).ok()?;
    let listener = match UnixListener::bind_addr(&address) {
        Ok(listener) => listener,
        Err(error) => {
            loge!("companion: cannot listen on {name}: {error}");
            return None;
        }
    };
    if let Err(error) = listener.set_nonblocking(true) {
        loge!("companion: cannot make {name} nonblocking: {error}");
        return None;
    }
    Some(listener)
}

fn tokens_equal(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

fn accept_direct(
    listener: &UnixListener,
    pending: &mut Vec<PendingDirect>,
    target_pid: Pid,
    target_uid: Option<u32>,
) -> usize {
    let now = Instant::now();
    pending.retain(|entry| {
        if now >= entry.deadline {
            loge!("companion: a direct connection did not prove itself");
            false
        } else {
            true
        }
    });
    let mut accepted = 0;
    while accepted < DIRECT_ACCEPT_BUDGET && pending.len() < MAX_PENDING_DIRECT {
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                loge!("companion: direct accept failed: {error}");
                break;
            }
        };
        let Ok((peer_pid, peer_uid)) = sys::socket::peer_credentials(stream.as_raw_fd()) else {
            continue;
        };
        if !peer_authorized_for_direct(peer_pid, peer_uid, target_pid, target_uid) {
            logw!(
                "companion: rejected unauthorized direct peer pid {peer_pid} uid {peer_uid} (target pid {target_pid})"
            );
            continue;
        }
        if pending
            .iter()
            .filter(|entry| entry.peer_pid == peer_pid)
            .count()
            >= MAX_PENDING_PER_PID
        {
            logw!("companion: rate-limited pending direct connections from pid {peer_pid}");
            continue;
        }
        if stream.set_nonblocking(true).is_err() {
            continue;
        }
        pending.push(PendingDirect {
            stream,
            peer_pid,
            proof: [0u8; 16],
            filled: 0,
            deadline: Instant::now() + PROOF_TIMEOUT,
        });
        accepted += 1;
    }
    accepted
}

fn advance_pending_direct(
    pending: &mut Vec<PendingDirect>,
    token: &[u8; 16],
    companion: &CompanionHandler<'_>,
) {
    let now = Instant::now();
    let mut remaining = Vec::with_capacity(pending.len());
    for mut entry in pending.drain(..) {
        let mut failed = false;
        while entry.filled < entry.proof.len() {
            match entry.stream.read(&mut entry.proof[entry.filled..]) {
                Ok(0) => {
                    failed = true;
                    break;
                }
                Ok(read) => entry.filled += read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        if entry.filled == entry.proof.len() {
            if !tokens_equal(&entry.proof, token) {
                loge!("companion: rejected a direct connection with a bad proof");
                continue;
            }
            let _ = entry.stream.set_nonblocking(false);
            logi!("companion: serving a direct connection");
            companion.notify_connected(entry.stream.into_raw_fd());
        } else if failed || now >= entry.deadline {
            loge!("companion: a direct connection did not prove itself");
        } else {
            remaining.push(entry);
        }
    }
    *pending = remaining;
}

fn memfd_from_file(path: &str, name: &str) -> Option<RawFd> {
    let contents = page::pad(&procfs::read_file(Path::new(path))?);
    let descriptor = sys::memfd::memfd_create(name, sys::memfd::MFD_CLOEXEC).ok()?;
    if sys::fs::write_all(descriptor, &contents).is_err()
        || sys::fs::lseek_start(descriptor).is_err()
    {
        sys::fs::close(descriptor);
        return None;
    }
    Some(descriptor)
}

fn run_helper(
    target_pid: Pid,
    target_start_ticks: Option<u64>,
    library: &str,
    nonce: u32,
    index: u32,
    token: [u8; 16],
    kind: CompanionKind,
) -> ! {
    sys::process::set_process_name("znn-companion");
    sys::signal::reset_to_default(sys::signal::SIGCHLD);
    sys::signal::reset_to_default(sys::signal::SIGHUP);
    sys::signal::reset_to_default(sys::signal::SIGTERM);

    let memfd_name = if kind == CompanionKind::Zygisk {
        "jit-cache"
    } else {
        "znn-companion"
    };
    let from_memfd = || {
        let descriptor = memfd_from_file(library, memfd_name)?;
        sys::dlfcn::Library::open_from_fd(library, descriptor)
    };
    let module = if page::size() > 4096 {
        from_memfd().or_else(|| sys::dlfcn::Library::open(library))
    } else {
        sys::dlfcn::Library::open(library).or_else(from_memfd)
    };
    let Some(module) = module else {
        loge!(
            "companion: dlopen {library} failed: {}",
            sys::dlfcn::last_error()
        );
        sys::process::exit_now(1);
    };
    let companion = match kind {
        CompanionKind::ZygiskNext => match module.companion() {
            Some(companion) => CompanionHandler::ZygiskNext(companion),
            None => {
                loge!("companion: {library} does not export zn_companion_module");
                sys::process::exit_now(1);
            }
        },
        CompanionKind::Zygisk => match module.zygisk_companion() {
            Some(companion) => CompanionHandler::Zygisk(companion),
            None => {
                loge!("companion: {library} does not export zygisk_companion_entry");
                sys::process::exit_now(1);
            }
        },
    };

    logi!("companion: serving {library}");
    let target_uid = read_process_uid(target_pid);
    let direct = bind_direct(nonce, index);
    companion.notify_loaded();

    let mut pending_direct: Vec<PendingDirect> = Vec::new();
    let mut channel = if kind == CompanionKind::Zygisk {
        None
    } else {
        connect_channel(
            target_pid,
            target_uid,
            target_start_ticks,
            nonce,
            index,
            direct.as_ref(),
            &mut pending_direct,
            &token,
            &companion,
        )
    };
    let nonce_sent = channel
        .as_mut()
        .is_some_and(|stream| stream.write_all(&nonce.to_ne_bytes()).is_ok());
    if !nonce_sent {
        if channel.is_some() {
            loge!("companion: cannot send the channel nonce");
            channel = None;
        }
        if direct.is_none() || !procfs::same_process(target_pid, target_start_ticks) {
            drop(direct);
            sys::process::exit_now(1);
        }
        logw!("companion: control channel unavailable, serving direct connections");
    }

    let mut command = [0u8; 1];
    loop {
        let timeout_ms = if pending_direct.is_empty() {
            1000u16
        } else {
            let now = Instant::now();
            pending_direct
                .iter()
                .map(|entry| entry.deadline.saturating_duration_since(now).as_millis())
                .min()
                .unwrap_or(1000)
                .clamp(1, 1000) as u16
        };

        let (control_ready, direct_ready, pending_ready) = {
            let mut descriptors = Vec::with_capacity(2 + pending_direct.len());
            let channel_idx = channel.as_ref().map(|stream| {
                let idx = descriptors.len();
                descriptors.push(PollFd::new(stream.as_fd(), PollFlags::POLLIN));
                idx
            });
            let direct_idx = direct
                .as_ref()
                .filter(|_| pending_direct.len() < MAX_PENDING_DIRECT)
                .map(|listener| {
                    let idx = descriptors.len();
                    descriptors.push(PollFd::new(listener.as_fd(), PollFlags::POLLIN));
                    idx
                });
            let pending_start = descriptors.len();
            for entry in &pending_direct {
                descriptors.push(PollFd::new(entry.stream.as_fd(), PollFlags::POLLIN));
            }
            match poll(&mut descriptors, timeout_ms) {
                Ok(_) => {}
                Err(nix::errno::Errno::EINTR) => continue,
                Err(error) => {
                    loge!("companion: poll failed: {error}");
                    sys::process::exit_now(1);
                }
            }

            let ready_mask = PollFlags::POLLIN | PollFlags::POLLHUP | PollFlags::POLLERR;
            let control_ready = channel_idx.is_some_and(|idx| {
                descriptors[idx]
                    .revents()
                    .is_some_and(|r| r.intersects(ready_mask))
            });
            let direct_ready = direct_idx.is_some_and(|idx| {
                descriptors[idx]
                    .revents()
                    .is_some_and(|r| r.intersects(ready_mask))
            });
            let pending_ready = descriptors[pending_start..]
                .iter()
                .any(|fd| fd.revents().is_some_and(|r| r.intersects(ready_mask)));
            (control_ready, direct_ready, pending_ready)
        };

        if control_ready {
            match sys::socket::recv_with_fd(channel.as_ref().unwrap().as_raw_fd(), &mut command) {
                Ok((0, descriptor)) => {
                    if let Some(descriptor) = descriptor {
                        sys::fs::close(descriptor);
                    }
                    logi!("companion: the control channel closed, serving direct connections");
                    channel = None;
                }
                Ok((_, descriptor)) => {
                    if command[0] == CONNECT {
                        if let Some(descriptor) = descriptor {
                            companion.notify_connected(descriptor);
                        }
                    } else if let Some(descriptor) = descriptor {
                        sys::fs::close(descriptor);
                    }
                }
                Err(error) => {
                    loge!("companion: control channel read failed: {error}");
                    channel = None;
                }
            }
        }

        if pending_ready || !pending_direct.is_empty() {
            advance_pending_direct(&mut pending_direct, &token, &companion);
        }
        if direct_ready && let Some(listener) = direct.as_ref() {
            accept_direct(listener, &mut pending_direct, target_pid, target_uid);
            if !pending_direct.is_empty() {
                advance_pending_direct(&mut pending_direct, &token, &companion);
            }
        }

        if channel.is_none()
            && (direct.is_none() || !procfs::same_process(target_pid, target_start_ticks))
        {
            break;
        }
    }
    sys::process::exit_now(0)
}

fn run_directory_helper(
    target_pid: Pid,
    target_start_ticks: Option<u64>,
    nonce: u32,
    token: [u8; 16],
    directories: Vec<(u32, String)>,
    state_fd: Option<RawFd>,
) -> ! {
    sys::process::set_process_name("znn-zdird");
    sys::signal::reset_to_default(sys::signal::SIGCHLD);
    sys::signal::reset_to_default(sys::signal::SIGHUP);
    sys::signal::reset_to_default(sys::signal::SIGTERM);

    let name = plan::directory_channel_name(nonce);
    let address = match SocketAddr::from_abstract_name(name.as_bytes()) {
        Ok(address) => address,
        Err(error) => {
            loge!("module dir helper: cannot form address: {error}");
            sys::process::exit_now(1);
        }
    };
    let listener = match UnixListener::bind_addr(&address) {
        Ok(listener) => listener,
        Err(error) => {
            loge!("module dir helper: cannot listen on {name}: {error}");
            sys::process::exit_now(1);
        }
    };
    if let Err(error) = listener.set_nonblocking(true) {
        loge!("module dir helper: cannot make {name} nonblocking: {error}");
        sys::process::exit_now(1);
    }

    let target_uid = read_process_uid(target_pid);
    let mut request = [0u8; 20];
    loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let Ok((peer_pid, peer_uid)) = sys::socket::peer_credentials(stream.as_raw_fd())
                else {
                    continue;
                };
                if !peer_authorized_for_direct(peer_pid, peer_uid, target_pid, target_uid) {
                    continue;
                }
                if stream
                    .set_read_timeout(Some(Duration::from_millis(500)))
                    .is_err()
                {
                    continue;
                }
                if stream.read_exact(&mut request).is_err() {
                    continue;
                }
                let proof: [u8; 16] = request[..16].try_into().unwrap();
                if !tokens_equal(&proof, &token) {
                    continue;
                }
                let index = u32::from_ne_bytes(request[16..20].try_into().unwrap());
                if index == STATE_FD_INDEX
                    && let Some(state_fd) = state_fd
                {
                    let payload = [0u8];
                    if let Err(error) =
                        sys::socket::send_with_fd(stream.as_raw_fd(), &payload, state_fd)
                    {
                        loge!("module dir helper: cannot send deny state: {error}");
                    }
                    continue;
                }
                let Some(directory) = directories
                    .iter()
                    .find(|(module, _)| *module == index)
                    .map(|(_, path)| path.clone())
                else {
                    continue;
                };
                let Ok(file) = fs::File::open(&directory) else {
                    continue;
                };
                let payload = [0u8];
                if let Err(error) =
                    sys::socket::send_with_fd(stream.as_raw_fd(), &payload, file.as_raw_fd())
                {
                    loge!("module dir helper: cannot send {directory}: {error}");
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if !procfs::same_process(target_pid, target_start_ticks) {
                    sys::process::exit_now(0);
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                loge!("module dir helper: accept failed: {error}");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

impl Daemon {
    pub fn spawn_zygisk_directory_helper(
        &mut self,
        target_pid: Pid,
        nonce: u32,
        token: [u8; 16],
        directories: Vec<(u32, String)>,
        state_fd: Option<RawFd>,
    ) {
        if directories.is_empty() && state_fd.is_none() {
            return;
        }
        let target_start_ticks = procfs::start_time_ticks(target_pid);
        match sys::process::fork() {
            Ok(Forked::Child) => {
                sys::signal::clear_wake_fd();
                sys::signal::reset_to_default(sys::signal::SIGCHLD);
                sys::signal::reset_to_default(sys::signal::SIGHUP);
                sys::signal::reset_to_default(sys::signal::SIGTERM);
                self.drop_daemon_fds_in_child();
                sys::fs::close_fds_from_except(3, state_fd);
                run_directory_helper(
                    target_pid,
                    target_start_ticks,
                    nonce,
                    token,
                    directories,
                    state_fd,
                )
            }
            Ok(Forked::Parent(pid)) => {
                logi!("Zygisk module directory helper started as pid {pid}");
            }
            Err(error) => loge!("Zygisk module directory helper: cannot fork: {error}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_authorization_allows_target_root_and_rejects_unrelated_app() {
        let self_pid = std::process::id() as Pid;
        assert!(peer_authorized_for_direct(
            self_pid,
            10123,
            self_pid,
            Some(1000)
        ));
        assert!(peer_authorized_for_direct(99999, 0, self_pid, Some(1000)));
        assert!(peer_authorized_for_direct(
            99999,
            1000,
            self_pid,
            Some(1000)
        ));
        assert!(!peer_authorized_for_direct(
            99999,
            10123,
            self_pid,
            Some(1000)
        ));
        assert!(!peer_authorized_for_direct(0, 0, self_pid, Some(0)));
    }
}

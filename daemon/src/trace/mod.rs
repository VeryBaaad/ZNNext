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
 * Copyright (C) 2026 Rouyashiki Developers
 * Copyright (C) 2026 VeryBaaad <verybaaad@outlook.com>
 */

mod entry;
mod inject;
mod isolate;

use std::fs;
use std::path::Path;

use crate::arch::{Arch, Regs};
use crate::daemon::{Daemon, Tracking};
use crate::elf;
use crate::log::{loge, logi, logw};
use crate::maps;
use crate::plan::PlanModule;
use crate::procfs;
use crate::ptrace_ops::read_registers;
use crate::sys::Pid;
use crate::sys::ptrace;
use crate::sys::signal;
use crate::sys::wait::Status;
use crate::targets;

pub(crate) use entry::{entry_point, release_tracee, set_entry_breakpoint};
pub(crate) use inject::resolve_syscall;

pub(super) const INSTRUCTION_CAPACITY: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Traced,
    Entry,
    Late,
    File,
    Namespace,
    Rewind,
    Dlopen,
    CreateNamespace,
    Dlsym,
    Init,
    Dlerror,
    Cleanup,
    IsolateEntry,
    IsolateSyscall,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NamespaceSource {
    Default,
    ExportedSystem,
    SharedClone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FilePurpose {
    Loader,
    Zygisk,
    Plugin,
    Module,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FileStage {
    Memfd,
    ErrnoRead,
    AshmemCreate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PluginSlot {
    InlinePrimary,
    InlineFallback,
    PltPrimary,
    PltFallback,
}

#[derive(Debug, Clone)]
pub(super) struct StagedPlugin {
    pub(super) slot: PluginSlot,
    pub(super) soname: String,
    pub(super) content: Vec<u8>,
}

#[derive(Debug, Clone)]
pub(super) struct PlanEngines {
    pub(super) inline_engine: String,
    pub(super) inline_fallback_engine: String,
    pub(super) inline_fd: i32,
    pub(super) inline_fallback_fd: i32,
    pub(super) plt_engine: String,
    pub(super) plt_fallback_engine: String,
    pub(super) plt_fd: i32,
    pub(super) plt_fallback_fd: i32,
    pub(super) debugdata: String,
    pub(super) linker: String,
    pub(super) allow_inline_chain: bool,
    pub(super) anonymous_memory: bool,
}

impl Default for PlanEngines {
    fn default() -> Self {
        Self {
            inline_engine: String::new(),
            inline_fallback_engine: String::new(),
            inline_fd: -1,
            inline_fallback_fd: -1,
            plt_engine: String::new(),
            plt_fallback_engine: String::new(),
            plt_fd: -1,
            plt_fallback_fd: -1,
            debugdata: String::new(),
            linker: "dynamic".to_owned(),
            allow_inline_chain: false,
            anonymous_memory: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Tracee {
    pub state: State,
    pub arch: Arch,
    pub entry: usize,
    pub thumb: bool,
    pub(super) original_instruction: [u8; INSTRUCTION_CAPACITY],
    pub(super) breakpoint_size: usize,
    pub(super) saved: Regs,
    pub loader: String,
    pub(super) loader_fd: i32,
    pub(super) loader_handle: usize,
    pub(super) zygisk_fd: i32,
    pub(super) loader_namespace: usize,
    pub(super) namespace_source: NamespaceSource,
    pub(super) content: Vec<u8>,
    pub exe: String,
    pub deadline_ms: u64,
    pub resume_signal: Option<i32>,
    pub(super) syscall_address: usize,
    pub(super) remote_fds: Vec<i32>,
    pub(super) init_function: usize,
    pub(super) plugins: Vec<StagedPlugin>,
    pub(super) plugin_index: usize,
    pub(super) plan_engines: PlanEngines,
    pub(super) modules: Vec<PlanModule>,
    pub(super) module_index: usize,
    pub(super) nonce: u32,
    pub(super) file_purpose: FilePurpose,
    pub(super) file_stage: FileStage,
    pub(super) file_fd: i32,
    pub(super) file_size: usize,
    pub(super) file_name: Vec<u8>,
    pub(super) module_content: Vec<u8>,
}

impl Tracee {
    pub fn new(state: State, arch: Arch) -> Self {
        Self {
            state,
            arch,
            entry: 0,
            thumb: false,
            original_instruction: [0; INSTRUCTION_CAPACITY],
            breakpoint_size: 0,
            saved: Regs::new(arch),
            loader: String::new(),
            loader_fd: -1,
            loader_handle: 0,
            zygisk_fd: -1,
            loader_namespace: 0,
            namespace_source: NamespaceSource::Default,
            content: Vec::new(),
            exe: String::new(),
            deadline_ms: 0,
            resume_signal: None,
            syscall_address: 0,
            remote_fds: Vec::new(),
            init_function: 0,
            plugins: Vec::new(),
            plugin_index: 0,
            plan_engines: PlanEngines::default(),
            modules: Vec::new(),
            module_index: 0,
            nonce: 0,
            file_purpose: FilePurpose::Loader,
            file_stage: FileStage::Memfd,
            file_fd: -1,
            file_size: 0,
            file_name: Vec::new(),
            module_content: Vec::new(),
        }
    }

    pub(super) fn return_address(&self) -> usize {
        if self.arch == Arch::Arm32 && self.thumb {
            self.entry | 1
        } else {
            self.entry
        }
    }
}

pub(super) enum Progress {
    Tracing,
    Finished,
}

fn is_secondary_thread(pid: Pid) -> bool {
    procfs::tgid_of(pid).is_some_and(|tgid| tgid != pid)
}

fn is_group_stop(signal_number: i32) -> bool {
    matches!(
        signal_number,
        signal::SIGSTOP | signal::SIGTSTP | signal::SIGTTIN | signal::SIGTTOU
    )
}

fn forward_signal_for_detach(crash_signal: i32, event: i32) -> Option<i32> {
    if event != 0 {
        None
    } else if crash_signal == signal::SIGTRAP {
        Some(signal::SIGTRAP)
    } else {
        Some(crash_signal)
    }
}

impl Daemon {
    pub fn handle_event(&mut self, pid: Pid, status: Status) {
        if status.is_exited() || status.is_signaled() {
            self.tracees.remove(&pid);
            self.pending_fork_children.remove(&pid);
            self.detach_traced_siblings(pid);
            return;
        }
        if !status.is_stopped() {
            return;
        }

        let crash_signal = status.stop_signal();
        let event = status.trap_event();
        let in_traced_state = self
            .tracees
            .get(&pid)
            .is_some_and(|tracee| tracee.state == State::Traced);
        let tracked = self.tracees.contains_key(&pid);

        if (self.mode != Tracking::Ptrace || self.shutting_down) && (in_traced_state || !tracked) {
            self.tracees.remove(&pid);
            self.pending_fork_children.remove(&pid);
            self.record_detached_child(pid);
            ptrace::detach(pid, forward_signal_for_detach(crash_signal, event));
            return;
        }

        if event == ptrace::EVENT_STOP {
            let secondary_thread = is_secondary_thread(pid);
            if secondary_thread && (in_traced_state || !tracked) {
                self.tracees.remove(&pid);
                self.pending_fork_children.remove(&pid);
                self.record_detached_child(pid);
                ptrace::detach(pid, None);
                return;
            }
            if !tracked {
                self.tracees
                    .insert(pid, Tracee::new(State::Traced, Arch::Unknown));
                self.pending_fork_children.insert(pid, procfs::now_ms());
            }
            match ptrace::getsiginfo(pid) {
                Ok(info) if is_group_stop(info.si_signo) => {
                    if let Err(error) = ptrace::listen(pid) {
                        logw!("pid {pid}: cannot park the group stop: {error}");
                        ptrace::cont(pid, None);
                    }
                }
                _ => ptrace::cont(pid, None),
            }
            return;
        }

        if !tracked && is_secondary_thread(pid) {
            self.pending_fork_children.remove(&pid);
            self.record_detached_child(pid);
            ptrace::detach(pid, forward_signal_for_detach(crash_signal, event));
            return;
        }

        if crash_signal == signal::SIGTRAP {
            match event {
                ptrace::EVENT_FORK | ptrace::EVENT_VFORK | ptrace::EVENT_CLONE => {
                    if let Ok(child) = ptrace::event_message(pid)
                        && child != 0
                    {
                        self.attach_child(child as Pid, event == ptrace::EVENT_CLONE);
                    }
                    ptrace::cont(pid, None);
                }
                ptrace::EVENT_EXEC => self.handle_exec(pid),
                ptrace::EVENT_EXIT => {
                    if self.tracees.remove(&pid).is_none() {
                        self.pending_fork_children.insert(pid, procfs::now_ms());
                    }
                    self.detach_traced_siblings(pid);
                    ptrace::cont(pid, None);
                }
                _ => {
                    if in_traced_state {
                        ptrace::cont(pid, Some(signal::SIGTRAP));
                    } else if tracked {
                        self.handle_trap(pid);
                    } else {
                        self.record_detached_child(pid);
                        ptrace::detach(pid, Some(signal::SIGTRAP));
                    }
                }
            }
            return;
        }

        if !tracked {
            self.record_detached_child(pid);
            ptrace::detach(pid, Some(crash_signal));
            return;
        }

        if is_group_stop(crash_signal) {
            ptrace::cont(pid, Some(crash_signal));
            return;
        }

        if crash_signal == signal::SIGCHLD {
            ptrace::cont(pid, Some(signal::SIGCHLD));
            return;
        }

        self.report_fault(pid, crash_signal);
        ptrace::cont(pid, Some(crash_signal));
    }

    fn record_detached_child(&mut self, pid: Pid) {
        const MAX_RECENTLY_DETACHED: usize = 1024;
        const RECENTLY_DETACHED_TTL_MS: u64 = 10_000;
        let now = procfs::now_ms();
        if self.recently_detached_children.len() >= MAX_RECENTLY_DETACHED {
            self.recently_detached_children
                .retain(|_, seen_at| now.saturating_sub(*seen_at) < RECENTLY_DETACHED_TTL_MS);
            if self.recently_detached_children.len() >= MAX_RECENTLY_DETACHED {
                self.recently_detached_children.clear();
            }
        }
        self.recently_detached_children.insert(pid, now);
    }

    pub fn attach_child(&mut self, child: Pid, from_clone: bool) {
        if self.shutting_down || self.mode != Tracking::Ptrace {
            self.pending_fork_children.remove(&child);
            self.record_detached_child(child);
            if self
                .tracees
                .get(&child)
                .is_some_and(|tracee| tracee.state == State::Traced)
            {
                self.tracees.remove(&child);
                let _ = crate::mode::detach_traced_tid(child);
            }
            return;
        }
        if from_clone && is_secondary_thread(child) {
            self.pending_fork_children.remove(&child);
            self.record_detached_child(child);
            if self
                .tracees
                .get(&child)
                .is_some_and(|tracee| tracee.state == State::Traced)
            {
                self.tracees.remove(&child);
                let _ = crate::mode::detach_traced_tid(child);
            }
            return;
        }
        if self.recently_detached_children.remove(&child).is_some() {
            return;
        }
        if self.pending_fork_children.remove(&child).is_some() {
            return;
        }
        if !procfs::is_alive(child) {
            return;
        }
        self.tracees
            .entry(child)
            .or_insert_with(|| Tracee::new(State::Traced, Arch::Unknown));
    }

    fn handle_exec(&mut self, pid: Pid) {
        if self.shutting_down {
            self.tracees.remove(&pid);
            ptrace::detach(pid, None);
            self.detach_traced_siblings(pid);
            return;
        }
        let mut tracee = self.tracees.remove(&pid).unwrap_or_else(|| {
            self.pending_fork_children.insert(pid, procfs::now_ms());
            Tracee::new(State::Traced, Arch::Unknown)
        });
        tracee.exe = procfs::read_exe_path(pid);
        let armed = self.arm_entry_breakpoint(pid, &mut tracee)
            || self.arm_zygote_next_isolation(pid, &mut tracee);
        if armed {
            self.tracees.insert(pid, tracee);
            ptrace::cont(pid, None);
        } else {
            ptrace::detach(pid, None);
            self.detach_traced_siblings(pid);
        }
    }

    fn arm_entry_breakpoint(&mut self, pid: Pid, tracee: &mut Tracee) -> bool {
        tracee.exe = procfs::read_exe_path(pid);
        if tracee.exe.is_empty() {
            return false;
        }
        if !targets::matches_process(&self.targets, &tracee.exe, pid) {
            return false;
        }
        if procfs::is_binfmt_translator(&tracee.exe) {
            logi!(
                "skipping {} (pid {pid}): native bridge binfmt_misc translator runner",
                tracee.exe
            );
            return false;
        }

        if let Ok(context) = fs::read_to_string(format!("/proc/{pid}/attr/current")) {
            let context = context.trim_end_matches(['\0', '\n', '\r']);
            logi!("SELinux context of {} (pid {pid}): {context}", tracee.exe);
        }

        let Some(header) = elf::header_of_file(Path::new(&format!("/proc/{pid}/exe"))) else {
            return false;
        };
        tracee.arch = elf::arch_of(&header);
        if tracee.arch == Arch::Unknown {
            logw!(
                "skipping {} (pid {pid}): unsupported machine {}",
                tracee.exe,
                header.machine
            );
            return false;
        }
        if !tracee.arch.compatible_with_host() {
            logw!(
                "skipping {} (pid {pid}): target architecture {:?} is incompatible with host ISA (native bridge / binfmt_misc)",
                tracee.exe,
                tracee.arch
            );
            return false;
        }
        let has_zn_library = targets::has_library_for(&self.modules, &tracee.exe, tracee.arch);
        if !has_zn_library && !self.builtin_zygisk_applies(pid, &tracee.exe, tracee.arch) {
            if !targets::has_any_resolved_library(&self.modules, &tracee.exe) {
                logw!(
                    "skipping {} (pid {pid}): declared module library is missing or unreadable",
                    tracee.exe
                );
                self.record_failure(pid, &tracee.exe, Arch::Unknown, "missing module library");
            }
            return false;
        }

        let base = maps::parse_for_pid(pid)
            .into_iter()
            .find(|entry| {
                entry.offset == 0 && procfs::map_path_equals_exe(&entry.path, &tracee.exe)
            })
            .map_or(0, |entry| entry.start);
        if base == 0 && header.is_position_independent() {
            loge!(
                "{} (pid {pid}) has no load base in maps; skipping",
                tracee.exe
            );
            self.record_failure(pid, &tracee.exe, tracee.arch, "no load base in maps");
            return false;
        }
        let (entry, thumb) = entry_point(tracee.arch, &header, base);
        if entry == 0 {
            return false;
        }

        tracee.entry = entry;
        tracee.thumb = thumb;
        tracee.loader = loader_path(self, header.is_64);
        tracee.state = State::Entry;
        tracee.deadline_ms = 0;
        if !set_entry_breakpoint(pid, tracee, thumb) {
            return false;
        }

        logi!(
            "injecting {} into {} (pid {pid}) at entry {entry:#x} ({})",
            tracee.loader,
            tracee.exe,
            if header.is_64 { "64-bit" } else { "32-bit" }
        );
        true
    }

    fn handle_trap(&mut self, pid: Pid) {
        let Some(mut tracee) = self.tracees.remove(&pid) else {
            return;
        };
        if tracee.state != State::Traced {
            match read_registers(pid, tracee.arch) {
                Ok(regs) if !entry::pc_at_breakpoint(&tracee, &regs) => {
                    logw!(
                        "pid {pid}: unexpected SIGTRAP at pc={:#x} (expected breakpoint {:#x}) in state {:?}; forwarding signal",
                        regs.pc(),
                        tracee.entry,
                        tracee.state
                    );
                    self.tracees.insert(pid, tracee);
                    ptrace::cont(pid, Some(signal::SIGTRAP));
                    return;
                }
                Ok(_) => {}
                Err(error) => {
                    loge!("pid {pid}: failed to read regs on SIGTRAP: {error}");
                    if let Progress::Tracing =
                        self.abort(pid, &mut tracee, "failed to read regs on SIGTRAP")
                    {
                        self.tracees.insert(pid, tracee);
                    }
                    return;
                }
            }
        }
        if let Progress::Tracing = self.step(pid, &mut tracee) {
            self.tracees.insert(pid, tracee);
        }
    }

    pub(crate) fn begin_late_injection(&mut self, pid: Pid, tracee: &mut Tracee) -> bool {
        let mut owned = tracee.clone();
        owned.state = State::Late;
        match self.step(pid, &mut owned) {
            Progress::Tracing => {
                self.tracees.insert(pid, owned);
                true
            }
            Progress::Finished => false,
        }
    }

    fn step(&mut self, pid: Pid, tracee: &mut Tracee) -> Progress {
        match tracee.state {
            State::Entry => self.trap_at_entry(pid, tracee),
            State::Late => self.trap_at_late(pid, tracee),
            State::File => self.trap_file(pid, tracee),
            State::Namespace => self.trap_after_namespace(pid, tracee),
            State::Rewind => self.trap_after_rewind(pid, tracee),
            State::Dlopen => self.trap_after_dlopen(pid, tracee),
            State::CreateNamespace => self.trap_after_created_namespace(pid, tracee),
            State::Dlsym => self.trap_after_dlsym(pid, tracee),
            State::Dlerror => self.trap_after_dlerror(pid, tracee),
            State::Cleanup => self.trap_cleanup(pid, tracee),
            State::IsolateEntry => self.trap_at_isolate_entry(pid, tracee),
            State::IsolateSyscall => self.trap_after_isolate_syscall(pid, tracee),
            State::Init => {
                logi!("loader initialized in pid {pid}");
                self.mark_done(pid, &tracee.exe, true);
                self.record_success(pid, &tracee.exe, tracee.arch);
                release_tracee(pid, tracee);
                ptrace::detach(pid, tracee.resume_signal);
                self.detach_traced_siblings(pid);
                Progress::Finished
            }
            State::Traced => {
                ptrace::cont(pid, None);
                Progress::Tracing
            }
        }
    }

    fn report_fault(&mut self, pid: Pid, crash_signal: i32) {
        const FATAL: [i32; 6] = [
            signal::SIGSEGV,
            signal::SIGBUS,
            signal::SIGABRT,
            signal::SIGILL,
            signal::SIGFPE,
            signal::SIGSYS,
        ];
        if !FATAL.contains(&crash_signal) {
            return;
        }
        let Some((arch, exe, mid_injection)) = self.tracees.get(&pid).map(|tracee| {
            (
                tracee.arch,
                tracee.exe.clone(),
                tracee.state != State::Traced,
            )
        }) else {
            return;
        };
        if let Ok(regs) = read_registers(pid, arch) {
            let pc = regs.pc();
            let sp = regs.sp();
            let link = regs.link().unwrap_or(0);
            let location = maps::parse_for_pid(pid)
                .into_iter()
                .find(|entry| entry.contains(pc))
                .map_or_else(
                    || "(unmapped)".to_owned(),
                    |entry| format!("{}+0x{:x}", entry.path, pc - entry.start),
                );
            loge!(
                "fatal signal {crash_signal} in pid {pid} at pc={pc:#x} lr={link:#x} sp={sp:#x} in {location}"
            );
        } else {
            loge!("fatal signal {crash_signal} in pid {pid}");
        }
        if mid_injection && !exe.is_empty() {
            self.record_failure(
                pid,
                &exe,
                arch,
                &format!("fatal signal {crash_signal} during injection"),
            );
        }
    }
}

fn loader_path(daemon: &Daemon, is_64: bool) -> String {
    let path = if is_64 {
        &daemon.loader64
    } else {
        &daemon.loader32
    };
    path.to_string_lossy().into_owned()
}

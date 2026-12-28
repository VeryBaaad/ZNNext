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

use std::path::Path;

use crate::arch::Regs;
use crate::config;
use crate::daemon::Daemon;
use crate::elf;
use crate::log::{loge, logi, logw};
use crate::maps;
use crate::plan::{self, Plan, PlanModule};
use crate::procfs;
use crate::ptrace_ops::{
    read_c_string, read_memory, read_registers, setup_call, setup_namespace_call, write_memory,
    write_registers,
};
use crate::sys;
use crate::sys::Pid;
use crate::sys::page;
use crate::sys::ptrace;
use crate::targets;

use super::{
    FilePurpose, FileStage, NamespaceSource, PlanEngines, PluginSlot, Progress, StagedPlugin,
    State, Tracee, release_tracee,
};

const STACK_MASK: usize = !0xF;
const STACK_SCRATCH: usize = 0x90;
const ANDROID_DLEXT_USE_LIBRARY_FD: u64 = 0x10;
const ANDROID_DLEXT_FORCE_LOAD: u64 = 0x40;
const ANDROID_DLEXT_USE_NAMESPACE: u64 = 0x200;
const RTLD_NOW: usize = 2;

fn android_sdk_level(_pid: Pid) -> i32 {
    crate::sys::prop::system_property("ro.build.version.sdk")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

impl Daemon {
    pub(super) fn start_file(
        &mut self,
        pid: Pid,
        tracee: &mut Tracee,
        purpose: FilePurpose,
        regs: Regs,
    ) -> bool {
        if purpose == FilePurpose::Loader && tracee.content.is_empty() {
            match self.verified.loader_content(tracee.arch.is_64()) {
                Ok(content) => tracee.content = content,
                Err(error) => {
                    loge!("cannot read the loader: {error}");
                    return false;
                }
            }
        }
        if purpose == FilePurpose::Zygisk && tracee.content.is_empty() {
            match self.verified.zygisk_content(tracee.arch.is_64()) {
                Ok(content) => tracee.content = content,
                Err(error) => {
                    loge!("cannot read the built-in Zygisk host: {error}");
                    return false;
                }
            }
        }

        tracee.file_purpose = purpose;
        tracee.file_fd = -1;
        let name = match purpose {
            FilePurpose::Loader => "znn-loader".to_owned(),
            FilePurpose::Zygisk => "znn-host".to_owned(),
            FilePurpose::Plugin => tracee.plugins[tracee.plugin_index].soname.clone(),
            FilePurpose::Module => {
                if tracee.modules[tracee.module_index].zygisk {
                    "jit-cache".to_owned()
                } else {
                    format!("znn-module-{}", tracee.module_index)
                }
            }
        };
        tracee.file_name = name.into_bytes();
        tracee.file_name.push(0);
        tracee.file_size = match purpose {
            FilePurpose::Loader | FilePurpose::Zygisk => page::round_up(tracee.content.len()),
            FilePurpose::Plugin | FilePurpose::Module => {
                page::round_up(tracee.module_content.len())
            }
        };

        self.start_memfd(pid, tracee, regs)
    }

    fn start_memfd(&self, pid: Pid, tracee: &mut Tracee, mut regs: Regs) -> bool {
        if tracee.syscall_address == 0 {
            let Some(syscall_address) = resolve_syscall(pid) else {
                loge!("failed to resolve syscall for pid {pid}");
                return false;
            };
            tracee.syscall_address = syscall_address;
        }
        let syscall_address = tracee.syscall_address;
        tracee.file_stage = FileStage::Memfd;
        let Some(name_address) = push_bytes(pid, &mut regs, &tracee.file_name) else {
            loge!("failed to write the memfd name below the stack for pid {pid}");
            return false;
        };
        let arguments = [
            tracee.arch.memfd_create_number() as usize,
            name_address,
            sys::memfd::MFD_CLOEXEC as usize,
        ];
        self.arm_call(pid, tracee, &mut regs, syscall_address, &arguments)
    }

    fn arm_call(
        &self,
        pid: Pid,
        tracee: &mut Tracee,
        regs: &mut Regs,
        function: usize,
        arguments: &[usize],
    ) -> bool {
        if !setup_call(pid, regs, function, tracee.return_address(), arguments) {
            return false;
        }
        tracee.state = State::File;
        write_registers(pid, regs)
    }

    pub(super) fn trap_file(&mut self, pid: Pid, tracee: &mut Tracee) -> Progress {
        let Ok(regs) = read_registers(pid, tracee.arch) else {
            return self.abort(
                pid,
                tracee,
                "failed to get regs after anonymous file creation",
            );
        };

        if tracee.file_stage == FileStage::ErrnoRead {
            return self.trap_memfd_errno(pid, tracee, regs);
        }
        let result = regs.signed_return_value();
        if tracee.file_stage == FileStage::AshmemCreate {
            if result < 0 {
                return self.give_up(pid, tracee, "ashmem creation failed");
            }
            let fd = result as i32;
            tracee.file_fd = fd;
            tracee.remote_fds.push(fd);
            return self.file_ready(pid, tracee, regs);
        }
        if result < 0 {
            if tracee.file_stage == FileStage::Memfd {
                if is_raw_memfd_unsupported(result) && self.start_ashmem(pid, tracee, regs) {
                    ptrace::cont(pid, None);
                    return Progress::Tracing;
                }
                if result == -1 && self.start_memfd_errno_read(pid, tracee, regs) {
                    ptrace::cont(pid, None);
                    return Progress::Tracing;
                }
            }
            let purpose = match tracee.file_purpose {
                FilePurpose::Loader => "the loader",
                FilePurpose::Zygisk => "the built-in Zygisk host",
                FilePurpose::Plugin => "a hook plugin library",
                FilePurpose::Module => "a module library",
            };
            let reason = format!("memfd_create failed while preparing {purpose}");
            loge!("pid {pid}: {reason} (return value {result})");
            return self.give_up(pid, tracee, &reason);
        }

        let fd = result as i32;
        tracee.file_fd = fd;
        tracee.remote_fds.push(fd);
        self.file_ready(pid, tracee, regs)
    }

    fn start_memfd_errno_read(&self, pid: Pid, tracee: &mut Tracee, mut regs: Regs) -> bool {
        let Some(errno_function) = resolve_errno(pid) else {
            return false;
        };
        tracee.file_stage = FileStage::ErrnoRead;
        self.arm_call(pid, tracee, &mut regs, errno_function, &[])
    }

    fn trap_memfd_errno(&mut self, pid: Pid, tracee: &mut Tracee, regs: Regs) -> Progress {
        let errno_address = regs.return_value();
        let mut errno_bytes = [0u8; std::mem::size_of::<libc::c_int>()];
        if errno_address == 0 || !read_memory(pid, errno_address, &mut errno_bytes) {
            return self.give_up(pid, tracee, "cannot read memfd_create errno");
        }
        let errno = i32::from_ne_bytes(errno_bytes);
        if is_memfd_unsupported_errno(errno) && self.start_ashmem(pid, tracee, regs) {
            ptrace::cont(pid, None);
            return Progress::Tracing;
        }
        self.give_up(pid, tracee, "memfd_create failed")
    }

    fn start_ashmem(&self, pid: Pid, tracee: &mut Tracee, mut regs: Regs) -> bool {
        let Some(ashmem_create_region) = resolve_ashmem_create_region(pid) else {
            return false;
        };
        let Some(name_address) = push_bytes(pid, &mut regs, &tracee.file_name) else {
            return false;
        };
        let arguments = [name_address, tracee.file_size];
        tracee.file_stage = FileStage::AshmemCreate;
        self.arm_call(pid, tracee, &mut regs, ashmem_create_region, &arguments)
    }

    fn file_ready(&mut self, pid: Pid, tracee: &mut Tracee, regs: Regs) -> Progress {
        let fd = tracee.file_fd;

        match tracee.file_purpose {
            FilePurpose::Loader => {
                let content = page::pad(&tracee.content);
                if !procfs::write_to_target_fd(pid, fd, &content) {
                    return self.abort(pid, tracee, "cannot fill the loader image");
                }
                tracee.loader_fd = fd;
                tracee.loader_namespace = 0;
                tracee.namespace_source = NamespaceSource::Default;
                if tracee.exe.starts_with("/apex/")
                    && let Some(get_ns_address) = resolve_get_exported_namespace(pid)
                {
                    return self.start_resolve_namespace(pid, tracee, regs, get_ns_address);
                }
                self.start_dlopen(pid, tracee, regs, fd)
            }
            FilePurpose::Zygisk => {
                let content = page::pad(&tracee.content);
                if !procfs::write_to_target_fd(pid, fd, &content) {
                    return self.abort(pid, tracee, "cannot fill the built-in Zygisk host image");
                }
                tracee.zygisk_fd = fd;
                self.finish_injection(pid, tracee)
            }
            FilePurpose::Plugin => {
                let content = page::pad(&tracee.module_content);
                if !procfs::write_to_target_fd(pid, fd, &content) {
                    return self.abort(pid, tracee, "cannot fill a hook plugin library");
                }
                let plugin = &tracee.plugins[tracee.plugin_index];
                logi!(
                    "pid {pid}: {} handed over as fd {fd} ({} bytes, padded to {} pages)",
                    plugin.soname,
                    tracee.module_content.len(),
                    content.len() / page::size() as usize
                );
                match plugin.slot {
                    PluginSlot::InlinePrimary => tracee.plan_engines.inline_fd = fd,
                    PluginSlot::InlineFallback => tracee.plan_engines.inline_fallback_fd = fd,
                    PluginSlot::PltPrimary => tracee.plan_engines.plt_fd = fd,
                    PluginSlot::PltFallback => tracee.plan_engines.plt_fallback_fd = fd,
                }
                tracee.plugin_index += 1;
                self.pump_plugins(pid, tracee)
            }
            FilePurpose::Module => {
                let content = page::pad(&tracee.module_content);
                if !procfs::write_to_target_fd(pid, fd, &content) {
                    return self.abort(pid, tracee, "cannot fill a module library");
                }
                let module = tracee.module_index;
                logi!(
                    "pid {pid}: {} handed over as fd {fd} ({} bytes, padded to {} pages)",
                    tracee.modules[module].path,
                    tracee.module_content.len(),
                    content.len() / page::size() as usize
                );
                tracee.modules[module].fd = fd;
                tracee.module_index += 1;
                self.pump_modules(pid, tracee)
            }
        }
    }

    fn start_resolve_namespace(
        &mut self,
        pid: Pid,
        tracee: &mut Tracee,
        mut regs: Regs,
        get_ns_address: usize,
    ) -> Progress {
        let Some(name_address) = push_bytes(pid, &mut regs, b"system\0") else {
            logw!(
                "pid {pid}: cannot write namespace name; loading {} in default namespace",
                tracee.loader
            );
            return self.start_dlopen(pid, tracee, regs, tracee.loader_fd);
        };
        if !setup_call(
            pid,
            &mut regs,
            get_ns_address,
            tracee.return_address(),
            &[name_address],
        ) || !write_registers(pid, &regs)
        {
            logw!(
                "pid {pid}: cannot resolve exported system namespace; loading {} in default namespace",
                tracee.loader
            );
            return self.start_dlopen(pid, tracee, regs, tracee.loader_fd);
        }
        tracee.state = State::Namespace;
        ptrace::cont(pid, None);
        Progress::Tracing
    }

    pub(super) fn trap_after_namespace(&mut self, pid: Pid, tracee: &mut Tracee) -> Progress {
        let regs = match read_registers(pid, tracee.arch) {
            Ok(regs) => regs,
            Err(_) => {
                release_tracee(pid, tracee);
                ptrace::detach(pid, tracee.resume_signal);
                self.detach_traced_siblings(pid);
                return Progress::Finished;
            }
        };
        let ns = regs.return_value();
        tracee.loader_namespace = ns;
        tracee.namespace_source = if ns == 0 {
            NamespaceSource::Default
        } else {
            NamespaceSource::ExportedSystem
        };
        if ns != 0 {
            logi!(
                "pid {pid}: resolved exported system linker namespace {ns:#x} for {}",
                tracee.exe
            );
        }
        self.start_dlopen(pid, tracee, regs, tracee.loader_fd)
    }

    fn start_dlopen(&mut self, pid: Pid, tracee: &mut Tracee, mut regs: Regs, fd: i32) -> Progress {
        let Some(dlopen_address) = resolve_dlopen_ext(pid) else {
            return self.abort(pid, tracee, "cannot resolve android_dlopen_ext");
        };

        let mut extinfo = [0u8; 48];
        let mut flags = ANDROID_DLEXT_USE_LIBRARY_FD;
        if android_sdk_level(pid) >= 23 {
            flags |= ANDROID_DLEXT_FORCE_LOAD;
        }
        if tracee.loader_namespace != 0 {
            flags |= ANDROID_DLEXT_USE_NAMESPACE;
            if tracee.arch.is_64() {
                extinfo[40..48].copy_from_slice(&(tracee.loader_namespace as u64).to_ne_bytes());
            } else {
                extinfo[32..36].copy_from_slice(&(tracee.loader_namespace as u32).to_ne_bytes());
            }
        }
        extinfo[..8].copy_from_slice(&flags.to_ne_bytes());
        let library_fd_offset = if tracee.arch.is_64() { 28 } else { 20 };
        extinfo[library_fd_offset..library_fd_offset + 4].copy_from_slice(&fd.to_ne_bytes());

        let name = b"libzn_loader.so\0";
        let name_size = (name.len() + 7) & !7;
        let stack = regs
            .sp()
            .wrapping_sub(name_size + extinfo.len() + STACK_SCRATCH)
            & STACK_MASK;
        let name_address = stack;
        let extinfo_address = stack + name_size;
        if !write_memory(pid, name_address, name) || !write_memory(pid, extinfo_address, &extinfo) {
            return self.abort(pid, tracee, "cannot write dlopen args");
        }
        regs.set_sp(stack);

        let arguments = [name_address, RTLD_NOW, extinfo_address, tracee.entry];
        if !setup_call(
            pid,
            &mut regs,
            dlopen_address,
            tracee.return_address(),
            &arguments,
        ) || !write_registers(pid, &regs)
        {
            return self.abort(pid, tracee, "cannot setup android_dlopen_ext");
        }

        tracee.state = State::Dlopen;
        ptrace::cont(pid, None);
        Progress::Tracing
    }

    fn start_dlerror(&mut self, pid: Pid, tracee: &mut Tracee, mut regs: Regs) -> Progress {
        let Some(dlerror_address) = resolve_dlerror(pid) else {
            loge!(
                "dlopen({}) failed for pid {pid} (cannot resolve/call dlerror)",
                tracee.loader
            );
            return self.give_up(pid, tracee, "dlopen failed (cannot resolve dlerror)");
        };
        if !setup_call(
            pid,
            &mut regs,
            dlerror_address,
            tracee.return_address(),
            &[],
        ) || !write_registers(pid, &regs)
        {
            return self.give_up(pid, tracee, "dlopen failed (cannot call dlerror)");
        }
        tracee.state = State::Dlerror;
        ptrace::cont(pid, None);
        Progress::Tracing
    }

    fn start_create_namespace(
        &mut self,
        pid: Pid,
        tracee: &mut Tracee,
        mut regs: Regs,
        create_namespace_address: usize,
    ) -> Progress {
        let Some(name_address) = push_bytes(pid, &mut regs, b"znn-shared\0") else {
            return self.start_dlerror(pid, tracee, regs);
        };
        if !setup_namespace_call(
            pid,
            &mut regs,
            create_namespace_address,
            tracee.return_address(),
            name_address,
            tracee.entry,
        ) || !write_registers(pid, &regs)
        {
            return self.start_dlerror(pid, tracee, regs);
        }
        tracee.state = State::CreateNamespace;
        ptrace::cont(pid, None);
        Progress::Tracing
    }

    pub(super) fn trap_after_created_namespace(
        &mut self,
        pid: Pid,
        tracee: &mut Tracee,
    ) -> Progress {
        let regs = match read_registers(pid, tracee.arch) {
            Ok(regs) => regs,
            Err(_) => {
                release_tracee(pid, tracee);
                ptrace::detach(pid, tracee.resume_signal);
                self.detach_traced_siblings(pid);
                return Progress::Finished;
            }
        };
        let namespace = regs.return_value();
        if namespace == 0 {
            return self.start_dlerror(pid, tracee, regs);
        }
        tracee.loader_namespace = namespace;
        tracee.namespace_source = NamespaceSource::SharedClone;
        logi!(
            "pid {pid}: created shared linker namespace {namespace:#x} for {}",
            tracee.exe
        );
        self.rewind_loader_and_dlopen(pid, tracee, regs)
    }

    fn rewind_loader_and_dlopen(
        &mut self,
        pid: Pid,
        tracee: &mut Tracee,
        mut regs: Regs,
    ) -> Progress {
        if let Some(lseek_address) = resolve_symbol(pid, "libc.so", "lseek") {
            let arguments = [tracee.loader_fd as usize, 0, libc::SEEK_SET as usize];
            if setup_call(
                pid,
                &mut regs,
                lseek_address,
                tracee.return_address(),
                &arguments,
            ) && write_registers(pid, &regs)
            {
                tracee.state = State::Rewind;
                ptrace::cont(pid, None);
                return Progress::Tracing;
            }
        }
        self.start_dlopen(pid, tracee, regs, tracee.loader_fd)
    }

    pub(super) fn trap_after_rewind(&mut self, pid: Pid, tracee: &mut Tracee) -> Progress {
        let regs = match read_registers(pid, tracee.arch) {
            Ok(regs) => regs,
            Err(_) => {
                release_tracee(pid, tracee);
                ptrace::detach(pid, tracee.resume_signal);
                self.detach_traced_siblings(pid);
                return Progress::Finished;
            }
        };
        self.start_dlopen(pid, tracee, regs, tracee.loader_fd)
    }

    pub(super) fn trap_after_dlopen(&mut self, pid: Pid, tracee: &mut Tracee) -> Progress {
        let regs = match read_registers(pid, tracee.arch) {
            Ok(regs) => regs,
            Err(_) => {
                release_tracee(pid, tracee);
                ptrace::detach(pid, tracee.resume_signal);
                self.detach_traced_siblings(pid);
                return Progress::Finished;
            }
        };

        let handle = regs.return_value();
        if handle == 0 {
            if tracee.namespace_source == NamespaceSource::ExportedSystem {
                logw!(
                    "dlopen({}) in exported system namespace failed for pid {pid}; retrying in default namespace",
                    tracee.loader
                );
                tracee.loader_namespace = 0;
                tracee.namespace_source = NamespaceSource::Default;
                return self.rewind_loader_and_dlopen(pid, tracee, regs);
            }
            if tracee.namespace_source == NamespaceSource::Default
                && let Some(create_namespace_address) = resolve_create_namespace(pid)
            {
                return self.start_create_namespace(pid, tracee, regs, create_namespace_address);
            }
            return self.start_dlerror(pid, tracee, regs);
        }

        logi!("loader injected into pid {pid} (handle {handle:#x})");
        tracee.loader_handle = handle;

        let Some(dlsym_address) = resolve_symbol(pid, "libdl.so", "dlsym") else {
            loge!("failed to resolve dlsym for pid {pid}");
            return self.give_up(pid, tracee, "cannot resolve dlsym");
        };

        let mut regs = regs;
        let name = b"znn_loader_init\0";
        let stack = regs.sp().wrapping_sub(name.len() + STACK_SCRATCH) & STACK_MASK;
        if !write_memory(pid, stack, name) {
            loge!("failed to write init symbol name for pid {pid}");
            return self.give_up(pid, tracee, "failed to write init symbol name");
        }
        regs.set_sp(stack);

        let arguments = [handle, stack, 0, 0];
        if !setup_call(
            pid,
            &mut regs,
            dlsym_address,
            tracee.return_address(),
            &arguments[..2],
        ) || !write_registers(pid, &regs)
        {
            loge!("failed to setup dlsym for pid {pid}");
            return self.give_up(pid, tracee, "cannot setup dlsym");
        }

        tracee.state = State::Dlsym;
        ptrace::cont(pid, None);
        Progress::Tracing
    }

    pub(super) fn trap_after_dlsym(&mut self, pid: Pid, tracee: &mut Tracee) -> Progress {
        let regs = match read_registers(pid, tracee.arch) {
            Ok(regs) => regs,
            Err(_) => {
                loge!("failed to get regs after dlsym for pid {pid}");
                release_tracee(pid, tracee);
                ptrace::detach(pid, tracee.resume_signal);
                self.detach_traced_siblings(pid);
                return Progress::Finished;
            }
        };

        let init_function = regs.return_value();
        if init_function == 0 {
            loge!("dlsym(znn_loader_init) failed for pid {pid}");
            return self.give_up(pid, tracee, "dlsym znn_loader_init failed");
        }
        tracee.init_function = init_function;

        tracee.modules = targets::libraries_for(&self.modules, &tracee.exe, tracee.arch)
            .into_iter()
            .enumerate()
            .map(|(index, library)| PlanModule::new(index as u32, library.path, library.companion))
            .collect();
        if self.builtin_zygisk_applies(pid, &tracee.exe, tracee.arch) {
            let start = tracee.modules.len() as u32;
            tracee
                .modules
                .extend(crate::builtin_zygisk::plan_modules(tracee.arch, start));
        }
        if tracee.modules.is_empty() {
            loge!("pid {pid}: no module library to load");
            return self.give_up(pid, tracee, "no module library to load");
        }
        tracee.module_index = 0;
        tracee.nonce = plan::fresh_nonce();
        self.prepare_plugins(pid, tracee);
        if !plan::fits_budget(
            &tracee.plan_engines.inline_engine,
            &tracee.plan_engines.inline_fallback_engine,
            &tracee.plan_engines.plt_engine,
            &tracee.plan_engines.plt_fallback_engine,
            &tracee.plan_engines.debugdata,
            &tracee.plan_engines.linker,
            &tracee.modules,
        ) {
            loge!(
                "pid {pid}: boot plan exceeds budget ({} modules); aborting before staging memfds",
                tracee.modules.len()
            );
            tracee.plugins.clear();
            return self.give_up(pid, tracee, "boot plan exceeds budget");
        }
        logi!(
            "pid {pid}: handing {} hook plugin(s) and {} module librar(y/ies) over to the loader",
            tracee.plugins.len(),
            tracee.modules.len()
        );

        self.pump_plugins(pid, tracee)
    }

    fn prepare_plugins(&self, pid: Pid, tracee: &mut Tracee) {
        let is_64 = tracee.arch.is_64();
        let abi = config::target_abi(is_64);
        let settings = config::effective();
        let (inline_engine, plt_engine) = settings.engines_for(is_64);

        let mut inline_fallback_engine = "disable".to_owned();
        let mut plt_fallback_engine = "disable".to_owned();
        tracee.plugins.clear();
        tracee.plugin_index = 0;

        let available = crate::plugins::scan_for(abi).unwrap_or_else(|error| {
            logw!("cannot discover hook plugins: {error}");
            Vec::new()
        });
        for (kind, primary, primary_slot, fallback_slot) in [
            (
                crate::plugins::PluginKind::Inline,
                inline_engine.as_str(),
                PluginSlot::InlinePrimary,
                PluginSlot::InlineFallback,
            ),
            (
                crate::plugins::PluginKind::Plt,
                plt_engine.as_str(),
                PluginSlot::PltPrimary,
                PluginSlot::PltFallback,
            ),
        ] {
            if primary == "disable" {
                continue;
            }
            let mut candidates: Vec<_> = available
                .iter()
                .filter(|plugin| plugin.metadata.abi == abi && plugin.metadata.kind == kind)
                .collect();
            candidates.sort_by_key(|plugin| (plugin.metadata.id != primary, &plugin.metadata.id));
            let mut fallback = false;
            for candidate in candidates {
                let selected_primary = candidate.metadata.id == primary;
                if !selected_primary && fallback {
                    continue;
                }
                let image = match crate::plugins::load_from(
                    std::path::Path::new(crate::plugins::ROOT),
                    abi,
                    &candidate.lib,
                ) {
                    Ok(image) => image,
                    Err(error) => {
                        logw!(
                            "pid {pid}: cannot read hook plugin {}: {error}",
                            candidate.lib
                        );
                        continue;
                    }
                };
                if image.plugin.metadata != candidate.metadata {
                    logw!(
                        "pid {pid}: hook plugin {} changed during discovery; skipping",
                        candidate.lib
                    );
                    continue;
                }
                tracee.plugins.push(StagedPlugin {
                    slot: if selected_primary {
                        primary_slot
                    } else {
                        fallback_slot
                    },
                    soname: candidate.lib.clone(),
                    content: image.bytes,
                });
                if !selected_primary {
                    fallback = true;
                    match kind {
                        crate::plugins::PluginKind::Inline => {
                            inline_fallback_engine = candidate.metadata.id.clone()
                        }
                        crate::plugins::PluginKind::Plt => {
                            plt_fallback_engine = candidate.metadata.id.clone()
                        }
                    }
                }
            }
        }

        tracee.plan_engines = PlanEngines {
            inline_engine,
            inline_fallback_engine,
            inline_fd: -1,
            inline_fallback_fd: -1,
            plt_engine,
            plt_fallback_engine,
            plt_fd: -1,
            plt_fallback_fd: -1,
            debugdata: settings.debugdata,
            linker: settings.linker,
            allow_inline_chain: settings.chain_inline_hook == config::CHAIN_INLINE_HOOK_TRUE,
            anonymous_memory: settings.anonymous_memory == config::ANONYMOUS_MEMORY_TRUE,
        };
    }

    fn pump_plugins(&mut self, pid: Pid, tracee: &mut Tracee) -> Progress {
        if tracee.plugin_index < tracee.plugins.len() {
            tracee.module_content =
                std::mem::take(&mut tracee.plugins[tracee.plugin_index].content);

            let Ok(regs) = read_registers(pid, tracee.arch) else {
                return self.abort(pid, tracee, "cannot read registers to start a hook plugin");
            };
            if !self.start_file(pid, tracee, FilePurpose::Plugin, regs) {
                return self.abort(pid, tracee, "cannot start a hook plugin file in the target");
            }
            ptrace::cont(pid, None);
            return Progress::Tracing;
        }

        self.pump_modules(pid, tracee)
    }

    fn pump_modules(&mut self, pid: Pid, tracee: &mut Tracee) -> Progress {
        if tracee.module_index >= tracee.modules.len() {
            return self.finish_injection(pid, tracee);
        }

        let path = tracee.modules[tracee.module_index].path.clone();
        let Some(content) = procfs::read_file(Path::new(&path)) else {
            return self.abort(pid, tracee, "cannot read a module library");
        };
        tracee.module_content = content;

        let Ok(regs) = read_registers(pid, tracee.arch) else {
            return self.abort(pid, tracee, "cannot read registers to start a module file");
        };
        if !self.start_file(pid, tracee, FilePurpose::Module, regs) {
            return self.abort(pid, tracee, "cannot start a module file in the target");
        }
        ptrace::cont(pid, None);
        Progress::Tracing
    }

    fn finish_injection(&mut self, pid: Pid, tracee: &mut Tracee) -> Progress {
        if tracee.zygisk_fd < 0 && tracee.modules.iter().any(|module| module.zygisk) {
            tracee.content.clear();
            let Ok(regs) = read_registers(pid, tracee.arch) else {
                return self.abort(
                    pid,
                    tracee,
                    "cannot read registers to start built-in Zygisk",
                );
            };
            if !self.start_file(pid, tracee, FilePurpose::Zygisk, regs) {
                return self.abort(pid, tracee, "cannot start built-in Zygisk in the target");
            }
            ptrace::cont(pid, None);
            return Progress::Tracing;
        }

        let plan = Plan {
            modules: tracee.modules.clone(),
            loader_fd: tracee.loader_fd,
            zygisk_fd: tracee.zygisk_fd,
            inline_engine: tracee.plan_engines.inline_engine.clone(),
            inline_fallback_engine: tracee.plan_engines.inline_fallback_engine.clone(),
            inline_fd: tracee.plan_engines.inline_fd,
            inline_fallback_fd: tracee.plan_engines.inline_fallback_fd,
            plt_engine: tracee.plan_engines.plt_engine.clone(),
            plt_fallback_engine: tracee.plan_engines.plt_fallback_engine.clone(),
            plt_fd: tracee.plan_engines.plt_fd,
            plt_fallback_fd: tracee.plan_engines.plt_fallback_fd,
            debugdata: tracee.plan_engines.debugdata.clone(),
            linker: tracee.plan_engines.linker.clone(),
            options: (if tracee.plan_engines.allow_inline_chain {
                plan::PLAN_ALLOW_INLINE_CHAIN
            } else {
                0
            }) | if tracee.zygisk_fd >= 0 {
                plan::PLAN_BUILTIN_ZYGISK
            } else {
                0
            } | if tracee.plan_engines.anonymous_memory {
                plan::PLAN_ANONYMOUS_MEMORY
            } else {
                0
            },
            nonce: tracee.nonce,
            token: plan::fresh_token(),
        };
        let Some(bytes) = plan.encode() else {
            return self.abort(pid, tracee, "the boot plan does not fit");
        };

        let Ok(mut regs) = read_registers(pid, tracee.arch) else {
            return self.abort(pid, tracee, "cannot read registers to write the boot plan");
        };
        let stack = regs.sp().wrapping_sub(bytes.len() + STACK_SCRATCH) & STACK_MASK;
        if !write_memory(pid, stack, &bytes) {
            return self.abort(pid, tracee, "cannot write the boot plan into the target");
        }
        regs.set_sp(stack);

        if !setup_call(
            pid,
            &mut regs,
            tracee.init_function,
            tracee.return_address(),
            &[stack, tracee.loader_handle],
        ) || !write_registers(pid, &regs)
        {
            return self.abort(pid, tracee, "cannot enter znn_loader_init");
        }

        tracee.remote_fds.clear();
        let zygisk_directories: Vec<(u32, String)> = plan
            .modules
            .iter()
            .filter(|module| module.zygisk)
            .filter_map(|module| {
                module
                    .path
                    .rfind("/zygisk/")
                    .map(|offset| (module.index, module.path[..offset].to_owned()))
            })
            .collect();
        let deny_state_fd = if tracee.zygisk_fd >= 0 {
            self.deny.readonly_fd()
        } else {
            None
        };
        self.spawn_zygisk_directory_helper(
            pid,
            plan.nonce,
            plan.token,
            zygisk_directories,
            deny_state_fd,
        );
        for module in plan.companions() {
            let kind = if module.zygisk {
                crate::companion::CompanionKind::Zygisk
            } else {
                crate::companion::CompanionKind::ZygiskNext
            };
            self.spawn_companion(
                pid,
                tracee.arch.is_64(),
                &module.path,
                plan.nonce,
                module.index,
                plan.token,
                kind,
            );
        }

        logi!(
            "pid {pid}: boot plan ({} bytes, {} module(s), nonce {:#010x}) handed to the loader",
            bytes.len(),
            tracee.modules.len(),
            plan.nonce
        );

        tracee.state = State::Init;
        ptrace::cont(pid, None);
        Progress::Tracing
    }

    pub(super) fn trap_after_dlerror(&mut self, pid: Pid, tracee: &mut Tracee) -> Progress {
        let regs = match read_registers(pid, tracee.arch) {
            Ok(regs) => regs,
            Err(_) => {
                release_tracee(pid, tracee);
                ptrace::detach(pid, tracee.resume_signal);
                self.detach_traced_siblings(pid);
                return Progress::Finished;
            }
        };

        let error_pointer = regs.return_value();
        let error = if error_pointer == 0 {
            "(null)".to_owned()
        } else {
            read_c_string(pid, error_pointer)
        };
        loge!("dlopen({}) failed for pid {pid}: {error}", tracee.loader);
        self.record_failure(
            pid,
            &tracee.exe,
            tracee.arch,
            &format!("dlopen failed: {error}"),
        );

        self.undo(pid, tracee)
    }

    pub(super) fn abort(&mut self, pid: Pid, tracee: &mut Tracee, reason: &str) -> Progress {
        if procfs::process_gone(pid) {
            logi!(
                "pid {pid} ({}) exited during injection ({reason}); dropping tracee",
                tracee.exe
            );
            ptrace::detach(pid, None);
            self.detach_traced_siblings(pid);
            return Progress::Finished;
        }
        loge!("{reason} (pid {pid})");
        self.give_up(pid, tracee, reason)
    }

    fn give_up(&mut self, pid: Pid, tracee: &mut Tracee, reason: &str) -> Progress {
        self.record_failure(pid, &tracee.exe, tracee.arch, reason);
        self.undo(pid, tracee)
    }

    fn undo(&mut self, pid: Pid, tracee: &mut Tracee) -> Progress {
        if self.start_cleanup(pid, tracee) {
            return Progress::Tracing;
        }
        release_tracee(pid, tracee);
        ptrace::detach(pid, tracee.resume_signal);
        self.detach_traced_siblings(pid);
        Progress::Finished
    }

    fn start_cleanup(&self, pid: Pid, tracee: &mut Tracee) -> bool {
        let close_nr = tracee.arch.close_number();
        if close_nr < 0 || tracee.remote_fds.is_empty() || tracee.breakpoint_size == 0 {
            tracee.remote_fds.clear();
            return false;
        }
        let syscall_address = if tracee.syscall_address != 0 {
            tracee.syscall_address
        } else {
            let Some(address) = resolve_syscall(pid) else {
                tracee.remote_fds.clear();
                return false;
            };
            tracee.syscall_address = address;
            address
        };
        let Ok(mut regs) = read_registers(pid, tracee.arch) else {
            tracee.remote_fds.clear();
            return false;
        };
        let Some(fd) = tracee.remote_fds.pop() else {
            return false;
        };
        let stack = tracee.saved.sp().wrapping_sub(STACK_SCRATCH) & STACK_MASK;
        regs.set_sp(stack);
        let arguments = [close_nr as usize, fd as usize];
        if !setup_call(
            pid,
            &mut regs,
            syscall_address,
            tracee.return_address(),
            &arguments,
        ) || !write_registers(pid, &regs)
        {
            tracee.remote_fds.clear();
            return false;
        }
        tracee.state = State::Cleanup;
        ptrace::cont(pid, None);
        true
    }

    pub(super) fn trap_cleanup(&mut self, pid: Pid, tracee: &mut Tracee) -> Progress {
        if self.start_cleanup(pid, tracee) {
            return Progress::Tracing;
        }
        release_tracee(pid, tracee);
        ptrace::detach(pid, tracee.resume_signal);
        self.detach_traced_siblings(pid);
        Progress::Finished
    }
}

fn is_raw_memfd_unsupported(value: i64) -> bool {
    value == -(libc::ENOSYS as i64)
        || value == -(libc::EINVAL as i64)
        || value == -(libc::EOPNOTSUPP as i64)
        || value == -(libc::ENOTSUP as i64)
}

fn is_memfd_unsupported_errno(value: i32) -> bool {
    value == libc::ENOSYS
        || value == libc::EINVAL
        || value == libc::EOPNOTSUPP
        || value == libc::ENOTSUP
}

fn push_bytes(pid: Pid, regs: &mut Regs, bytes: &[u8]) -> Option<usize> {
    let address = regs.sp().wrapping_sub(bytes.len() + STACK_SCRATCH) & STACK_MASK;
    if !write_memory(pid, address, bytes) {
        return None;
    }
    regs.set_sp(address);
    Some(address)
}

fn find_library(pid: Pid, basename: &str) -> Option<(usize, String)> {
    maps::parse_for_pid(pid).into_iter().find_map(|entry| {
        if entry.offset != 0 {
            return None;
        }
        let path = procfs::strip_deleted_suffix(entry.path);
        (procfs::basename(&path) == basename).then_some((entry.start, path))
    })
}

fn resolve_symbol(pid: Pid, basename: &str, symbol: &str) -> Option<usize> {
    let (base, path) = find_library(pid, basename)?;
    let address = elf::symbol_address(Path::new(&path), base, symbol);
    (address != 0).then_some(address)
}

fn resolve_ashmem_create_region(pid: Pid) -> Option<usize> {
    resolve_symbol(pid, "libcutils.so", "ashmem_create_region")
        .or_else(|| resolve_symbol(pid, "libutils.so", "ashmem_create_region"))
}

fn resolve_dlopen_ext(pid: Pid) -> Option<usize> {
    let symbols = [
        ("linker64", "__loader_android_dlopen_ext"),
        ("linker_hwasan64", "__loader_android_dlopen_ext"),
        ("linker_asan64", "__loader_android_dlopen_ext"),
        ("linker", "__loader_android_dlopen_ext"),
        ("linker_asan", "__loader_android_dlopen_ext"),
        ("libdl.so", "android_dlopen_ext"),
    ];
    symbols
        .iter()
        .find_map(|(library, symbol)| resolve_symbol(pid, library, symbol))
}

fn resolve_create_namespace(pid: Pid) -> Option<usize> {
    let symbols = [
        ("linker64", "__loader_android_create_namespace"),
        ("linker_hwasan64", "__loader_android_create_namespace"),
        ("linker_asan64", "__loader_android_create_namespace"),
        ("linker", "__loader_android_create_namespace"),
        ("linker_asan", "__loader_android_create_namespace"),
        ("libdl_android.so", "android_create_namespace"),
    ];
    symbols
        .iter()
        .find_map(|(library, symbol)| resolve_symbol(pid, library, symbol))
}

fn resolve_get_exported_namespace(pid: Pid) -> Option<usize> {
    let symbols = [
        ("linker64", "__loader_android_get_exported_namespace"),
        ("linker_hwasan64", "__loader_android_get_exported_namespace"),
        ("linker_asan64", "__loader_android_get_exported_namespace"),
        ("linker", "__loader_android_get_exported_namespace"),
        ("linker_asan", "__loader_android_get_exported_namespace"),
        ("libdl_android.so", "android_get_exported_namespace"),
    ];
    symbols
        .iter()
        .find_map(|(library, symbol)| resolve_symbol(pid, library, symbol))
}

fn resolve_dlerror(pid: Pid) -> Option<usize> {
    let symbols = [
        ("libdl.so", "dlerror"),
        ("linker64", "__loader_dlerror"),
        ("linker_hwasan64", "__loader_dlerror"),
        ("linker_asan64", "__loader_dlerror"),
        ("linker", "__loader_dlerror"),
        ("linker_asan", "__loader_dlerror"),
    ];
    symbols
        .iter()
        .find_map(|(library, symbol)| resolve_symbol(pid, library, symbol))
}

pub(crate) fn resolve_syscall(pid: Pid) -> Option<usize> {
    resolve_symbol(pid, "libc.so", "syscall")
}

fn resolve_errno(pid: Pid) -> Option<usize> {
    resolve_symbol(pid, "libc.so", "__errno")
        .or_else(|| resolve_symbol(pid, "libc.so", "__errno_location"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::Arch;

    #[test]
    fn recognizes_libc_and_raw_memfd_errors_on_each_register_width() {
        for arch in [
            Arch::Arm32,
            Arch::Arm64,
            Arch::X86,
            Arch::X86_64,
            Arch::Mips,
            Arch::Mips64,
            Arch::Riscv64,
        ] {
            let mut regs = Regs::new(arch);
            regs.set_return_value((-1i64) as usize);
            assert_eq!(regs.signed_return_value(), -1, "{arch:?}");
            assert!(is_memfd_unsupported_errno(libc::ENOSYS));

            regs.set_return_value((-(libc::ENOSYS as i64)) as usize);
            assert!(
                is_raw_memfd_unsupported(regs.signed_return_value()),
                "{arch:?}"
            );

            regs.set_return_value((-(libc::EINVAL as i64)) as usize);
            assert!(
                is_raw_memfd_unsupported(regs.signed_return_value()),
                "{arch:?}"
            );
        }
    }

    #[test]
    fn rejects_successful_memfd_return_values() {
        let mut regs = Regs::new(Arch::Arm32);
        regs.set_return_value(3);
        assert!(!is_raw_memfd_unsupported(regs.signed_return_value()));
        assert!(is_memfd_unsupported_errno(libc::ENOSYS));
        assert!(!is_memfd_unsupported_errno(libc::EPERM));
    }
}

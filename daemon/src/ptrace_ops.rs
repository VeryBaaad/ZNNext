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

use crate::arch::{Arch, Regs};
use crate::sys::Pid;
use crate::sys::ptrace;

const WORD: usize = std::mem::size_of::<usize>();
const MAX_STRING: usize = 512;
const ANDROID_NAMESPACE_TYPE_SHARED: u64 = 2;

pub fn read_memory(pid: Pid, address: usize, buffer: &mut [u8]) -> bool {
    let mut done = 0;
    while done < buffer.len() {
        let current = address.wrapping_add(done);
        let aligned = current & !(WORD - 1);
        let within = current - aligned;
        let Ok(word) = ptrace::peek_data(pid, aligned) else {
            return false;
        };
        let bytes = word.to_ne_bytes();
        let take = (buffer.len() - done).min(WORD - within);
        buffer[done..done + take].copy_from_slice(&bytes[within..within + take]);
        done += take;
    }
    true
}

pub fn write_memory(pid: Pid, address: usize, buffer: &[u8]) -> bool {
    let mut done = 0;
    while done < buffer.len() {
        let current = address.wrapping_add(done);
        let aligned = current & !(WORD - 1);
        let within = current - aligned;
        let take = (buffer.len() - done).min(WORD - within);

        let mut word = 0usize;
        if within != 0 || take < WORD {
            match ptrace::peek_data(pid, aligned) {
                Ok(existing) => word = existing,
                Err(_) => return false,
            }
        }
        let mut bytes = word.to_ne_bytes();
        bytes[within..within + take].copy_from_slice(&buffer[done..done + take]);
        if ptrace::poke_data(pid, aligned, usize::from_ne_bytes(bytes)).is_err() {
            return false;
        }
        done += take;
    }
    true
}

pub fn read_registers(pid: Pid, arch: Arch) -> io::Result<Regs> {
    let expected_len = arch.register_size();
    let mut regs = Regs::new(arch);
    ptrace::get_regset(pid, regs.raw_buffer_mut(), expected_len)?;
    Ok(regs)
}

pub fn write_registers(pid: Pid, regs: &Regs) -> bool {
    ptrace::set_regset(pid, regs.bytes()).is_ok()
}

pub fn setup_call(
    pid: Pid,
    regs: &mut Regs,
    function: usize,
    return_to: usize,
    args: &[usize],
) -> bool {
    let register_count = regs.arch().call_argument_registers();
    for (index, argument) in args.iter().take(register_count).enumerate() {
        if !regs.set_argument(index, *argument) {
            return false;
        }
    }

    match regs.arch() {
        Arch::Arm64 | Arch::Riscv64 => {
            if args.len() > register_count {
                return false;
            }
            regs.set_link(return_to);
            regs.set_pc(function);
            regs.clear_btype();
            true
        }
        Arch::Arm32 => {
            if args.len() > register_count {
                return false;
            }
            regs.set_link(return_to);
            regs.clear_it_state();
            regs.set_thumb(function & 1 != 0);
            regs.set_pc(function & !1);
            true
        }
        Arch::X86_64 => {
            let stack_args = &args[register_count.min(args.len())..];
            let stack = (regs.sp().wrapping_sub((stack_args.len() + 1) * WORD + 8) & !0xF) | 8;
            if !write_memory(pid, stack, &return_to.to_ne_bytes()) {
                return false;
            }
            for (index, argument) in stack_args.iter().enumerate() {
                if !write_memory(
                    pid,
                    stack.wrapping_add(WORD + index * WORD),
                    &argument.to_ne_bytes(),
                ) {
                    return false;
                }
            }
            regs.set_sp(stack);
            regs.set_pc(function);
            regs.set_orig_return_value(usize::MAX);
            true
        }
        Arch::Mips | Arch::Mips64 => {
            if args.len() > register_count {
                return false;
            }
            let stack = regs.sp().wrapping_sub(16) & !0xF;
            if !write_memory(pid, stack, &[0u8; 16]) {
                return false;
            }
            regs.set_sp(stack);
            regs.set_link(return_to);
            regs.set_pic_function(function);
            regs.set_pc(function);
            true
        }
        Arch::X86 => {
            let args_bytes = args.len() * 4;
            let args_base = regs.sp().wrapping_sub(args_bytes) & !0xF;
            for (index, argument) in args.iter().enumerate() {
                if !write_memory(
                    pid,
                    args_base.wrapping_add(index * 4),
                    &(*argument as u32).to_ne_bytes(),
                ) {
                    return false;
                }
            }
            let stack = args_base.wrapping_sub(4);
            if !write_memory(pid, stack, &(return_to as u32).to_ne_bytes()) {
                return false;
            }
            regs.set_sp(stack);
            regs.set_pc(function);
            regs.set_orig_return_value(usize::MAX);
            true
        }
        Arch::Unknown => false,
    }
}

pub fn setup_namespace_call(
    pid: Pid,
    regs: &mut Regs,
    function: usize,
    return_to: usize,
    name: usize,
    caller: usize,
) -> bool {
    let arguments = [
        name,
        0,
        0,
        ANDROID_NAMESPACE_TYPE_SHARED as usize,
        0,
        0,
        caller,
    ];
    match regs.arch() {
        Arch::Arm32 => {
            for (index, argument) in arguments[..3].iter().enumerate() {
                if !regs.set_argument(index, *argument) {
                    return false;
                }
            }
            let stack = regs.sp().wrapping_sub(20) & !7;
            let stack_arguments = [ANDROID_NAMESPACE_TYPE_SHARED as u32, 0, 0, 0, caller as u32];
            for (index, argument) in stack_arguments.iter().enumerate() {
                if !write_memory(pid, stack.wrapping_add(index * 4), &argument.to_ne_bytes()) {
                    return false;
                }
            }
            regs.set_sp(stack);
            regs.set_link(return_to);
            regs.clear_it_state();
            regs.set_thumb(function & 1 != 0);
            regs.set_pc(function & !1);
            true
        }
        Arch::Mips => {
            for (index, argument) in arguments[..3].iter().enumerate() {
                if !regs.set_argument(index, *argument) {
                    return false;
                }
            }
            let stack = regs.sp().wrapping_sub(16 + 20) & !0xF;
            if !write_memory(pid, stack, &[0u8; 16]) {
                return false;
            }
            let stack_arguments = [ANDROID_NAMESPACE_TYPE_SHARED as u32, 0, 0, 0, caller as u32];
            for (index, argument) in stack_arguments.iter().enumerate() {
                if !write_memory(
                    pid,
                    stack.wrapping_add(16 + index * 4),
                    &argument.to_ne_bytes(),
                ) {
                    return false;
                }
            }
            regs.set_sp(stack);
            regs.set_link(return_to);
            regs.set_pic_function(function);
            regs.set_pc(function);
            true
        }
        Arch::X86 => {
            let stack_arguments = [
                name,
                0,
                0,
                ANDROID_NAMESPACE_TYPE_SHARED as usize,
                0,
                0,
                0,
                caller,
            ];
            let stack = regs.sp().wrapping_sub((stack_arguments.len() + 1) * 4) & !0xF;
            if !write_memory(pid, stack, &(return_to as u32).to_ne_bytes()) {
                return false;
            }
            for (index, argument) in stack_arguments.iter().enumerate() {
                if !write_memory(
                    pid,
                    stack.wrapping_add((index + 1) * 4),
                    &(*argument as u32).to_ne_bytes(),
                ) {
                    return false;
                }
            }
            regs.set_sp(stack);
            regs.set_pc(function);
            regs.set_orig_return_value(usize::MAX);
            true
        }
        _ => setup_call(pid, regs, function, return_to, &arguments),
    }
}

pub fn read_c_string(pid: Pid, address: usize) -> String {
    let mut bytes = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    while bytes.len() < MAX_STRING {
        if !read_memory(pid, address.wrapping_add(bytes.len()), &mut byte) || byte[0] == 0 {
            break;
        }
        bytes.push(byte[0]);
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arm32_setup_call_clears_it_bits_and_sets_mode() {
        let mut regs = Regs::new(Arch::Arm32);
        let cpsr_offset = 16 * 4;
        let initial_cpsr: u32 = 0x2000_0010 | 0x0600_fc00;
        regs.bytes_mut()[cpsr_offset..cpsr_offset + 4].copy_from_slice(&initial_cpsr.to_le_bytes());

        assert!(setup_call(
            0,
            &mut regs,
            0x4000_1001,
            0x4000_2001,
            &[1, 2, 3, 4]
        ));

        let cpsr = u32::from_le_bytes(
            regs.bytes()[cpsr_offset..cpsr_offset + 4]
                .try_into()
                .unwrap(),
        );
        assert_eq!(cpsr & 0x0600_fc00, 0);
        assert!(regs.thumb());
        assert_eq!(regs.pc(), 0x4000_1000);
        assert_eq!(regs.link(), Some(0x4000_2001));
    }

    #[test]
    fn setup_call_rejects_excess_arguments_on_all_register_arches() {
        let mut arm64 = Regs::new(Arch::Arm64);
        assert!(setup_call(
            0,
            &mut arm64,
            0x1000,
            0x2000,
            &[1, 2, 3, 4, 5, 6, 7, 8]
        ));
        assert!(!setup_call(
            0,
            &mut arm64,
            0x1000,
            0x2000,
            &[1, 2, 3, 4, 5, 6, 7, 8, 9]
        ));

        let mut rv64 = Regs::new(Arch::Riscv64);
        assert!(setup_call(
            0,
            &mut rv64,
            0x1000,
            0x2000,
            &[1, 2, 3, 4, 5, 6, 7, 8]
        ));
        assert!(!setup_call(
            0,
            &mut rv64,
            0x1000,
            0x2000,
            &[1, 2, 3, 4, 5, 6, 7, 8, 9]
        ));

        let mut arm32 = Regs::new(Arch::Arm32);
        assert!(!setup_call(0, &mut arm32, 0x1000, 0x2000, &[1, 2, 3, 4, 5]));

        let mut mips = Regs::new(Arch::Mips);
        assert!(!setup_call(0, &mut mips, 0x1000, 0x2000, &[1, 2, 3, 4, 5]));

        let mut mips64 = Regs::new(Arch::Mips64);
        assert!(!setup_call(
            0,
            &mut mips64,
            0x1000,
            0x2000,
            &[1, 2, 3, 4, 5, 6, 7, 8, 9]
        ));

        let mut x64 = Regs::new(Arch::X86_64);
        assert!(!setup_call(0, &mut x64, 0x1000, 0x2000, &[1, 2, 3, 4, 5]));
    }
}

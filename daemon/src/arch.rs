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

const REGS_CAPACITY: usize = 384;
const PSR_T_BIT: usize = 1 << 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    Arm32,
    Arm64,
    X86,
    X86_64,
    Mips,
    Mips64,
    Riscv64,
    Unknown,
}

struct Layout {
    size: usize,
    word: usize,
    pc: usize,
    sp: usize,
    retval: usize,
    orig_retval: Option<usize>,
    link: Option<usize>,
    cpsr: Option<usize>,
    pic_t9: Option<usize>,
    cp0_cause: Option<usize>,
    arg_registers: &'static [usize],
    memfd_create: i64,
    close: i64,
    unshare: i64,
}

const ARM64: Layout = Layout {
    size: 34 * 8,
    word: 8,
    pc: 32 * 8,
    sp: 31 * 8,
    retval: 0,
    orig_retval: None,
    link: Some(30 * 8),
    cpsr: Some(33 * 8),
    pic_t9: None,
    cp0_cause: None,
    arg_registers: &[0, 8, 16, 24, 32, 40, 48, 56],
    memfd_create: 279,
    close: 57,
    unshare: 97,
};

const ARM32: Layout = Layout {
    size: 18 * 4,
    word: 4,
    pc: 15 * 4,
    sp: 13 * 4,
    retval: 0,
    orig_retval: Some(17 * 4),
    link: Some(14 * 4),
    cpsr: Some(16 * 4),
    pic_t9: None,
    cp0_cause: None,
    arg_registers: &[0, 4, 8, 12],
    memfd_create: 385,
    close: 6,
    unshare: 337,
};

const X86_64: Layout = Layout {
    size: 27 * 8,
    word: 8,
    pc: 128,
    sp: 152,
    retval: 80,
    orig_retval: Some(120),
    link: None,
    cpsr: None,
    pic_t9: None,
    cp0_cause: None,
    // rdi, rsi, rdx, rcx, r8, r9
    arg_registers: &[112, 104, 96, 88, 72, 64],
    memfd_create: 319,
    close: 3,
    unshare: 272,
};

const X86: Layout = Layout {
    size: 17 * 4,
    word: 4,
    pc: 48,
    sp: 60,
    retval: 24,
    orig_retval: Some(44),
    link: None,
    cpsr: None,
    pic_t9: None,
    cp0_cause: None,
    arg_registers: &[],
    memfd_create: 356,
    close: 6,
    unshare: 310,
};

const MIPS: Layout = Layout {
    size: 45 * 4,
    word: 4,
    pc: 40 * 4,
    sp: 35 * 4,
    retval: 8 * 4,
    orig_retval: None,
    link: Some(37 * 4),
    cpsr: None,
    pic_t9: Some(31 * 4),
    cp0_cause: Some(43 * 4),
    // a0..a3 (MIPS32_EF_R0 = 6)
    arg_registers: &[10 * 4, 11 * 4, 12 * 4, 13 * 4],
    memfd_create: 4000 + 354,
    close: 4000 + 6,
    unshare: 4000 + 303,
};

const MIPS64: Layout = Layout {
    size: 45 * 8,
    word: 8,
    pc: 34 * 8,
    sp: 29 * 8,
    retval: 2 * 8,
    orig_retval: None,
    link: Some(31 * 8),
    cpsr: None,
    pic_t9: Some(25 * 8),
    cp0_cause: Some(37 * 8),
    // a0..a7 (MIPS64_EF_R0 = 0)
    arg_registers: &[4 * 8, 5 * 8, 6 * 8, 7 * 8, 8 * 8, 9 * 8, 10 * 8, 11 * 8],
    memfd_create: 5000 + 314,
    close: 5000 + 3,
    unshare: 5000 + 262,
};

const RISCV64: Layout = Layout {
    size: 32 * 8,
    word: 8,
    pc: 0,
    sp: 16,
    retval: 80,
    orig_retval: None,
    link: Some(8),
    cpsr: None,
    pic_t9: None,
    cp0_cause: None,
    // a0..a7
    arg_registers: &[80, 88, 96, 104, 112, 120, 128, 136],
    memfd_create: 279,
    close: 57,
    unshare: 97,
};

impl Arch {
    fn layout(self) -> Option<&'static Layout> {
        match self {
            Arch::Arm32 => Some(&ARM32),
            Arch::Arm64 => Some(&ARM64),
            Arch::X86 => Some(&X86),
            Arch::X86_64 => Some(&X86_64),
            Arch::Mips => Some(&MIPS),
            Arch::Mips64 => Some(&MIPS64),
            Arch::Riscv64 => Some(&RISCV64),
            Arch::Unknown => None,
        }
    }

    pub fn is_64(self) -> bool {
        matches!(
            self,
            Arch::Arm64 | Arch::X86_64 | Arch::Mips64 | Arch::Riscv64
        )
    }

    pub fn compatible_with_host(self) -> bool {
        if cfg!(target_arch = "aarch64") {
            matches!(self, Arch::Arm64 | Arch::Arm32)
        } else if cfg!(target_arch = "arm") {
            matches!(self, Arch::Arm32)
        } else if cfg!(target_arch = "x86_64") {
            matches!(self, Arch::X86_64 | Arch::X86)
        } else if cfg!(target_arch = "x86") {
            matches!(self, Arch::X86)
        } else if cfg!(target_arch = "riscv64") {
            matches!(self, Arch::Riscv64)
        } else if cfg!(target_arch = "mips64") {
            matches!(self, Arch::Mips64 | Arch::Mips)
        } else if cfg!(target_arch = "mips") {
            matches!(self, Arch::Mips)
        } else {
            false
        }
    }

    pub fn register_size(self) -> usize {
        self.layout().map_or(0, |layout| layout.size)
    }

    pub fn memfd_create_number(self) -> i64 {
        self.layout().map_or(-1, |layout| layout.memfd_create)
    }

    pub fn close_number(self) -> i64 {
        self.layout().map_or(-1, |layout| layout.close)
    }

    pub fn unshare_number(self) -> i64 {
        self.layout().map_or(-1, |layout| layout.unshare)
    }

    pub fn call_argument_registers(self) -> usize {
        self.layout().map_or(0, |layout| layout.arg_registers.len())
    }

    pub fn breakpoint(self, thumb: bool) -> &'static [u8] {
        match self {
            Arch::Arm64 => &[0x00, 0x00, 0x20, 0xD4],   // brk #0
            Arch::Riscv64 => &[0x73, 0x00, 0x10, 0x00], // ebreak
            Arch::Mips | Arch::Mips64 => &[0x0D, 0x00, 0x00, 0x00], // break
            Arch::X86_64 | Arch::X86 => &[0xCC],        // int3
            Arch::Arm32 if thumb => &[0x01, 0xDE],      // udf #1 (Thumb)
            Arch::Arm32 => &[0xF0, 0x01, 0xF0, 0xE7],   // udf #0xF001F0 (ARM)
            Arch::Unknown => &[],
        }
    }
}

#[derive(Debug, Clone, Copy)]
#[repr(C, align(8))]
pub struct Regs {
    buffer: [u8; REGS_CAPACITY],
    arch: Arch,
}

impl Regs {
    pub fn new(arch: Arch) -> Self {
        Self {
            buffer: [0; REGS_CAPACITY],
            arch,
        }
    }

    pub fn arch(&self) -> Arch {
        self.arch
    }

    pub fn bytes(&self) -> &[u8] {
        &self.buffer[..self.arch.register_size()]
    }

    #[cfg(test)]
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        let size = self.arch.register_size();
        &mut self.buffer[..size]
    }

    pub fn raw_buffer_mut(&mut self) -> &mut [u8] {
        &mut self.buffer
    }

    pub fn pc(&self) -> usize {
        self.layout().map_or(0, |layout| self.read(layout.pc))
    }

    pub fn set_pc(&mut self, value: usize) {
        if let Some(layout) = self.layout() {
            self.write(layout.pc, value);
        }
    }

    pub fn sp(&self) -> usize {
        self.layout().map_or(0, |layout| self.read(layout.sp))
    }

    pub fn set_sp(&mut self, value: usize) {
        if let Some(layout) = self.layout() {
            self.write(layout.sp, value);
        }
    }

    pub fn return_value(&self) -> usize {
        self.layout().map_or(0, |layout| self.read(layout.retval))
    }

    pub fn set_return_value(&mut self, value: usize) {
        if let Some(layout) = self.layout() {
            self.write(layout.retval, value);
        }
    }

    pub fn signed_return_value(&self) -> i64 {
        let raw = self.return_value();
        if self.arch.is_64() {
            raw as i64
        } else {
            (raw as u32) as i32 as i64
        }
    }

    pub fn orig_return_value(&self) -> Option<usize> {
        self.layout()?.orig_retval.map(|offset| self.read(offset))
    }

    pub fn signed_orig_return_value(&self) -> Option<i64> {
        let raw = self.orig_return_value()?;
        if self.arch.is_64() {
            Some(raw as i64)
        } else {
            Some((raw as u32) as i32 as i64)
        }
    }

    pub fn set_orig_return_value(&mut self, value: usize) {
        if let Some(offset) = self.layout().and_then(|layout| layout.orig_retval) {
            self.write(offset, value);
        }
    }

    pub fn link(&self) -> Option<usize> {
        self.layout()?.link.map(|offset| self.read(offset))
    }

    pub fn set_link(&mut self, value: usize) {
        if let Some(offset) = self.layout().and_then(|layout| layout.link) {
            self.write(offset, value);
        }
    }

    pub fn clear_btype(&mut self) {
        const ARM64_PSR_BTYPE_MASK: usize = 0b11 << 10;
        if self.arch == Arch::Arm64
            && let Some(offset) = self.layout().and_then(|layout| layout.cpsr)
        {
            let pstate = self.read(offset);
            self.write(offset, pstate & !ARM64_PSR_BTYPE_MASK);
        }
    }

    pub fn clear_it_state(&mut self) {
        const ARM32_PSR_IT_MASK: usize = 0x0600_fc00;
        if self.arch == Arch::Arm32
            && let Some(offset) = self.layout().and_then(|layout| layout.cpsr)
        {
            let cpsr = self.read(offset);
            self.write(offset, cpsr & !ARM32_PSR_IT_MASK);
        }
    }

    pub fn thumb(&self) -> bool {
        if self.arch != Arch::Arm32 {
            return false;
        }
        let Some(offset) = self.layout().and_then(|layout| layout.cpsr) else {
            return false;
        };
        self.read(offset) & PSR_T_BIT != 0
    }

    pub fn set_thumb(&mut self, thumb: bool) {
        if self.arch != Arch::Arm32 {
            return;
        }
        let Some(offset) = self.layout().and_then(|layout| layout.cpsr) else {
            return;
        };
        let mut cpsr = self.read(offset);
        if thumb {
            cpsr |= PSR_T_BIT;
        } else {
            cpsr &= !PSR_T_BIT;
        }
        self.write(offset, cpsr);
    }

    pub fn set_argument(&mut self, index: usize, value: usize) -> bool {
        let Some(offset) = self
            .layout()
            .and_then(|layout| layout.arg_registers.get(index).copied())
        else {
            return false;
        };
        self.write(offset, value);
        true
    }

    pub fn mips_syscall_error(&self) -> bool {
        if !matches!(self.arch, Arch::Mips | Arch::Mips64) {
            return false;
        }
        let Some(offset) = self
            .layout()
            .and_then(|layout| layout.arg_registers.get(3).copied())
        else {
            return false;
        };
        self.read(offset) != 0
    }

    pub fn set_pic_function(&mut self, value: usize) {
        if let Some(offset) = self.layout().and_then(|layout| layout.pic_t9) {
            self.write(offset, value);
        }
    }

    pub fn mips_in_delay_slot(&self) -> bool {
        const CAUSEF_BD: u32 = 1u32 << 31;
        let Some(offset) = self.layout().and_then(|layout| layout.cp0_cause) else {
            return false;
        };
        let Some(end) = offset.checked_add(4) else {
            return false;
        };
        let Some(bytes) = self.buffer.get(offset..end) else {
            return false;
        };
        let mut raw = [0u8; 4];
        raw.copy_from_slice(bytes);
        u32::from_le_bytes(raw) & CAUSEF_BD != 0
    }

    fn layout(&self) -> Option<&'static Layout> {
        self.arch.layout()
    }

    fn read(&self, offset: usize) -> usize {
        let Some(layout) = self.layout() else {
            return 0;
        };
        let Some(end) = offset.checked_add(layout.word) else {
            return 0;
        };
        let Some(bytes) = self.buffer.get(offset..end) else {
            return 0;
        };
        if layout.word == 8 {
            let mut value = [0u8; 8];
            value.copy_from_slice(bytes);
            usize::try_from(u64::from_le_bytes(value)).unwrap_or(0)
        } else {
            let mut value = [0u8; 4];
            value.copy_from_slice(bytes);
            u32::from_le_bytes(value) as usize
        }
    }

    fn write(&mut self, offset: usize, value: usize) {
        let Some(layout) = self.layout() else {
            return;
        };
        let Some(end) = offset.checked_add(layout.word) else {
            return;
        };
        let Some(bytes) = self.buffer.get_mut(offset..end) else {
            return;
        };
        if layout.word == 8 {
            bytes.copy_from_slice(&(value as u64).to_le_bytes());
        } else {
            bytes.copy_from_slice(&(value as u32).to_le_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn call_argument_register_counts_match_supported_abis() {
        assert_eq!(Arch::Arm32.call_argument_registers(), 4);
        assert_eq!(Arch::Arm64.call_argument_registers(), 8);
        assert_eq!(Arch::X86.call_argument_registers(), 0);
        assert_eq!(Arch::X86_64.call_argument_registers(), 6);
        assert_eq!(Arch::Mips.call_argument_registers(), 4);
        assert_eq!(Arch::Mips64.call_argument_registers(), 8);
        assert_eq!(Arch::Riscv64.call_argument_registers(), 8);
    }

    #[test]
    fn mips32_layout_matches_linux_nt_prstatus() {
        assert_eq!(Arch::Mips.register_size(), 45 * 4);
        let mut regs = Regs::new(Arch::Mips);
        regs.set_pc(0x1234_5678);
        regs.set_sp(0x7fff_0010);
        regs.set_return_value(512);
        regs.set_link(0x4000_1000);
        regs.set_pic_function(0x4000_2000);
        assert!(regs.set_argument(0, 11));
        assert!(regs.set_argument(3, 1));

        let b = regs.bytes();
        assert_eq!(
            u32::from_le_bytes(b[40 * 4..41 * 4].try_into().unwrap()),
            0x1234_5678
        );
        assert_eq!(
            u32::from_le_bytes(b[35 * 4..36 * 4].try_into().unwrap()),
            0x7fff_0010
        );
        assert_eq!(u32::from_le_bytes(b[8 * 4..9 * 4].try_into().unwrap()), 512);
        assert_eq!(
            u32::from_le_bytes(b[37 * 4..38 * 4].try_into().unwrap()),
            0x4000_1000
        );
        assert_eq!(
            u32::from_le_bytes(b[31 * 4..32 * 4].try_into().unwrap()),
            0x4000_2000
        );
        assert_eq!(
            u32::from_le_bytes(b[10 * 4..11 * 4].try_into().unwrap()),
            11
        );
        assert!(regs.mips_syscall_error());
        assert!(!regs.mips_in_delay_slot());
        regs.bytes_mut()[43 * 4..44 * 4].copy_from_slice(&0x8000_0020u32.to_le_bytes());
        assert!(regs.mips_in_delay_slot());
    }

    #[test]
    fn mips64_layout_matches_linux_nt_prstatus() {
        assert_eq!(Arch::Mips64.register_size(), 45 * 8);
        let mut regs = Regs::new(Arch::Mips64);
        regs.set_pc(0x1234_5678);
        regs.set_sp(0x7fff_0020);
        regs.set_return_value(512);
        regs.set_link(0x4000_3000);
        regs.set_pic_function(0x4000_4000);
        assert!(regs.set_argument(3, 1));

        let b = regs.bytes();
        assert_eq!(
            u64::from_le_bytes(b[34 * 8..35 * 8].try_into().unwrap()),
            0x1234_5678
        );
        assert_eq!(
            u64::from_le_bytes(b[29 * 8..30 * 8].try_into().unwrap()),
            0x7fff_0020
        );
        assert_eq!(u64::from_le_bytes(b[2 * 8..3 * 8].try_into().unwrap()), 512);
        assert_eq!(
            u64::from_le_bytes(b[31 * 8..32 * 8].try_into().unwrap()),
            0x4000_3000
        );
        assert_eq!(
            u64::from_le_bytes(b[25 * 8..26 * 8].try_into().unwrap()),
            0x4000_4000
        );
        assert!(regs.mips_syscall_error());
        assert!(!regs.mips_in_delay_slot());
        regs.bytes_mut()[37 * 8..38 * 8].copy_from_slice(&0xffff_ffff_8000_0020u64.to_le_bytes());
        assert!(regs.mips_in_delay_slot());
    }

    #[test]
    fn regs_buffer_starts_at_offset_zero_and_is_8_byte_aligned() {
        assert_eq!(std::mem::offset_of!(Regs, buffer), 0);
        assert!(std::mem::align_of::<Regs>() >= 8);
        let regs = Regs::new(Arch::Arm64);
        assert_eq!(regs.bytes().as_ptr() as usize % 8, 0);
    }

    #[test]
    fn arm32_clear_it_state_clears_it_bits_only() {
        let mut regs = Regs::new(Arch::Arm32);
        let cpsr_offset = 16 * 4;
        let initial: u32 = 0x6000_0010 | 0x0600_fc00 | (PSR_T_BIT as u32);
        regs.bytes_mut()[cpsr_offset..cpsr_offset + 4].copy_from_slice(&initial.to_le_bytes());
        regs.clear_it_state();
        let after = u32::from_le_bytes(
            regs.bytes()[cpsr_offset..cpsr_offset + 4]
                .try_into()
                .unwrap(),
        );
        assert_eq!(after, 0x6000_0010 | (PSR_T_BIT as u32));
        assert!(regs.thumb());
    }

    #[test]
    fn regset_capacity_exceeds_every_arch_and_host_compat_rejects_unknown() {
        for arch in [
            Arch::Arm32,
            Arch::Arm64,
            Arch::X86,
            Arch::X86_64,
            Arch::Mips,
            Arch::Mips64,
            Arch::Riscv64,
        ] {
            assert!(arch.register_size() > 0);
            assert!(arch.register_size() < REGS_CAPACITY);
        }
        assert!(!Arch::Unknown.compatible_with_host());
        #[cfg(target_arch = "x86_64")]
        {
            assert!(Arch::X86_64.compatible_with_host());
            assert!(Arch::X86.compatible_with_host());
            assert!(!Arch::Arm64.compatible_with_host());
            assert!(!Arch::Arm32.compatible_with_host());
        }
        #[cfg(target_arch = "aarch64")]
        {
            assert!(Arch::Arm64.compatible_with_host());
            assert!(Arch::Arm32.compatible_with_host());
            assert!(!Arch::X86_64.compatible_with_host());
            assert!(!Arch::X86.compatible_with_host());
        }
    }
}

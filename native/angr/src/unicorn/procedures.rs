//! Procedures that run natively in place of a SimProcedure of angr.

use super::state::State;
use super::uc::*;

// this is a shitshow; will need some notion of "calling convention"
fn arg(state: &State, idx: u64) -> u64 {
    if state.arch != UC_ARCH_X86 {
        return 0;
    }
    if state.unicorn_mode == UC_MODE_32 {
        let esp = state.reg_read_u32(UC_X86_REG_ESP);
        let mut res = [0u8; 4];
        state.mem_read(esp.wrapping_add((1 + idx as u32) * 4) as u64, &mut res);
        u32::from_ne_bytes(res) as u64
    } else {
        let rsp = state.reg_read_u64(UC_X86_REG_RSP);
        let mut res = [0u8; 8];
        state.mem_read(rsp.wrapping_add((1 + idx) * 8), &mut res);
        u64::from_ne_bytes(res)
    }
}

fn ret(state: &State, val: u64) {
    if state.arch != UC_ARCH_X86 {
        return;
    }
    if state.unicorn_mode == UC_MODE_32 {
        let esp = state.reg_read_u32(UC_X86_REG_ESP);
        let mut ret_addr = [0u8; 4];
        state.mem_read(esp as u64, &mut ret_addr);
        state.reg_write(UC_X86_REG_ESP, esp.wrapping_add(4) as u64);
        state.reg_write(UC_X86_REG_EIP, u32::from_ne_bytes(ret_addr) as u64);
        state.reg_write(UC_X86_REG_EAX, val);
    } else {
        let rsp = state.reg_read_u64(UC_X86_REG_RSP);
        let mut ret_addr = [0u8; 8];
        state.mem_read(rsp, &mut ret_addr);
        state.reg_write(UC_X86_REG_RSP, rsp.wrapping_add(8));
        state.reg_write(UC_X86_REG_RIP, u64::from_ne_bytes(ret_addr));
        state.reg_write(UC_X86_REG_RAX, val);
    }
}

pub fn ucproc_malloc(state: &mut State) {
    let mut size = arg(state, 0);
    loop {
        size = size.wrapping_add(1);
        if size % 0x10 == 0 {
            break;
        }
    }
    let result = state.heap_base;
    state.heap_base = state.heap_base.wrapping_add(size);
    ret(state, result);
}

pub fn ucproc_memset(state: &mut State) {
    let dst = arg(state, 0);
    let src = arg(state, 1);
    let size = arg(state, 2);
    let bigbuf = [src as u8; 0x1000];
    state.handle_write(dst, size as i32, true, false);
    if state.stopped {
        return;
    }
    let mut i = 0;
    while i < size {
        let chunksize = (size - i).min(0x1000);
        // NOTE: every chunk is written to dst, as in the original C++ implementation, so that only the first page of a
        // longer memset is set.
        state.mem_write(dst, &bigbuf[..chunksize as usize]);
        i += 0x1000;
    }
    ret(state, dst);
}

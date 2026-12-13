//! Ferrodora adapted the `csreg` table from Ghidra's `riscv.reg.sinc` into
//! a Rust lookup by word offset, omitting unnamed registers.
pub(super) fn name(address: u64) -> Option<&'static str> {
    Some(match address {
        0x001 => "fflags",
        0x002 => "frm",
        0x003 => "fcsr",
        0x041 => "uepc",
        0x141 => "sepc",
        0x341 => "mepc",
        0x7b0 => "dcsr",
        0x7b1 => "dpc",
        0x7b2 => "dscratch0",
        0x7b3 => "dscratch1",
        _ => return None,
    })
}

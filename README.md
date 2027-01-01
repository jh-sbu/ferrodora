# Ferrodora

Ferrodora is an early Rust port of Ghidra. It inspects binaries headlessly
and lifts instructions across 39 processor modules without external Rust
dependencies.

```sh
cargo run -- info /path/to/program
cargo run -- decompile tests/parity/fixtures/relative.elf
cargo run -- read /path/to/program 0x401000 64
cargo run -- symbols /path/to/elf
cargo run -- symbols /path/to/library.dll
cargo run -- tls /path/to/program.exe
cargo run -- clr tests/parity/fixtures/clr.pe
cargo run -- load-config tests/parity/fixtures/config64.pe
cargo run -- load-config --tables tests/parity/fixtures/nested.pe
cargo run -- read --pe-base 0x500000 tests/parity/fixtures/metadata.pe 0x501010 8
cargo run -- read --fixup-base 0x10000 tests/parity/fixtures/fixups.o 0x10000 16
cargo run -- certificates tests/parity/fixtures/certificates.pe
cargo run -- debug /path/to/program.exe
cargo run -- resources tests/parity/fixtures/tables.pe
cargo run -- exceptions tests/parity/fixtures/tables.pe
cargo run -- imports /path/to/program.exe
cargo run -- imports --delay /path/to/program.exe
cargo run -- imports --bound /path/to/program.exe
cargo run -- relocations /path/to/elf
cargo run -- info /path/to/universal-macho
cargo run -- info --slice 0 /path/to/universal-macho
cargo run -- read --reloc-base 0x10000 object.o 0x10000 16
cargo run -- info --raw 0x8000 image.bin
cargo run -- read --raw 0x8000 image.bin 0x8000 16
cargo test --offline
```

`info` identifies ELF32/64, PE32/PE32+, and thin or universal Mach-O. It
reports executable metadata and the address map, or lists the slices in a
universal container. Pass a zero-based `--slice INDEX` to inspect or read an
individual Mach-O image. Its mapped file offsets are relative to the slice.
`read` prints bytes at virtual addresses and reads across adjacent blocks,
zero-fills mapped tails, and reports gaps or overlapping mappings. The
`symbols` and `relocations` commands list ELF symbol and relocation records,
including expanded RELR offsets. Addresses and lengths accept decimal or
hexadecimal with a `0x` prefix. Raw imports use the supplied base.

Executable ELF images use `PT_LOAD` segments. Relocatable ELF objects use
synthetic addresses for allocated sections in table order, aligned from
`0x10000` by default. MSP430 and MSP430X objects start at `0x1000` in
byte-addressed spaces of 16 and 32 bits respectively, matching Ghidra's
language definitions. Use `--reloc-base` to change the starting address.
AVR relocatable objects place code in the default space, using byte offsets,
and place data in space 1. For example, `read object.o
1:0x100 2` reads data. dsPIC30F ELF32 objects use 24-bit word-addressed ROM and 16-bit
RAM in space 1 at `0x1000`. Each RAM byte has one zero padding byte on disk.
RAM section sizes are halved on import, including BSS. Both split-space loaders
require zero section addresses. Other mappings use original bytes and zero-filled
sections. Symbols and relocations retain their file values. The relocatable
map rejects allocated TLS and compressed sections.

For little-endian x86-64 ELF objects, `info` and `read` accept `--fixup-base BASE`
to place sections and apply static RELA fixups. The Rust entry point is
`Program::from_elf_relocated`. It supports R_X86_64_64, PC64, PC32, directly
resolved PLT32, 32 and 32S. Unresolved strong references, unsupported fixups
in allocated sections and writes crossing section boundaries fail import.
`--reloc-base` continues to place sections without applying fixups.

PE reports file and section alignment, directory RVAs, and file offsets for
unambiguously backed ranges. The certificate directory stores a file offset
directly. PE maps aligned headers and sections at its preferred image base.
Directory payloads require both declared and effective file-backed ranges. Zero
alignment leaves values unchanged. `Pe::parse` validates declared ranges strictly.
CLI commands and program imports use `Pe::parse_recovering`. They clip header
padding and raw tails to EOF, cap directory counts at 16 and the space available,
and substitute virtual size for negative signed raw sizes. Missing raw pointers
yield zero-filled mappings. Recovery keeps complete section headers before
EOF or the first known raw payload. When EOF interrupts the table, sections
whose data never arrived have zero file-backed bytes and read as zeroes.
`info` reports recovery warnings. A missing first declared section header,
a raw start beyond EOF with an intact table and an overflowing layout still
fail import. For PE, `symbols` lists
export RVAs, ordinals, aliases, and forwarder strings.
`relocations` lists PE base relocation types and HIGHADJ companions.

For PE, `info` and `read` accept `--pe-base BASE` to rebase the mapped image.
`Program::from_pe_at` applies HIGH, LOW, HIGHLOW, HIGHADJ and PE32+ DIR64
fixups in order, skipping ABSOLUTE padding. Rebasing fails if relocations
are stripped, missing, malformed or unsupported, or a target is unreadable.
`image_base` remains the preferred base. `load_base` shows a different
mapping base. File contents and preferred-base imports remain unchanged.

`imports` lists regular PE import libraries and their IAT slot RVAs, names and
hints, or ordinals. The command escapes names for display and produces no
output when the import directory is absent. It uses the declared file-backed
directory range.
`imports --delay` lists delay-loaded libraries, their descriptor timestamps and
IAT slots, with names and hints or ordinals. `imports --bound` lists bound
libraries, descriptor timestamps and any forwarder libraries and their
timestamps. Timestamps are hexadecimal. Libraries without entries or
forwarders still appear; absent directories produce no output. Names use the
same escaping as regular imports.

For PE32 and PE32+, `tls` lists the thread-local storage template bounds,
index address, callback table address, zero-fill byte count, and characteristics.
It prints each callback in table order. All addresses are preferred virtual
addresses. The callback table must be file-backed through its null terminator.
An absent TLS directory produces no output.

`load-config` lists load configuration fields in file order through the declared
structure size. It reads PE32 and PE32+ fields through UmaFunctionPointers.
The Rust API preserves unknown extension bytes. Use `load-config --tables`
or `Pe::load_config_tables` to follow SafeSEH, Guard CF, address-taken IAT,
long-jump, EH continuation and lock prefix tables. Guard CF entries retain
extra flag bytes. The API also exposes version 1 and 2 dynamic relocation
records with their symbol-specific payloads. These records are inspected only.

`clr` reads the COR20 runtime version, flags, entry point, metadata version
string, stream offsets and sizes, and table row counts from #~ and #- streams.
`Pe::clr` exposes the header directories and borrowed stream payloads.
Individual managed type definitions and IL bodies are outside this scope.

`certificates` lists file offsets, lengths, revisions and types of WIN_CERTIFICATE
records. The Rust API exposes payloads without inter-record padding. This
command does not verify signatures.

`debug` lists PE32 and PE32+ debug directory records in file order, including
type, timestamp, version, characteristics, data size, RVA and raw file offset.
The Rust API reads payloads separately with `PeDebugEntry::payload` so that a
file-only payload can live beyond the mapped sections.

`resources` walks the PE32 or PE32+ resource tree in file order. Each leaf
shows its path (typically type, name and language), data RVA, byte count,
code page and reserved field. Quoted UTF-16 names distinguish strings from
numeric IDs. `Pe::resources` preserves directory headers and empty branches.
`PeResourceData::payload` resolves the payload separately against the image.
The parser rejects cycles, paths deeper than 32 directories and expansion of
directory tables and names beyond four times the declared directory size.

`exceptions` lists runtime functions in table order. AMD64 entries show the
begin RVA, exclusive end RVA and unwind RVA. ARM32 and ARM64 entries retain
the original begin RVA and raw unwind word, which may encode packed data.
Other machine layouts are unsupported. The command does not interpret unwind
programs. Both commands print nothing for an absent directory.

Thin Mach-O maps segments and skips the page-zero guard.

## Lift an instruction

```sh
cargo run -- lift tests/parity/fixtures/flow.elf 0x401000
cargo run -- lift --slice 1 tests/parity/fixtures/sample.fat 0x3000
cargo run -- lift --raw 0x1000 image.bin 0x1000
cargo run -- lift --raw-x86-64-compat32 0x1000 image.bin 0x1000
cargo run -- lift --raw-x86-32 0x1000 image.bin 0x1000
cargo run -- lift --raw-x86-32-smm 0x1000 image.bin 0x1000
cargo run -- lift --raw-x86-16-protected 0x1000 image.bin 0x1000
cargo run -- lift --raw-x86-16-real 0x10000 image.bin 0x10000
cargo run -- lift --raw-aarch64 0x1000 arm64.bin 0x1000
cargo run -- lift --raw-aarch64-be 0x1000 arm64be.bin 0x1000
cargo run -- lift --raw-aarch64-le-ilp32 0x1000 arm64ilp32.bin 0x1000
cargo run -- lift --raw-aarch64-apple 0x1000 arm64amx.bin 0x1000
cargo run -- lift --raw-arm32 0x1000 arm.bin 0x1000
cargo run -- lift --raw-thumb 0x1000 thumb.bin 0x1000
cargo run -- lift --raw-arm-v8-be 0x1000 armbe.bin 0x1000
cargo run -- lift --raw-arm-v8m-le 0x1000 arm8m.bin 0x1000
cargo run -- lift --raw-riscv32 0x1000 rv32.bin 0x1000
cargo run -- lift --raw-riscv32-andestar-v5 0x1000 andestar.bin 0x1000
cargo run -- lift --raw-riscv64 0x1000 rv64.bin 0x1000
cargo run -- lift --raw-mips32-be 0x1000 mips.bin 0x1000
cargo run -- lift --raw-mips32-le 0x1000 mipsel.bin 0x1000
cargo run -- lift --raw-ti-msp430 0x1000 msp430.bin 0x1000
cargo run -- lift --raw-ti-msp430x 0x1000 msp430x.bin 0x1000
cargo run -- lift --raw-avr32 0x1000 avr32.bin 0x1000
cargo run -- lift --raw-avr8 0x2000 avr8.bin 0x2000
cargo run -- lift --raw-pic16f 0x400 pic16f.bin 0x400
cargo run -- lift --raw-pic18 0x1000 pic18.bin 0x1000
cargo run -- lift --raw-dspic30f 0x1000 dspic30f.bin 0x1000
cargo run -- lift --raw-6502 0x1000 m6502.bin 0x1000
cargo run -- lift --raw-65c02 0x1000 m65c02.bin 0x1000
cargo run -- lift --raw-68000 0x1000 m68k.bin 0x1000
cargo run -- lift --raw-coldfire 0x1000 coldfire.bin 0x1000
cargo run -- lift --raw-8048 0x400 i8048.bin 0x400
cargo run -- lift --raw-8051 0x1000 i8051.bin 0x1000
cargo run -- lift --raw-80251 0x401000 i80251.bin 0x401000
cargo run -- lift --raw-8085 0x1000 i8085.bin 0x1000
cargo run -- lift --raw-bpf 0x401000 bpf.bin 0x401000
cargo run -- lift --raw-cp1600 0x2000 cp1600.bin 0x2000
cargo run -- lift --raw-cr16c 0x401000 cr16c.bin 0x401000
cargo run -- lift --raw-data-le 0x401000 data.bin 0x401000
cargo run -- lift --raw-data-be 0x401000 data.bin 0x401000
cargo run -- lift --raw-dalvik 0x401000 classes.dex 0x401000
cargo run -- lift --raw-hcs08 0x2000 hcs08.bin 0x2000
cargo run -- lift --raw-hcs12 0x401000 hcs12.bin 0x401000
cargo run -- lift --raw-hexagon 0x401000 hexagon.bin 0x401000
cargo run -- lift --raw-jvm 0x401000 jvm.bin 0x401000
cargo run -- lift --raw-loongarch64-f64 0x401000 loongarch64.bin 0x401000
cargo run -- lift --raw-m16c60 0x401000 m16c60.bin 0x401000
cargo run -- lift --raw-m8c 0x1000 m8c.bin 0x1000
cargo run -- lift --raw-6809 0x1000 m6809.bin 0x1000
cargo run -- lift --raw-mcs96 0x1000 mcs96.bin 0x1000
cargo run -- lift --raw-nds32-le 0x401000 nds32.bin 0x401000
cargo run -- lift --raw-pa-risc 0x401000 parisc.bin 0x401000
cargo run -- lift --raw-sparc32 0x401000 sparc32.bin 0x401000
cargo run -- lift --raw-sparc64 0x401000 sparc64.bin 0x401000
cargo run -- lift --raw-sh2a 0x401000 sh2a.bin 0x401000
cargo run -- lift --raw-superh4-le 0x401000 sh4.bin 0x401000
cargo run -- lift --raw-ebpf-le 0x401000 ebpf.bin 0x401000
cargo run -- lift --raw-v850 0x401000 v850.bin 0x401000
cargo run -- lift --raw-xtensa-le 0x401000 xtensa.bin 0x401000
cargo run -- lift --raw-z80 0x1000 z80.bin 0x1000
cargo run -- lift --raw-tricore 0x401000 tricore.bin 0x401000
cargo run -- lift --raw-toy-be-32 0x401000 toy.bin 0x401000
cargo run -- lift --raw-mips32-be-16e 0x1000 mips16e.bin 0x1000
cargo run -- lift --raw-mips32-be-r6 0x1000 mipsr6.bin 0x1000
cargo run -- lift --raw-mips64-be 0x1000 mips64.bin 0x1000
cargo run -- lift --raw-mips64-le 0x1000 mips64el.bin 0x1000
cargo run -- lift --raw-mips64-be-32addr 0x1000 mips64n32.bin 0x1000
cargo run -- lift --raw-powerpc32 0x1000 ppc32.bin 0x1000
cargo run -- lift --raw-powerpc32-le 0x1000 ppc32le.bin 0x1000
cargo run -- lift --raw-powerpc32-be-e500 0x1000 ppce500.bin 0x1000
cargo run -- lift --raw-powerpc64 0x1000 ppc64.bin 0x1000
cargo run -- lift --raw-powerpc64-le 0x1000 ppc64le.bin 0x1000
cargo run -- lift --raw-powerpc64-be-a2alt 0x1000 ppca2.bin 0x1000
cargo run -- lift tests/parity/fixtures/interwork.o 0x1000c
```

`lift` prints the length, assembly and ordered p-code for one instruction.
The CLI and `analysis::lift` select the processor from ELF, PE or Mach-O,
including the selected slice of a universal binary. Raw input defaults to
x86-64. Use the flags above or pass an `Architecture` to `analysis::lift_raw`.
Instructions must fit in one executable block. A32 and A64 require four-byte
alignment. Thumb and Thumb-2 use two or four bytes at even addresses.
RISC-V accepts compressed and full-width instructions at even addresses.
The x86-64 limit is 15 bytes.

For little-endian ARM ELF32, the initial mode follows section mapping symbols
(`$a` for ARM, `$t` for Thumb, `$d` for data), then function symbols, then
the entry point's low bit. For PE32 with machine ID ARM (`0x1c0`), an odd
entry RVA selects Thumb as the initial mode and an even RVA selects A32.
Thumb (`0x1c2`) and ARMNT (`0x1c4`) images always start in Thumb mode.
ARM Mach-O defaults to A32. Supply an aligned instruction address.
For a tagged function pointer, `analysis::LiftContext::arm_pointer` returns
the mode and aligned address.

Each standalone lift starts in the selected mode's default context. To decode
a sequence, use `LiftContext::lift` and pass the instruction's
`fallthrough_context` to the next lift. This preserves Thumb IT conditions
and link-register state. Use `target_context` for a direct branch or call,
including BLX, which switches modes at the destination. Indirect exchanges
require a known target pointer to determine the mode.

For MIPS delayed transfers, supply both the instruction and its delay slot in
the same block (4 bytes in standard mode, or 2/4 bytes in MIPS16e mode). The
reported length is the first instruction's length. The p-code includes the slot
at the position specified by SLEIGH, including `ext_delay` context committed to
MIPS16e slots and `ISA_MODE` target context on `jalx`. Function analysis counts
the slot in the block range and follows the transfer without lifting the slot
twice. Truncated or nested delay slots are rejected. All 22 MIPS variants
(MIPS32/MIPS64 default, MIPS16e, microMIPS, Release 6, and 32-bit-addressed
MIPS64 in both byte orders) are supported.

The native Rust interpreter embeds the pinned Ghidra SLEIGH tables. No Ghidra
installation or JVM is needed to build or run Ferrodora. ELF selection checks
the machine, class and byte order. The [lifting comparisons](tests/parity/README.md#instruction-lifting)
matched Ghidra on these samples.

| Processor | Ghidra language | Inputs |
| --- | --- | ---: |
| x86 | `x86:LE:64:default`, `x86:LE:64:compat32`, `x86:LE:32:default`, `x86:LE:32:System Management Mode`, `x86:LE:16:Protected Mode`, `x86:LE:16:Real Mode` | 492,301 |
| AArch64 | All 5 `AARCH64:*` variants (`v8A` LE/BE, `ilp32` LE/BE, `AppleSilicon`) | 457,169 |
| ARM | All 22 `ARM:*` variants (v4–v8, T/Thumb, Cortex, v8-m, LE/BE/LEBE) | 1,835,698 |
| RISC-V | All 12 `RISCV:*` variants (RV32/RV64 default, `AndeStar_v5`, RV32I/IC/IMC/G/GC, RV64I/IC/G/GC) | 835,818 |
| MIPS | All 22 `MIPS:*` variants (32/64-bit, default, 16e, micro, R6, 64-32addr, BE/LE) | 1,442,364 |
| PowerPC | All 23 `PowerPC:*` variants (32/64-bit, default, 4xx, QUICC, MPC8270, e500, e500mc, 64-32addr, A2, A2ALT, VLE, BE/LE) | 1,507,615 |
| TI MSP430 | Both `TI_MSP430` / `TI_MSP430X` variants (16-bit and 20-bit/32-bit) | 85,863 |
| Atmel | All 5 `avr32` / `avr8` variants (`avr32:BE:32`, `avr8` default/extended/atmega256/xmega) | 270,065 |
| PIC | All 13 `PIC-12/16/17/18/24` and `dsPIC30F/33` variants | 556,008 |
| 6502 | Both `6502` / `65C02` variants (`6502:LE:16:default`, `65C02:LE:16:default`) | 7,770 |
| 68000 | All 5 `68000:BE:32:*` variants (`default`/68040, `MC68030`, `MC68020`, `Coldfire`, `CPU32`) | 327,905 |
| 8048 | `8048:LE:16:default` (`CODE`, `INTMEM`, `EXTMEM`, `PORT`, `DBF` banking) | 3,885 |
| 8051 | All 5 `8051`/`80251`/`80390`/`mx51`/`cip-51` variants | 27,102 |
| 8085 | `8085:LE:16:default` (`ram`, `io`) | 3,885 |
| BPF | `BPF:LE:32:default` (`ram`, `packet`, `mem`) | 3,876 |
| CP1600 | `CP1600:BE:16:default` (word-addressed 16-bit BE `ram`) | 4,141 |
| CR16 | `CR16C:LE:16:default` (16/32/48-bit CompactRISC) | 65,581 |
| DATA | Both `DATA:LE:64:default` and `DATA:BE:64:default` data-only languages | 8,212 |
| Dalvik | All 13 `Dalvik:LE:32:*` DEX/ODEX variants (`default` through `DEX_Android13`) | 50,562 |
| HCS08 | All 6 `HC05`/`HC08`/`HCS08` variants (`default` and MCU sub-variants) | 25,870 |
| HCS12 | All 4 `HC-12`/`HCS-12`/`HCS-12X`/`HCS12` variants (16-bit and 24-bit paged) | 20,660 |
| Hexagon | `Hexagon:LE:32:default` (Qualcomm Hexagon V69 QDSP6 32-bit LE) | 4,141 |
| JVM | `JVM:BE:32:default` (Java Virtual Machine 32-bit BE bytecode) | 4,397 |
| Loongarch | All 4 `Loongarch:LE:{32,64}:{ilp32f,ilp32d,lp64f,lp64d}` variants | 16,564 |
| M16C | Both `M16C/60:LE:16:default` and `M16C/80:LE:16:default` (24-bit `RAM`) | 8,282 |
| M8C | `M8C:BE:16:default` (Cypress M8C 16-bit BE, `CODE`/`RAM`/`BANK0`/`BANK1`) | 2,597 |
| MC6800 | All 3 variants (`6805:BE:16:default`, `6809:BE:16:default`, `H6309:BE:16:default`) | 18,055 |
| MCS96 | `MCS96:LE:16:default` (Intel MCS-96 16-bit LE microcontroller) | 5,165 |
| NDS32 | Both `NDS32:BE:32:default` and `NDS32:LE:32:default` (16/32-bit BE instructions) | 8,282 |
| PA-RISC | `pa-risc:BE:32:default` (HP PA-RISC 32-bit BE) | 4,141 |
| Sparc | Both `sparc:BE:32:default` and `sparc:BE:64:default` (SPARC V9 32/64-bit BE) | 8,282 |
| SuperH | All 3 variants (`SuperH:BE:32:SH-1`, `SH-2`, `SH-2A`) | 12,423 |
| SuperH4 | Both `SuperH4:BE:32:default` and `SuperH4:LE:32:default` (SH-4 BE/LE) | 8,282 |
| eBPF | Both `eBPF:BE:64:default` and `eBPF:LE:64:default` (64-bit BE/LE) | 8,288 |
| V850 | Both `V850:LE:32:default` and `V850:LE:32:v850e3v5` (32-bit LE) | 8,288 |
| Xtensa | Both `Xtensa:BE:32:default` and `Xtensa:LE:32:default` (32-bit BE/LE) | 8,288 |
| Z80 | All 4 variants (`z80`, `z8401x`, `z180`, `z182`) | 7,360 |
| tricore | All 4 variants (`default`, `tc172x`, `tc176x`, `tc29x`) | 16,576 |
| Toy | All 13 variants (BE/LE 32/64, `posStack`, `wordSize2`, `harvard`, `harvard_rev`, `builder`, `builder.align2`) | 53,871 |

When Ghidra emits `UNIMPLEMENTED`, the lifter preserves that
operation and function analysis stops.

## Decompile a function

`decompile [--abi NAME] FILE [ADDRESS]` writes one C function to standard output.
Omit the address to use the nonzero entry point of an ELF executable,
ELF shared object or PE image. Supply a physical instruction address in
decimal or hexadecimal to select another function or to decompile a
relocatable ELF object or thin Mach-O image.

```sh
cargo run -- decompile tests/parity/fixtures/calls.elf
cargo run -- decompile tests/parity/fixtures/calls.elf 0x401014
```

The first command decompiles the caller. The second selects its helper,
which returns `0x7`. For the same entry, `analyze --c FILE ADDRESS` produces
identical output. In Rust, call `Function::decompile()` to get a `String`
or `Function::write_c(&mut writer)` to stream the C directly.

Use `--abi NAME` before any output option to override the default for
`decompile` or `analyze`. The override applies during analysis, including
register preservation across calls.

| Processor | Default ABI | Other selections |
| --- | --- | --- |
| x86-64 | `win64` on PE32+, otherwise `sysv-amd64` | `win64-thiscall`, `cdecl`, `stdcall`, `msabi`, `syscall`, `process-entry`, `go-abi-internal`, `go-thiscall`, `go-abi0`, `go-gcwrite-batch`, `go-gcwrite-buffered`, `go-duffzero`, `go-duffcopy`, `thiscall` |
| x86-32 | Inferred on PE32, otherwise `x86-cdecl` | `x86-win32-cdecl`, `x86-cdeclf`, `x86-stdcall`, `x86-fastcall`, `x86-thiscall`, `x86-win32-auto`, `x86-regparm1`–`3`, `x86-gcc-thiscall`, `x86-borland-fastcall`, `x86-borland-stdcall`, `x86-borland-cdecl`, `x86-borland-thiscall`, `x86-delphi-thiscall`, `x86-borland-auto`, `syscall`, `process-entry`, Go conventions |
| x86-16 | `x86-16-stdcall-near` | `x86-16-cdecl-near`, `x86-16-stdcall-far`, `x86-16-cdecl-far`, `x86-16-regcall`, `x86-16-thiscall` |
| AArch64 | `aapcs64` | `stdcall`, `thiscall`, `go-abi-internal`, `go-abi0`, `go-gcwrite-batch`, `go-gcwrite-buffered`, `go-duffzero`, `go-duffcopy` |
| ARM32 and Thumb | `aapcs` | `aapcs-softfp`, `apcs-gnu`, `aapcs-win`, `process-entry`, `thiscall` |
| RISC-V | `riscv` | `thiscall` |
| MIPS | `mips-o32`, `mips-o64` or `mips64` by width | `mips-eabi`, `mips-n32`, `mips-o32`, `process-entry`, `thiscall` |
| PowerPC | `ppc32` or `ppc64` by register width | `ppc32-mac`, `ppc64-mac`, `thiscall` |
| MSP430 and MSP430X | `msp430` | `thiscall` |
| SPARC V9 | `sparc` | `sparc-nonwindow` (64-bit), `thiscall` |
| LoongArch | `loongarch` | `thiscall` |
| eBPF | `ebpf` | `thiscall` |
| SuperH (SH-1/2/2A) | `superh` | `thiscall` |
| SuperH4 | `superh4` | `thiscall` |
| V850 | `v850` | `thiscall` |
| 68000 / ColdFire | `m68k` | `m68k-thiscall`, `m68k-register`, `m68k-register-thiscall`, `m68k-standard` |
| TriCore | `tricore` | `thiscall` |
| Xtensa | `xtensa` | `xtensa-call0`, `thiscall` |
| NDS32 | `nds32` | `thiscall` |
| PA-RISC | `pa-risc` | `thiscall` |
| Hexagon | `hexagon` | `thiscall` |
| BPF | `bpf` | `thiscall` |
| CR16C | Inferred (`cr16-auto`) | `cr16-ptrcall2`, `cr16-ptrcall`, `cr16-stdcall`, `cr16-auto`, `thiscall` |
| Z80 (`z80`, `z8401x`, `z180`, `z182`) | `z80-asma` | `z80-asmaf`, `z80-stdcall`, `thiscall` |
| 6502 / 65C02 | `m6502` | — |
| 8085 | `i8085` | — |
| MC6800 (`6805`, `6809`, `H6309`) | `m6805` or `m6809` | `thiscall` (6809/H6309) |
| HCS08 (`HC05`, `HC08`, `HCS08`) | `hc05` or `hcs08` | `thiscall` |
| HCS12 (`HC-12`, `HCS-12`, `HCS-12X`) | `hcs12-asma` or inferred (`hcs12-auto`) | `hcs12-longcall`, `hcs12-xgate`, `hcs12-auto`, `thiscall` |
| M16C (`M16C/60`, `M16C/80`) | `m16c60` or `m16c80` | `thiscall` |
| MCS96 | `mcs96` | `thiscall` |
| M8C | `m8c-fastcall` | `m8c-stdcall` |
| CP1600 | `cp1600` | `thiscall` |
| Atmel (`avr32`, `avr8`) | `avr32` or `avr8-gcc` | `avr8-stackcall`, `avr8-iar`, `avr8-imgcraft`, `thiscall` |
| 8048 | `i8048` | — |
| 8051 (`8051`, `80251`, `80390`, `cip-51`, `mx51`) | `i8051`, `i80251`, `i80390`, `cip51` or `mx51-s3` | `i8051-archimedes-r7`, `i8051-archimedes-a`, `mx51-s2p1`, `thiscall` |
| PIC (`PIC-12/16/17/18/24`, `dsPIC30F/33`) | `pic12`, `pic16c5x`, `pic16`, `pic17`, `pic18` or `pic24-fastcall` | `pic24-stdcall`, `thiscall` |
| Toy (all 13 variants) | `toy` | `toy-stackcall`, `thiscall` |
| Dalvik (all 13 variants) | `dalvik` | `thiscall` |
| JVM | `jvm` | `thiscall` |

On PE32, automatic analysis scores live ECX, EDX and stack inputs against
`x86-stdcall`, `x86-fastcall` and `x86-thiscall` in that order. The first
model wins a tie. Use `--abi` to override an ambiguous choice or to select
`x86-cdecl`, which is outside Ghidra's Windows resolver.
With `x86-cdecl`, the caller removes the arguments. The Windows model
preserves DF and FS_OFFSET in addition to the registers saved under GCC.
Ferrodora uses the immediate operand of a near `RET` to account for callee
cleanup. A bounded scan of direct callees checks that their returns agree.
Unresolved calls and conflicting cleanup leave the stack offset unknown.
Rust callers can use `analysis::analyze_with_convention`.

Use `--abi thiscall` for Ghidra's [shared `__thiscall` aliases](tests/parity/README.md#shared-thiscall-aliases).
The receiver occupies the first argument register, which must match the
target pointer width. In Rust, `Abi::convention` reports the selection and
`Abi::alias_of` identifies the parent model that governs stack layout,
hidden arguments and register preservation. Windows x86-32 uses `x86-thiscall`, and Win64 uses `win64-thiscall`.

To select a RISC-V profile, pass `--language ID` before `--abi` or use
`analysis::analyze_with_language`.
The [supported IDs](tests/parity/targets/riscv.md#execution-modes-and-address-spaces)
include the deprecated profiles. The width must match the ELF class.

```sh
cargo run -- decompile --abi sysv-amd64 tests/parity/fixtures/sysv.elf
cargo run -- decompile --abi thiscall tests/parity/fixtures/typed.elf 0x401016
cargo run -- decompile --abi win64 tests/parity/fixtures/win64.pe
cargo run -- decompile --abi x86-cdecl tests/parity/fixtures/cdecl.elf
cargo run -- decompile --abi x86-cdecl tests/parity/fixtures/cdecl.pe
cargo run -- decompile --abi x86-fastcall tests/parity/fixtures/fastcall.pe
cargo run -- decompile --abi x86-thiscall tests/parity/fixtures/thiscall.pe
cargo run -- decompile --abi aapcs64 tests/parity/fixtures/aapcs64.elf
cargo run -- decompile --abi aapcs tests/parity/fixtures/aapcs.elf
cargo run -- decompile --abi riscv tests/parity/fixtures/rv32.elf
cargo run -- decompile --abi riscv tests/parity/fixtures/rv64.elf
cargo run -- decompile --language RISCV:LE:32:RV32I --abi thiscall tests/parity/fixtures/rv32.elf 0x40104c
cargo run -- decompile --abi mips-o32 tests/parity/fixtures/o32.elf
cargo run -- decompile --abi mips64 tests/parity/fixtures/mips64.elf
cargo run -- decompile --abi ppc32 tests/parity/fixtures/ppc32.elf
cargo run -- decompile --abi ppc64 tests/parity/fixtures/ppc64.elf
cargo run -- decompile --abi msp430 tests/parity/fixtures/msp-abi.elf
cargo run -- decompile --abi sparc tests/parity/fixtures/sparc64.elf 0x401044
cargo run -- decompile --abi loongarch tests/parity/fixtures/la64d.elf
cargo run -- analyze --abi sysv-amd64 --storage tests/parity/fixtures/sysv.elf 0x401000
```

## Analyze and navigate a function

```sh
cargo run -- analyze tests/parity/fixtures/flow.elf 0x401000
cargo run -- analyze tests/parity/fixtures/diamond.elf 0x401000
cargo run -- analyze tests/parity/fixtures/calls.elf 0x401000
cargo run -- analyze tests/parity/fixtures/switch.elf 0x401000
cargo run -- analyze --structure tests/parity/fixtures/diamond.elf 0x401000
cargo run -- analyze --structure tests/parity/fixtures/loop.elf 0x401000
cargo run -- analyze --types tests/parity/fixtures/relative.elf 0x401000
cargo run -- analyze --expressions tests/parity/fixtures/diamond.elf 0x401000
cargo run -- analyze --expressions tests/parity/fixtures/relative.elf 0x401000
cargo run -- analyze --statements tests/parity/fixtures/loop.elf 0x401000
cargo run -- analyze --statements tests/parity/fixtures/calls.elf 0x401000
cargo run -- analyze --c tests/parity/fixtures/loop.elf 0x401000
cargo run -- analyze --c tests/parity/fixtures/relative.elf 0x401000
cargo run -- analyze --dot tests/parity/fixtures/relative.elf 0x401000 > switch.dot
cargo run -- analyze --dot tests/parity/fixtures/loop.elf 0x401000 > loop.dot
cargo run -- project tests/parity/fixtures/diamond.elf 0x401000 diamond.frd
printf 'next\ntaken\nshow\n' | cargo run -- open diamond.frd at-target.frd
cargo run -- open at-target.frd
```

`analyze` accepts a known function entry in a supported ELF, PE or thin Mach-O.
It follows direct jumps and both paths of conditional branches, including
loops and paths that rejoin. It reports reachable ranges, basic blocks,
edges, jump and call references, instruction text and p-code. Each branch
target and conditional fallthrough starts a block. Blocks end at inclusive
byte addresses.
Use `--dot` to export the control-flow graph with assembly in each node.
With Graphviz installed, `dot -Tsvg loop.dot -o loop.svg` renders the example.

The default output uses `edge:START:taken=TARGET` and
`edge:START:fallthrough=NEXT` for conditional blocks. Single edges keep the
`edge:START=DESTINATION` form. In Rust, `Function::blocks` maps each start
address to a `BasicBlock` with `end`, `jump`, `fallthrough` and `switch` fields.
`BasicBlock::successors()` yields distinct destinations in jump-first order.

Each known call produces a `call:SITE=TARGET` reference. In Rust,
`Function::calls()` yields `(site, target)` pairs in address order. For example,
`calls.elf` calls the helper at `0x401014` from both `0x401000` and `0x401009`.
Analysis assumes calls return and continues at the return site after any
delay slot. A call can occur inside a basic block. The graph shows only
control flow within the caller. Call targets may be unmapped.
Use [`callgraph`](#discover-functions-and-export-a-call-graph) to follow
known calls, or `analyze` with a callee's entry to inspect its instructions.

Use `analyze --structure` or `Function::structure()` to recover control-flow
regions after computed jumps stabilize. The pass follows local edges, including
switch destinations. It leaves the original blocks and branch directions intact.

- `idom` and `ipdom` give the immediate dominator and post-dominator when
  there is a real parent block. The Rust trees expose `parent`, `contains`
  (inclusive ancestry) and `subtree`. Returns and unresolved jumps lead to
  a hidden exit. Each block with no path to a terminal also leads to that
  exit, so an endless alternative cannot force a false join.
- `loop:HEADER:latches` lists the sources of back edges to a dominating
  header. `enclosing-loop:BLOCK` identifies the nearest enclosing header,
  or the outer loop for a nested header. In Rust, `loop_body` includes
  nested loops and `loop_exits` yields all edges leaving the body.
- `if:HEAD:taken` and `if:HEAD:fallthrough` identify nonempty arms. Each
  arm consists of its entry and that entry's dominator subtree descendants.
  An edge directly to `if:HEAD:join` has no arm. Independent exits have
  no join. Branches with side entries or crossing arms stay in the CFG
  without an inferred conditional region.

For example, the branch in `diamond.elf` has two arms and a shared return.

```text
if:401000:taken=40100c
if:401000:fallthrough=401004
if:401000:join=401011
```

Use `cargo run -- analyze --ssa tests/parity/fixtures/arithmetic.elf 0x401000`
to inspect register and temporary definitions, operands, users and folded
values. Storage uses the numeric space ID, hexadecimal offset and byte size.
`Function::ssa` exposes the same graph in Rust. Each operation has a value ID,
including stores and transfers. Phi operands identify the incoming block
or external entry. A temporary belongs to one instruction.

Use `analyze --types` or `Function::types()` to inspect parameter types, the
common ABI return type and the type of each SSA value with storage. For
example, `arg0 unsigned:4` in `relative.elf` is a four-byte argument used
in an unsigned comparison. The suffix always gives the machine width in
bytes. A `pointer(space=0,access=4):8` is an eight-byte address used for
four-byte RAM accesses. Mixed access widths leave out `access`. The Rust
`Types` result indexes `parameters` by argument number and `values` by SSA
ID. A missing `return_type` means no ABI result was recovered.

The pass follows copies, register and memory joins, and exact reaching
stores. Live comparisons, shifts, extensions and division supply signedness
evidence. Predicate results remain boolean through widening and joins with
zero or one. A branch test alone cannot narrow an arbitrary integer to a
boolean. Stack addresses and memory accesses identify pointers, including
bases with constant displacements or scaled indexes. Conflicting or absent
evidence produces `unknown`. Inference is local to one function and does
not recover structure layouts or callee prototypes.

Use `analyze --expressions` or `Function::expressions()` to follow the values
used by control transfers, memory operations, calls and ABI returns. For
example, the branch and result in `diamond.elf` reduce to these expressions.

```text
0x401002.0 CBRANCH(0x40100c:8, INT_EQUAL:1(arg0:4, 0x0:4))
0x401011 result = 0x2a:8
```

The suffix gives the width in bytes. Here the branch tests the first
parameter against zero at 32 bits, and the function returns 42 at 64 bits.
`result` is the ABI value. The p-code `RETURN` operand is the destination
address for the machine return.

The pass folds constants, simplifies comparisons and redundant register
views, removes copies and unused flag computations, and inlines single-use
arithmetic. Shared computations and loop-carried phi nodes use `%ID` names
from the original SSA. Phi inputs retain their predecessor labels.
Loads, stores, calls, potentially trapping integer division and opaque
operations stay at their instruction and p-code index. A known stack value
can replace a load's result while the read remains visible. At calls,
`may-read` lists possible reaching register definitions. Multiple definitions
may reach the same register on different paths.

Use `analyze --statements` or `Function::statements()` to recover assignments,
calls and returns in each basic block. Local names use `v` followed by a
value ID. Declarations give the width in bytes. Shared computations and
live results of memory reads and other effects get locals at their defining
operations. Calls retain possible register inputs. A `CallResult` names an
observed view of the ABI result register after the call. The callee's
prototype is still unknown. The printed `return` shows the recovered ABI
value, if present. The Rust API also retains the machine return transfer.

Register and memory phi nodes become assignments on incoming edges.
For example, in `loop.elf` the first edge into the loop sets `v2 = arg0:4`.
The loop tests `v2` before its back edge updates `v2 = INT_SUB:4(v2, 0x1:4)`.
The exit edge leaves `v2` unchanged. In Rust, `Statements::edges` is keyed by
`(Some(predecessor), successor)`, with `(None, entry)` for the initial
invocation. Run only the selected edge's assignments, in list order.
Scratch locals preserve old values when updates depend on one another.
This intermediate representation retains p-code for branches and effects.

The [C emitter](#decompile-a-function) uses `if` and `else` for conditional regions, `while` for header
tests and endless loops, and `do`/`while` for latch tests. When a loop has
back-edge assignments, it saves the test result before updating the locals.
Shared tails appear once. Labels and `goto` preserve unstructured transfers
and bound the nesting depth on large graphs.

The absolute and relative jump-table fixtures produce the same switch.
Cases with a shared target use consecutive labels. An unsigned range check
becomes the default arm only when it tests the same selector and bound
and the path to dispatch has no other work. If the selector cannot be
recovered, the switch uses the computed destination and address labels.

The emitter uses recovered types for parameters, locals and returns. It
uses `_Bool` for proven predicates, fixed-width integers from `<stdint.h>`
for scalars, and C pointers for native-width RAM addresses. The pointee
type reflects access width only. Mixed or unknown widths use `void *`.
Other spaces and uncertain scalar types retain their machine widths.
Pointer arithmetic uses `uintptr_t` to preserve byte displacements. Memory
helpers must accept both pointer and integer addresses. External calls and
machine inputs need declarations from the surrounding program. Calls omit
unconfirmed arguments. Memory operations use helpers such as `load32` and
`store64`. Unresolved transfers use `call_indirect` or a nonreturning
`jump_indirect`. Unknown values, unusual widths and operations without a
direct C translation use symbolic names or helpers. These functions need
target-specific definitions to compile and execute.

Integer arithmetic, bit operations, comparisons, extensions and reads of
initialized, read-only image bytes can produce constants up to 64 bits.
Stack pointer offsets relative to function entry propagate through copies,
frame pointers and arithmetic, including ABI `extrapop` adjustments across
calls. Demand-driven memory SSA tracks stack slots and mutable global
addresses across blocks, joins and loops, forwarding store-to-load values
and sub-width extracts while clobbering globals on unknown stores and
clobbering stack slots below the call stack pointer (or the whole frame when
a stack address escapes). Under the supported calling conventions, calls preserve
callee-saved registers and clobber volatile registers. Unknown ABIs clobber
all registers. Partial writes invalidate wider aliases, and predicated writes
or unsupported computations remain unknown. A constant must agree across
incoming paths, including loop back edges. The analyzer prints a C return
statement when all reachable returns agree on a known ABI result. It does not reconstruct C calls, loops or conditionals.

Use `analyze --frame` (`Function::frame`) to inspect stack bounds, balance,
escape status and classified stack slots (`local`, `param`, `return-address`,
`saved-register`). Use `analyze --signature` (`Function::signature`) to
inspect the selected calling convention, recovered register and stack
parameters, return presence, preserved callee-saved registers and stack-saved
register slots. Use `analyze --storage` (`Function::write_storage`) for physical
locations in the form `space:hex-offset:byte-width`. Stack offsets are relative
to the entry stack pointer. A predicate occupies the least significant
byte of the return register even when the full register appears in
`--signature`. Narrow arguments also use the least significant bytes.
On big-endian targets these bytes have the highest register addresses.

`Function::indirect` records computed transfers separately from the raw lift.
SSA constants can resolve register and read-only memory targets, including
ARM exchanges with a known destination mode. Computed jumps extend the CFG
and split blocks. Analysis revisits the target after discovering new paths
and withdraws the edge if incoming values disagree. An unknown call prints
`call:SITE=?` and continues at the return site. An unknown jump prints
`jump:SITE=?` and ends the path. An undecodable computed destination prints
`unresolved-jump:SITE=TARGET`. Either unresolved jump suppresses the
function's constant return. `next` follows a resolved jump.

For a switch, `Indirect::Table` retains one target per zero-based table slot.
The dispatch instruction starts a block. `BasicBlock::switch` lists distinct
destinations in ascending order, and the default path stays on the range
guard. In `switch.elf`, slots 0 and 2 share a destination.

```text
edge:401007:switch=40100e,401014,40101a
table:401007=402000:8:4
case:401007:0=40100e
case:401007:1=401014
case:401007:2=40100e
case:401007:3=40101a
```

The table record gives the hexadecimal base, entry width in bytes and entry
count. DOT labels each case edge. Recovery recognizes dense absolute pointer
tables and signed offsets added to a constant base. Relative targets wrap
at the addition's width. The analyzer uses the tightest bound it can prove
from a low-bit mask and unsigned guards on the SSA index. It stops looking
for earlier guards at a control-flow join. The analyzer reads at most 4,096
initialized, read-only entries per table and accepts the dispatch only if
every destination decodes. Other patterns remain unresolved. Tests cover
x86-64 ELF and PE32 x86. The same p-code matcher also runs for AArch64
and RISC-V.

Analysis rejects complex flow, overlapping instructions and conflicting
decode contexts at one address. It limits each run to 65,536 decode attempts
and 1,048,576 visits to instructions and table entries across analysis passes.
Use `lift` to inspect individual instructions independently of these limits.

`project` saves a self-contained image and entry. `open` recomputes the analysis
and restores the cursor. Use `show` for the current instruction, `list` for the
function and `next` to follow the sequential instruction or an unconditional
jump. At a call, `next` steps over the call to its return site.
At a conditional branch, `next` follows fallthrough and `taken` follows
the jump. At a switch, `case INDEX` follows a decimal table slot.
Use `go ADDRESS` for a reachable instruction, `home` to return to
the entry and `quit` to exit. Piped scripts stop on errors.
Rust callers can extend the commands through `Project::navigate`.
Supply a new output path to `open` to save the cursor. Both commands refuse
to overwrite files. The FRD2 format stores the entry, cursor and image length
as little-endian u64 values after the magic, then the image. The reader also
accepts FRD1 (entry and image) and starts at the entry.

## Discover functions and export a call graph

```sh
cargo run -- callgraph tests/parity/fixtures/calls.elf
cargo run -- callgraph tests/parity/fixtures/recursive.elf 0x40100b
cargo run -- callgraph --dot tests/parity/fixtures/recursive.elf > calls.dot
```

`callgraph [--dot] FILE [ADDRESS]` starts at the image entry for ELF
executables, ELF shared objects and PE images with a nonzero entry point.
Supply a physical instruction address to choose another root or to analyze
a relocatable ELF object or thin Mach-O image.

Discovery follows direct and resolved indirect calls breadth first, carrying
the target decode context across calls such as ARM BLX to Thumb. It analyzes each entry once
and retains each call site, including repeated and recursive calls. Jumps
stay within the current function. Discovery does not scan for unreferenced
functions. Calls with an unknown address appear as `call:CALLER:SITE=?`
and as dashed nodes in DOT. `CallGraph::unknown_calls()` yields their caller
and site addresses.

For example, the first command finds two functions and two calls to the same
helper. Addresses are hexadecimal and each function lists its inclusive byte
ranges, separated by commas.

```text
root=401000
function:401000=401000-401013
function:401014=401014-401019
call:401000:401000=401014
call:401000:401009=401014
```

`call:CALLER:SITE=TARGET` identifies the caller by its entry. An unmapped,
non-executable or unsupported callee keeps its incoming calls and gets an
`unresolved:TARGET=REASON` record. The same applies if its body overlaps a
previously discovered function. If the first attempt fails, later calls to
that address keep the original reason even if they specify a different mode.
DOT output marks unresolved targets with dashed boxes and labels every edge
with the call site. The command fails if the root is invalid, calls disagree
on the decode context of a recovered function, or the graph exceeds 65,536
instruction decode attempts or 1,048,576 analysis visits.

In Rust, `analysis::discover(&program, root)` returns a `CallGraph` with
`functions` and `unresolved` keyed by address. `CallGraph::calls()` yields
`(caller, site, target)` triples ordered by caller and site. Each recovered
`Function` retains its own instructions, blocks and constant return analysis.

## Reference and comparisons

The source baseline is Ghidra 12.3 DEV, commit
`89a3e1f6f0cf3749f0e894f9dd4cce771955dde7`, mirrored under `ref/ghidra/`.
See [LICENSE](LICENSE) and [NOTICE](NOTICE).

The opt-in [Ghidra comparison corpus](tests/parity/README.md) compares selected
bytes and metadata for raw, ELF, PE, and Mach-O fixtures. Its ELF objects
exercise AVR and dsPIC30F code and data spaces, MSP430 placement, and
big-endian PowerPC alignment and permissions. Universal Mach-O containers
cover x86-64 and ARM64 slices with 32-bit and 64-bit offsets. PE fixtures compare
named export RVAs, bound and delay import metadata, TLS directory fields,
callback addresses, debug records, HIGHLOW relocations, resource paths and data entries,
AMD64 runtime functions, load configuration fields, certificate records and
recovery of truncated and oversized sections. Additional cases cover CLR
streams, nested load configuration tables, a partial section table, PE
rebasing and x86-64 ELF object fixups. Six x86-64 programs compare lifting,
control flow and constant returns, including a branch with a shared return,
a countdown loop, integer arithmetic and two direct calls to one helper.
Two more programs compare absolute and relative jump tables, including
duplicate destinations. The runner compares [normalized C signatures,
bodies and ABI storage](tests/parity/README.md#decompiled-c) across all calling
conventions and resolvers implemented in `src/analysis/abi.rs`, covering all
compiler specs for x86 (16/32/64-bit), AArch64, ARM, RISC-V, MIPS, PowerPC,
MSP430, SPARC, LoongArch, eBPF, SuperH, SuperH4, V850, 68000/ColdFire,
TriCore, Xtensa, NDS32, PA-RISC, Hexagon, BPF, CR16C, Z80, 6502, 8085, MC6800,
HCS08, HCS12, M16C, MCS96, M8C, CP1600, Atmel (AVR32/AVR8), 8048, 8051, PIC
(PIC-12 through PIC-24/dsPIC), Toy, Dalvik and JVM.
The suite covers sign extension, predicates, loads, stores, pointer returns and multi-argument
stack passing. Call graph checks cover the caller and helper,
an indirect call through a register and a stripped x86-64 program containing
shared callees, self-recursion and mutual recursion.

The corpus currently contains **1,006 comparison cases** against the local
Ghidra 12.3 DEV build from December 13, 2026 (including loader, lifting,
control-flow, call-graph and decompiler checks). The distribution records the
exact source commit above. See the
[parity instructions](tests/parity/README.md#run-against-ghidra-123-dev)
to run the suite with the archive in `ref/ghidra/build/dist/` and JDK 25.

## Port plan

| Milestone | Upstream reference | Acceptance check |
| --- | --- | --- |
| Headless import foundation | `Framework/SoftwareModeling` address model and `Features/Base` loaders | Inspect and read raw, ELF, PE, and thin Mach-O fixtures. Exercise widths, byte orders, truncation, mapping boundaries, and ELF table references. |
| Program model and loader parity | `Framework/SoftwareModeling` and `Features/Base` importers | Compare addresses, sections, symbols, and relocations with Ghidra on a pinned fixture corpus. Cover relocatable objects, PE alignment and directories, universal Mach-O containers, and distinct address spaces. |
| Processor lifting | `Framework/SoftwareModeling` SLEIGH and p-code, and `Processors` | Match instruction text and p-code for a representative language first, then expand to the mirrored language catalog. Check context changes and address-space semantics. |
| Analysis and decompilation | `Features/Base` analyzers and `Features/Decompiler` | Meet the [comprehensive decompiler parity criteria](#comprehensive-decompiler-parity) across architectures, calling conventions, compiler builds and real programs. |
| Projects, UI, and extensibility | `Framework/DB`, `Project`, `Docking`, and feature modules | Verify project persistence and migrations, repeatable headless analysis, interactive code navigation, and extension and scripting interfaces. Track each mirrored module until it has a parity test. |

### Comprehensive decompiler parity

**This milestone remains open.** The [current decompiler checks](tests/parity/README.md#decompiled-c)
compare normalized C signatures, bodies, calling conventions, resolvers and ABI
storage across all compiler specs and applicable selectable conventions for
**all 38 decompilable processor modules** in the pinned Ghidra 12.3 DEV mirror
(every processor module except data-only `DATA`): x86 (16-bit, 32-bit, compat32,
and 64-bit across GCC, Windows, Borland, Delphi and Go), AArch64 (LE/BE,
AppleSilicon, Windows, ILP32 and Go), ARM (v4–v8, softfp, Windows, APCS and
`processEntry`), RISC-V (all 12 profiles), MIPS (32/64-bit LE/BE, EABI, R6,
Windows, `64-32addr` and `processEntry`), PowerPC (32/64-bit LE/BE, Mac, e500,
e500mc, `64-32addr`, Windows and ISA profiles), TI MSP430/MSP430X, SPARC V9
(32/64-bit including `__nonwindowcall`), LoongArch (all four 32/64-bit F/D
profiles), eBPF (LE/BE), SuperH (SH-1/2/2A), SuperH4 (BE/LE/Windows), V850
(`default`/`v850e3v5`), 68000/ColdFire (`68000.cspec` and `68000_register.cspec`),
TriCore (all four variants), Xtensa (LE/BE `__stdcall` and `__call0`), NDS32
(BE/LE), PA-RISC (32-bit BE), Hexagon, BPF, CR16C (`__ptrcall2`, `__ptrcall`,
`__stdcall` and resolver), Z80 (all 4 variants), 6502/65C02, 8085, MC6800
(`6805`/`6809`/`H6309`), HCS08 (`HC05`/`HC08`/`HCS08`), HCS12 (`HC-12`, `HCS-12`,
`HCS-12X` and resolver), M16C (`M16C/60`/`M16C/80`), MCS96, M8C, CP1600, Atmel
(`avr32` and `avr8` GCC/IAR/ImageCraft), 8048, 8051 (`8051`, `80251`, `80390`,
`cip-51`, `mx51`, Archimedes), PIC (`PIC-12/16/17/18/24` and `dsPIC30F/33`),
Toy (all 13 variants), Dalvik (all 13 variants) and JVM, including all applicable
shared `__thiscall` aliases. The initial checks cover integer, Boolean and
pointer values. Step 1 covers all 38 decompilable processor modules.
Step 2 covers [System V AMD64](tests/parity/README.md#system-v-amd64-compiler-matrix),
[x86-32 cdecl](tests/parity/README.md#x86-32-cdecl-compiler-matrix) and
[the cross-compiled targets](tests/parity/README.md#cross-compiled-matrices).
All 180 GCC and Clang builds matched Ghidra across eight C functions per
target at five optimization levels with and without symbols. Other compiler targets,
the broader language and machine feature suite and real-program scaling
remain open. Track decompiler coverage separately by function and target. The target inventories record all 15
[x86](tests/parity/targets/x86.md), 11
[AARCH64](tests/parity/targets/aarch64.md), 49
[ARM](tests/parity/targets/arm.md), 12
[RISCV](tests/parity/targets/riscv.md), 56
[MIPS](tests/parity/targets/mips.md), 31
[PowerPC](tests/parity/targets/powerpc.md), 2
[6502](tests/parity/targets/6502.md), 6
[68000](tests/parity/targets/68000.md), 1
[8048](tests/parity/targets/8048.md), 6
[8051](tests/parity/targets/8051.md), 1
[8085](tests/parity/targets/8085.md), 7
[Atmel](tests/parity/targets/atmel.md), 1
[BPF](tests/parity/targets/bpf.md), 1
[CP1600](tests/parity/targets/cp1600.md), 1
[CR16](tests/parity/targets/cr16.md), 13
[Dalvik](tests/parity/targets/dalvik.md), 6
[DATA](tests/parity/targets/data.md), 2
[eBPF](tests/parity/targets/ebpf.md), 6
[HCS08](tests/parity/targets/hcs08.md), 4
[HCS12](tests/parity/targets/hcs12.md), 1
[Hexagon](tests/parity/targets/hexagon.md), 1
[JVM](tests/parity/targets/jvm.md), 4
[Loongarch](tests/parity/targets/loongarch.md), 2
[M16C](tests/parity/targets/m16c.md), 1
[M8C](tests/parity/targets/m8c.md), 3
[MC6800](tests/parity/targets/mc6800.md), 1
[MCS96](tests/parity/targets/mcs96.md), 2
[NDS32](tests/parity/targets/nds32.md), 1
[PA-RISC](tests/parity/targets/pa-risc.md), 13
[PIC](tests/parity/targets/pic.md), 2
[Sparc](tests/parity/targets/sparc.md), 3
[SuperH](tests/parity/targets/superh.md), 3
[SuperH4](tests/parity/targets/superh4.md), 2
[TI_MSP430](tests/parity/targets/ti_msp430.md), 14
[Toy](tests/parity/targets/toy.md), 4
[tricore](tests/parity/targets/tricore.md), 2
[V850](tests/parity/targets/v850.md), 2
[Xtensa](tests/parity/targets/xtensa.md) and 4
[Z80](tests/parity/targets/z80.md) language and compiler ID pairs and
their selectable conventions.

#### Coverage plan

1. **Inventory targets.** Start with the 202 language IDs in the pinned
   Ghidra mirror. Record each applicable compiler specification and calling
   convention, including execution mode, endianness, address spaces and
   pointer width. Extend the runner first to all conventions in
   [`src/analysis/abi.rs`](src/analysis/abi.rs), then to every remaining target
   where Ghidra can decompile functions. Require an end-to-end comparison
   for each applicable combination. Document evidence for inapplicable
   combinations. Missing Ferrodora support stays open.
2. **Build a compiler matrix.** Pin source, toolchain versions, build flags,
   binary hashes and function entries. Compile the feature suite with GCC
   and Clang at `-O0`, `-O1`, `-O2`, `-O3` and `-Os` wherever supported.
   Include stripped and symbolized builds. Use target-specific toolchains
   or assembly for targets those compilers cannot generate.
3. **Exercise language and machine behavior.** Cover signed and unsigned
   arithmetic, conversions, floating point, pointers, aliasing, arrays,
   structures, unions and bit fields. Include nested branches and loops,
   switches, irreducible flow, direct and indirect calls, recursion, tail
   calls, variadic arguments, stack parameters and aggregate returns.
   Check each applicable feature per ABI and verify that optimized binaries
   still exercise the intended behavior.
4. **Scale to real programs.** Pin at least 2,000 distinct functions from
   at least three redistributable projects across at least three processor
   families. Select and record entries before comparing results. Count
   repeated builds of the same source function once toward this target.

#### Comparison and completion criteria

- Run both tools on identical inputs with recorded analysis settings and
  the [pinned Ghidra revision](#reference-and-comparisons). Check function
  discovery and boundaries, references, CFG edges and call targets. Compare
  parameter and return types, ABI storage and complete decompiled bodies.
  Require deterministic output on repeated Ferrodora runs.
- Document each normalization rule and add a negative test that changes
  behavior. When the normalized bodies differ, test both decompilers' output
  against the original function in an isolated target harness. Compare return values,
  memory writes, ordered external calls and termination on boundary cases
  and reproducible generated inputs. Record seeds and explicit floating-point
  tolerances. Accept a structural difference only with a documented explanation
  and passing semantic checks. Keep inconclusive comparisons open.
- Automate a fast regression suite for changes and the full matrix for
  releases. Publish per-target, ABI, compiler, optimization and feature counts
  for planned, passed, failed, skipped and inconclusive checks. Retain failing
  inputs and diffs. Add a minimized regression case for each confirmed defect.
- Close the milestone when **100% of applicable coverage requirements and
  pinned comparisons pass** in a full run. A missing function, crash, timeout,
  skipped required check or unexplained mismatch blocks completion. Review
  changes to the corpus, exclusions and tolerances alongside the results.

### Current coverage

The headless import foundation and the planned loader checks are implemented
for the pinned corpus. Loader coverage is scoped to the formats, architectures
and relocation types described above. Processor lifting comparisons cover
all six x86 modes (16-bit Real/Protected, 32-bit default/SMM, 64-bit default/compat32),
all 22 ARM variants (v4 through v8, Thumb, Cortex, v8-m, and LE/BE/LEBE byte orders),
all 22 MIPS variants (32/64-bit default, 16e, micro, R6, and 64-32addr in both byte orders),
all 23 PowerPC variants (32/64-bit default, 4xx, QUICC, MPC8270, e500, e500mc, 64-32addr, A2, A2ALT, and VLE in BE/LE),
all 5 AArch64 variants (v8A LE/BE, ilp32 LE/BE, and AppleSilicon),
all 12 RISC-V variants (RV32/RV64 default, AndeStar_v5, and deprecated RV32/RV64 profiles), and
both TI MSP430 variants (16-bit TI_MSP430 and 20-bit/32-bit TI_MSP430X),
all 5 Atmel variants (AVR32 BE and AVR8 default/extended/atmega256/xmega),
all 13 PIC variants (PIC-12/16/17/18/24 and dsPIC30F/33),
both 6502 variants (6502 and 65C02),
all 5 68000 variants (68040, 68030, 68020, ColdFire, and CPU32),
8048 (`8048:LE:16:default`),
all 5 8051 variants (`8051`, `80251`, `80390`, `mx51`, and `cip-51`),
8085 (`8085:LE:16:default`),
BPF (`BPF:LE:32:default`),
CP1600 (`CP1600:BE:16:default`),
CR16 (`CR16C:LE:16:default`),
both DATA variants (`DATA:LE:64:default` and `DATA:BE:64:default`),
all 13 Dalvik variants (`default`, `DEX_Base`, `DEX_KitKat`–`DEX_Android13`, and `ODEX_KitKat`),
all 6 HCS08 variants (`HC05`, `HC08`, `HCS08`, and MCU sub-variants),
all 4 HCS12 variants (`HC-12`, `HCS-12`, `HCS-12X`, and deprecated `HCS12`),
Hexagon (`Hexagon:LE:32:default`),
JVM (`JVM:BE:32:default`),
all 4 LoongArch variants (`ilp32f`, `ilp32d`, `lp64f`, `lp64d`),
both M16C variants (`M16C/60`, `M16C/80`),
M8C (`M8C:BE:16:default`),
all 3 MC6800 variants (`6805`, `6809`, `H6309`),
MCS96 (`MCS96:LE:16:default`),
both NDS32 variants (`BE`, `LE`),
PA-RISC (`pa-risc:BE:32:default`),
both SPARC V9 variants (`32-bit`, `64-bit`),
all 3 SuperH variants (`SH-1`, `SH-2`, `SH-2A`),
both SuperH4 variants (`BE`, `LE`),
both eBPF variants (`BE`, `LE`),
both V850 variants (`default`, `v850e3v5`),
both Xtensa variants (`BE`, `LE`),
all 4 Z80 variants (`z80`, `z8401x`, `z180`, `z182`),
all 4 TriCore variants (`default`, `tc172x`, `tc176x`, `tc29x`), and
all 13 Toy variants (`BE`/`LE` 32/64, `posStack`, `wordSize2`, `harvard`, `harvard_rev`, `builder`, `builder.align2`), completing all 39 processor modules (202 languages) in the Ghidra 12.3 DEV mirror.

Function analysis covers branches, joins, loops, computed transfers and
bounded jump tables. Automatic discovery follows direct and resolved
indirect calls from a root. Register and memory SSA support def-use queries,
constant propagation, stack-frame recovery, ABI-aware call preservation and
function signature recovery. Control-flow structuring recovers dominators,
post-dominators, natural loops and conditional regions. Expression recovery
builds shared, width-preserving expressions from SSA. Statement recovery
introduces locals, calls, returns and ordered assignments on CFG edges.
Structured C emission covers conditional regions, loops, switches and
labeled jumps. Local type recovery covers integer signedness, predicates
and pointers. The pinned corpus checks normalized C bodies and signatures for the ABI
fixtures listed above. Compiler-generated C coverage currently focuses on
System V x86-64 and x86-32.
Single-function snapshots and terminal navigation are initial implementations.
Multi-program projects, desktop UI and plugin compatibility
remain open. Run
`python3 tests/parity/inventory.py` with the mirror present to list scoped
comparisons and outstanding modules and language IDs.

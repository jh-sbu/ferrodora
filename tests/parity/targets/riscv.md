# RISCV decompiler targets

[The inventory](riscv.tsv) covers all **12 language and compiler ID pairs**
in the [pinned Ghidra 12.3 DEV mirror](../../../README.md#reference-and-comparisons).
All 12 languages (three active and nine deprecated) and four compiler
specifications are applicable. Across the 12 pairs Ghidra decompiled a return
stub under **12 prototype names and 12 aliases** (24 selectable names total).
Each count includes repeated names under different pairs. No pair or selectable
name was excluded.

## Reading the inventory

Use `(language, compiler, convention)` as the comparison key. Each tab-separated
row lists the exact IDs, spec filename, endianness, initial context, memory and
stack widths, pointer width and default convention. Expand both `prototypes`
and `aliases` to get the selectable names for that pair. Lists use commas and
`-` means empty. The default already appears in `prototypes`.

- `aliases` records `name=parent`. None of the four RISCV compiler specs
  declare explicit prototype aliases. Ghidra's `BasicCompilerSpec` adds
  `__thiscall` when absent, using each pair's default model (`__stdcall`) as
  its parent. Keep each alias as a separate selection because `__thiscall` can
  imply a `this` parameter.
- `resolvers` is empty (`-`) across all 12 pairs; none of the four RISCV
  compiler specs declare `resolveprototype`.

## Execution modes and address spaces

All 12 languages are little-endian (`little` for both data and instructions)
with two-byte instruction alignment (`define alignment=2`), supporting both
16-bit compressed (RVC) and 32-bit instructions. Widths are in bits. `RV32.pspec`
initializes `MXL=1` and defines an uninitialized `csr` block (`csreg:0x0`,
length `0x4000`); `RV64.pspec` initializes `MXL=2` and defines `csr`
(`csreg:0x0`, length `0x8000`). `andestar_v5.slaspec` extends `CONTEXT` with
`isExecInstr`, `phase` and `ecdv`, none of which have non-default initial
values in `RV32.pspec`.

| Language ID | Status | Processor spec | SLA file | Initial context | RAM / stack / pointer | Pairs | Selectable names |
| --- | --- | --- | --- | --- | --- | ---: | ---: |
| `RISCV:LE:32:default` | active | `RV32.pspec` | `riscv.ilp32d.sla` | `MXL=1` | 32 / sp 32 / 32 | 1 | 2 |
| `RISCV:LE:32:AndeStar_v5` | active | `RV32.pspec` | `andestar_v5.sla` | `MXL=1` | 32 / sp 32 / 32 | 1 | 2 |
| `RISCV:LE:64:default` | active | `RV64.pspec` | `riscv.lp64d.sla` | `MXL=2` | 64 / sp 64 / 64 | 1 | 2 |
| `RISCV:LE:32:RV32I` | deprecated | `RV32.pspec` | `riscv.ilp32d.sla` | `MXL=1` | 32 / sp 32 / 32 | 1 | 2 |
| `RISCV:LE:32:RV32IC` | deprecated | `RV32.pspec` | `riscv.ilp32d.sla` | `MXL=1` | 32 / sp 32 / 32 | 1 | 2 |
| `RISCV:LE:32:RV32IMC` | deprecated | `RV32.pspec` | `riscv.ilp32d.sla` | `MXL=1` | 32 / sp 32 / 32 | 1 | 2 |
| `RISCV:LE:32:RV32G` | deprecated | `RV32.pspec` | `riscv.ilp32d.sla` | `MXL=1` | 32 / sp 32 / 32 | 1 | 2 |
| `RISCV:LE:32:RV32GC` | deprecated | `RV32.pspec` | `riscv.ilp32d.sla` | `MXL=1` | 32 / sp 32 / 32 | 1 | 2 |
| `RISCV:LE:64:RV64I` | deprecated | `RV64.pspec` | `riscv.lp64d.sla` | `MXL=2` | 64 / sp 64 / 64 | 1 | 2 |
| `RISCV:LE:64:RV64IC` | deprecated | `RV64.pspec` | `riscv.lp64d.sla` | `MXL=2` | 64 / sp 64 / 64 | 1 | 2 |
| `RISCV:LE:64:RV64G` | deprecated | `RV64.pspec` | `riscv.lp64d.sla` | `MXL=2` | 64 / sp 64 / 64 | 1 | 2 |
| `RISCV:LE:64:RV64GC` | deprecated | `RV64.pspec` | `riscv.lp64d.sla` | `MXL=2` | 64 / sp 64 / 64 | 1 | 2 |

The source files live under `Ghidra/Processors/RISCV/data/languages/`
(`riscv.ldefs`, `andestar_v5.ldefs` and `old/riscv_deprecated.ldefs`). In
`riscv.reg.sinc`, code and data share byte-addressed `ram` (32-bit on RV32,
64-bit on RV64), `register` uses 32-bit offsets, and `csreg` is a 16-bit
word-addressed space (`wordsize` 4 on RV32, 8 on RV64) for the 4,096 CSR
addresses. Every compiler spec bases `stack` on `ram` with stack pointer `sp`,
return address register `ra`, and global ranges `ram`, `csreg`, `gp` and `tp`.

The four compiler specs separate 32-bit/64-bit widths and soft-float/hard-float
ABIs, each declaring a single `__stdcall` prototype (`extrapop="0"`,
`stackshift="0"`):

- `riscv32.cspec` (RV32 ILP32 soft-float, used by deprecated `RV32I`, `RV32IC`
  and `RV32IMC`): 32-bit pointers, `int` and `long`, 64-bit `long long`, 4-byte
  machine/pointer alignment. Passes 1–4 byte zero-extended integer arguments in
  `a0`–`a7` and 4-byte aligned stack parameters at offset `0`, aligns variadic
  joins (`varargs first="0"`), converts `struct`/`union` inputs >= 9 bytes to
  pointers, returns in `a0`–`a1` with join, preserves `sp`, `gp`, `tp` and
  `s0`–`s11`, and kills `ra`, `t0`–`t6` and `a0`–`a7`.
- `riscv32-fp.cspec` (RV32 ILP32D hard-float, used by `RISCV:LE:32:default`,
  `AndeStar_v5`, and deprecated `RV32G` and `RV32GC`): extends `riscv32.cspec`
  with `float_size=4`, `double_size=8`, `<nohighptr>` on `csreg`, 4–8 byte
  float and HFA (up to 2 primitives) arguments in `fa0`–`fa7` and returns in
  `fa0`–`fa1`, preserves `fs0`–`fs11`, and kills `fa0`–`fa7` and `ft0`–`ft11`.
- `riscv64.cspec` (RV64 LP64 soft-float, used by deprecated `RV64I` and
  `RV64IC`): 64-bit pointers and `long`, 32-bit `int`, 8-byte machine/pointer
  alignment. Passes 1–8 byte integer arguments in `a0`–`a7` and 8-byte aligned
  stack parameters at offset `0`, aligns variadic joins (`varargs first="0"`),
  converts `struct`/`union` inputs >= 17 bytes to pointers, returns in
  `a0`–`a1` with join, preserves `sp`, `gp`, `tp` and `s0`–`s11`, and kills
  `ra`, `t0`–`t6` and `a0`–`a7`.
- `riscv64-fp.cspec` (RV64 LP64D hard-float, used by `RISCV:LE:64:default` and
  deprecated `RV64G` and `RV64GC`): extends `riscv64.cspec` with `float_size=4`,
  `double_size=8`, `<nohighptr>` on `csreg`, zero-extension on `a0`–`a7` and
  `a0`–`a1`, 4–8 byte float and HFA (up to 2 primitives) arguments in
  `fa0`–`fa7` and returns in `fa0`–`fa1`, preserves `fs0`–`fs11`, and kills
  `fa0`–`fa7` and `ft0`–`ft11`.

## Ferrodora coverage

[ABI selection](../../../src/analysis/abi.rs) uses the profile's saved registers
and the integer argument slots for both `riscv` and its `thiscall` alias.
Use `--language ID` before `--abi` to select a profile of the ELF's width.

| Ferrodora | Selection | Ghidra target |
| --- | --- | --- |
| `riscv` (32-bit) | All 7 `is_riscv32()` variants; `--abi riscv` selects `riscv` explicitly | All RV32 / `gcc` / `__stdcall` (`a0`–`a7` integer arguments, `a0` return, `ra` return address, 4-byte stack alignment; `sp`/`gp`/`tp`/`s0`–`s11`/`fs0`–`fs11` callee-saved on hard-float variants, without `fs0`–`fs11` on `RV32I`/`RV32IC`/`RV32IMC`) |
| `riscv` (64-bit) | All 5 `is_riscv64()` variants; `--abi riscv` selects `riscv` explicitly | All RV64 / `gcc` / `__stdcall` (`a0`–`a7` integer arguments, `a0` return, `ra` return address, 8-byte stack alignment; `sp`/`gp`/`tp`/`s0`–`s11`/`fs0`–`fs11` callee-saved on hard-float variants, without `fs0`–`fs11` on `RV64I`/`RV64IC`) |

The `rv32` and `rv64` parity cases compare 14 functions across
`RISCV:LE:32:default` (`rv32.elf`, 283 facts including 236 ABI facts) and
`RISCV:LE:64:default` (`rv64.elf`, 283 facts including 236 ABI facts),
covering eight register and two stack arguments, sign extension, predicates,
loads, stores, pointer returns, `ra` return-address reporting and integer +
`fs0`–`fs11` register preservation. Ten more cases repeat those checks with
the AndeStar and deprecated profiles, including the shorter saved-register
lists on the five soft-float profiles. Each of the 12 `-thiscall` cases
compares a load and store through the receiver in a0. All 24 selectable
combinations have headless comparisons.

Hard-float argument/return storage
(`fa0`–`fa7` and `fa0`–`fa1`), multi-register `a1:a0` returns, HFA and large
aggregate pointer conversion, variadic alignment rules, `csreg`
global/nohighptr semantics and `gp`/`tp` global handling remain open.

The [compiler matrices](../README.md#cross-compiled-matrices) add 20 builds
each for RV32IM and RV64IM with the default little-endian language IDs.

## Reproduce the inventory

Follow the [JDK 25 and headless setup](../README.md#run-against-ghidra-123-dev)
and run from the repository root with the pinned distribution.

```sh
work=$(mktemp -d)
XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" \
  "$GHIDRA_HEADLESS" "$work" inventory -scriptPath "$PWD/tests/parity" \
  -preScript RiscvInventory.java "$work/riscv.tsv" -deleteProject
diff -u tests/parity/targets/riscv.tsv "$work/riscv.tsv"
```

[RiscvInventory.java](../RiscvInventory.java) loads each compiler spec into a
temporary program. It gives each selectable name a separate 4-byte function
containing base `ret` (`jalr zero, 0(ra)`, `67 80 00 00`). Before writing the
TSV, it requires nonempty C and the requested model name in the decompiled
prototype for every function. The probe runs only Ghidra.

# Loongarch decompiler targets

[The inventory](loongarch.tsv) covers all **4 language and compiler ID pairs**
in the [pinned Ghidra 12.3 DEV mirror](../../../README.md#reference-and-comparisons).
All 4 languages in `loongarch.ldefs` (`Loongarch:LE:32:ilp32f`,
`Loongarch:LE:32:ilp32d`, `Loongarch:LE:64:lp64f` and `Loongarch:LE:64:lp64d`)
and all four compiler specifications (`ilp32f.cspec`, `ilp32d.cspec`,
`lp64f.cspec` and `lp64d.cspec`) are applicable. Across the 4 pairs Ghidra
decompiled a return stub under **4 prototype names and 4 aliases** (8
selectable names total), with **no resolver entries** and **no exclusions**.

## Reading the inventory

Use `(language, compiler, convention)` as the comparison key. Each tab-separated
row lists the exact IDs, spec filename, endianness, initial context, memory and
stack widths, pointer width and default convention. Expand both `prototypes`
and `aliases` to get the selectable names for that pair. Lists use commas and
`-` means empty. The default already appears in `prototypes`.

- `aliases` records `name=parent`. None of `ilp32f.cspec`, `ilp32d.cspec`,
  `lp64f.cspec` or `lp64d.cspec` declares any prototype aliases. Ghidra's
  `BasicCompilerSpec` (`BasicCompilerSpec.java:711`) synthesizes `__thiscall`
  using `__stdcall` as its parent, and `PrototypeModel` marks `__thiscall` with
  `hasThis = true`. The implicit 4-byte (32-bit) or 8-byte (64-bit) `this`
  pointer fits into `a0`, so all 4 synthesized `__thiscall` aliases decompile
  cleanly.
- `resolvers` is empty (`-`); none of the Loongarch compiler specs declares
  `<resolveprototype>`.
- The probe only establishes that Ghidra accepts each name and emits C for a
  bare `ret` (`jirl zero, ra, 0`, `20 00 00 4c`) stub. Exercising actual
  integer (`a0`–`a7`, joined pairs, stack) and floating-point (`fa0`–`fa7`,
  joined pairs on `lp64f`) parameters, `iocsr` accesses, CSR globals, and
  LSX/LASX SIMD operations needs dedicated fixtures.

## Execution modes and address spaces

All 4 Loongarch languages are little-endian for instructions and data
(`define endian=little` in `loongarch_main.sinc`), with 4-byte instruction
alignment (`define alignment=4`, `<funcptr align="2"/>`). `loongarch_main.sinc`
defines a 4-byte `contextreg` (hidden in `loongarch32.pspec` and
`loongarch64.pspec`) with a 2-bit `phase` field, which is not initialized by
the `.pspec` files (`context = -`). Widths are in bits.

| Language ID | Processor spec | SLA file | Compiler spec | Endian | Initial context | Memory / stack / pointer | Pairs | Selectable names |
| --- | --- | --- | --- | --- | --- | --- | ---: | ---: |
| `Loongarch:LE:32:ilp32f` | `loongarch32.pspec` | `loongarch32_f32.sla` | `ilp32f.cspec` | little | `-` | `ram:32` / `sp` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `Loongarch:LE:32:ilp32d` | `loongarch32.pspec` | `loongarch32_f64.sla` | `ilp32d.cspec` | little | `-` | `ram:32` / `sp` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `Loongarch:LE:64:lp64f` | `loongarch64.pspec` | `loongarch64_f32.sla` | `lp64f.cspec` | little | `-` | `ram:64` / `sp` 64 / 64 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `Loongarch:LE:64:lp64d` | `loongarch64.pspec` | `loongarch64_f64.sla` | `lp64d.cspec` | little | `-` | `ram:64` / `sp` 64 / 64 | 1 | 2 (`__stdcall`, `__thiscall`) |

The source files live under `Ghidra/Processors/Loongarch/data/languages/`
(`loongarch.ldefs`). All four `.slaspec` files include `loongarch_main.sinc`,
`loongarch32_instructions.sinc`, `loongarch_float.sinc` and
`loongarch_double.sinc`; the 64-bit specs define `LA64` and add
`loongarch64_instructions.sinc`, while `loongarch32_f64.slaspec` comments out
the `lasx.sinc`, `lbt.sinc`, `lsx.sinc` and `lvz.sinc` extension includes
present in the other three. Each language defines three address spaces:

- `ram` (`size=4` on 32-bit, `size=8` on 64-bit, default `ram_space`):
  byte-addressed unified code and data space.
- `iocsr` (`size=4` on 32-bit, `size=8` on 64-bit, `ram_space`): I/O control
  and status register space.
- `register` (`size=4`, `register_space`): `pc`, `scr0`–`scr3`, `fcc0`–`fcc7`,
  `fcsr`, 32 GPRs (`zero`, `ra`, `tp`, `sp`, `a0`–`a7`, `t0`–`t8`, `r21`, `fp`,
  `s0`–`s8`, with 32-bit `*_lo`/`*_hi` subregisters on LA64), 32 FP registers
  (`fa0`–`fa7`, `ft0`–`ft15`, `fs0`–`fs7`, 32-bit on `*f` or 64-bit on `*d`)
  overlapped by 128-bit `v0`–`v31` (LSX) and 256-bit `x0`–`x31` (LASX), CSRs at
  `register:0x2000..0x2fff`, and `contextreg`.

Both `loongarch32.pspec` and `loongarch64.pspec` set `pc` as the program
counter and hide `contextreg`.

All four compiler specs mark `ram` and `register:0x2000..0x2fff` (CSRs) global,
base a negative-growth stack on `ram` with `sp`, set `<returnaddress>` to `ra`,
and define a single `__stdcall` prototype (`extrapop="0"`, `stackshift="0"`):

- `ilp32f.cspec` (`pointer_size = 4`, `long_size = 4`, `stack_bits = 32`):
  inputs in 1–4-byte float `fa0`–`fa7`, 1–4-byte `a0`–`a7`, 5–8-byte joined
  pairs `join(a0,a1)`..`join(a6,a7)`, and 4-byte-aligned stack arguments at
  `stack:0`; outputs in 1–4-byte float `fa0`, 1–4-byte `a0`, or 5–8-byte
  `join(a0,a1)`; killed `t0`–`t8`, `ft0`–`ft15`; unaffected `s0`–`s8`, `sp`,
  `fp`, `fs0`–`fs7`.
- `ilp32d.cspec` (`pointer_size = 4`, `long_size = 4`, `stack_bits = 32`):
  same as `ilp32f.cspec`, with 1–8-byte float `fa0`–`fa7` inputs and 1–8-byte
  float `fa0` output.
- `lp64f.cspec` (`pointer_size = 8`, `long_size = 8`, `stack_bits = 64`):
  inputs (`killedbycall="true"`) in 1–4-byte float `fa0`–`fa7` (with `fa7`
  listed twice in the upstream spec), 5–8-byte float `join(fa0,fa1)`..`join(fa6,fa7)`,
  1–8-byte `a0`–`a7`, 9–16-byte `join(a0,a1)`..`join(a6,a7)`, and
  8-byte-aligned stack arguments at `stack:0`; outputs in 1–4-byte float `fa0`,
  5–8-byte float `join(fa0,fa1)`, 1–8-byte `a0`, or 9–16-byte `join(a0,a1)`;
  same killed and unaffected sets.
- `lp64d.cspec` (`pointer_size = 8`, `long_size = 8`, `stack_bits = 64`):
  inputs (`killedbycall="true"`) in 1–8-byte float `fa0`–`fa7`, 1–8-byte
  `a0`–`a7`, 9–16-byte `join(a0,a1)`..`join(a6,a7)`, and 8-byte-aligned stack
  arguments at `stack:0`; outputs in 1–8-byte float `fa0`, 1–8-byte `a0`, or
  9–16-byte `join(a0,a1)`; same killed and unaffected sets.

## Ferrodora coverage

Ferrodora covers instruction lifting for all 4 Loongarch languages across all
four compiled SLA tables (`Architecture::LoongArch32Ilp32f`,
`Architecture::LoongArch32Ilp32d`, `Architecture::LoongArch64Lp64f` and
`Architecture::LoongArch64Lp64d` in
[packed.rs](../../../src/analysis/packed.rs), matching 16,564 inputs in
[tests/parity/README.md](../README.md#loongarch-32-bit-and-64-bit)).

The `loongarch` ABI covers all four language IDs. Machine 258, ELF class
and the low three flag bits select the language as in `Loongarch.opinion`.
The tests compare register and stack arguments, integer and pointer
returns, ra and all preserved registers, including the different fs0–fs7
widths in the F and D variants. The four `-thiscall` cases select the alias
with `--abi thiscall` and compare a native-width read and a 32-bit write
through the receiver in a0. Floating-point argument allocation and
joined returns remain open.

See the [headless comparisons](../README.md#msp430-sparc-and-loongarch-storage) for fixtures and counts.

## Reproduce the inventory

Follow the [JDK 25 and headless setup](../README.md#run-against-ghidra-123-dev)
and run from the repository root with the pinned distribution.

```sh
work=$(mktemp -d)
XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" \
  "$GHIDRA_HEADLESS" "$work" inventory -scriptPath "$PWD/tests/parity" \
  -preScript LoongarchInventory.java "$work/loongarch.tsv" -deleteProject
diff -u tests/parity/targets/loongarch.tsv "$work/loongarch.tsv"
```

[LoongarchInventory.java](../LoongarchInventory.java) loads each Loongarch
language and compiler spec into a temporary program and gives each selectable
name a separate `ret` (`20 00 00 4c`) stub at `ram:0x1000`. Before writing the
TSV, it requires nonempty C and the selected model name for all 8 convention
checks across the 4 pairs. The probe runs only Ghidra.

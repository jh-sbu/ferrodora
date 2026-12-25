# TI_MSP430 decompiler targets

[The inventory](ti_msp430.tsv) covers both **2 language and compiler ID pairs**
in the [pinned Ghidra 12.3 DEV mirror](../../../README.md#reference-and-comparisons).
Both languages in the `TI_MSP430` processor module (`TI_MSP430:LE:16:default`
and `TI_MSP430X:LE:32:default` in `TI_MSP430.ldefs`) and both compiler
specifications (`TI_MSP430.cspec` and `TI_MSP430X.cspec`) are applicable.
Ghidra decompiled a return stub under both **2 prototype entries and 2 aliases**
(4 selectable names total), with **no resolver entries** and **no exclusions**.

## Reading the inventory

Use `(language, compiler, convention)` as the comparison key. Each tab-separated
row lists the exact IDs, spec filename, endianness, initial context, memory and
stack widths, pointer width and default convention. Expand both `prototypes`
and `aliases` to get the selectable names for that pair. Lists use commas and
`-` means empty. The default already appears in `prototypes`.

- `aliases` records `name=parent`. Neither `TI_MSP430.cspec` nor
  `TI_MSP430X.cspec` declares prototype aliases. Ghidra's `BasicCompilerSpec`
  (`BasicCompilerSpec.java:711`) synthesizes `__thiscall` using `__stdcall` as
  its parent, and `PrototypeModel` marks `__thiscall` with `hasThis = true`.
  The implicit 2-byte (`TI_MSP430`) or 4-byte (`TI_MSP430X`) `this` pointer
  maps cleanly to `R12`.
- `resolvers` is empty (`-`); neither compiler spec declares
  `<resolveprototype>`.
- The probe only establishes that Ghidra accepts each selectable name and emits
  C for a bare `RET` (`30 41` on `TI_MSP430`) or `RETA` (`10 01` on
  `TI_MSP430X`) stub. Exercising `R12`..`R15` register arguments, multi-register
  joins (`<=4`-byte stackspill vs `5..8`-byte non-spill on `TI_MSP430`),
  variadic stack arguments, hidden-return structs/unions, 20-bit MSP430X
  extended instructions and `CALLA`/`RETA` 4-byte stack shifts, and volatile
  I/O ranges needs dedicated fixtures.

## Execution modes and address spaces

Both languages are little-endian for instructions and data
(`define endian=little` via `TI_MSP430.slaspec` and `TI_MSP430X.slaspec`) with
2-byte instruction alignment (`define alignment=2`). `TI_MSP430.pspec` sets
`ctx_isHi=1` across `RAM:0x0000..0xFFFF` (with the comment
`1 instruction starts > 64K`), so both languages report initial context
`ctx_isHi=1` at `RAM:0x1000`. Widths are in bits.

| Language ID | Processor spec | SLA file | Compiler spec | Endian | Initial context | Memory / stack / pointer | Pairs | Selectable names |
| --- | --- | --- | --- | --- | --- | --- | ---: | ---: |
| `TI_MSP430:LE:16:default` | `TI_MSP430.pspec` | `TI_MSP430.sla` | `TI_MSP430.cspec` | little | `ctx_isHi=1` | `RAM:16` / `SP` 16 / 16 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `TI_MSP430X:LE:32:default` | `TI_MSP430.pspec` | `TI_MSP430X.sla` | `TI_MSP430X.cspec` | little | `ctx_isHi=1` | `RAM:32` / `SP` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |

The source files live under `Ghidra/Processors/TI_MSP430/data/languages/`
(`TI_MSP430.ldefs`, `TI_MSP430.slaspec`, `TI_MSP430X.slaspec`,
`TI430Common.sinc`, `TI430X.sinc`, `TI_MSP430.pspec`, `TI_MSP430.cspec`,
`TI_MSP430X.cspec`). `TI430Common.sinc` defines two address spaces parameterized
by `REG_SIZE` (`2` for 16-bit MSP430, `4` for 20-bit/32-bit MSP430X):

- `RAM` (`size=$(REG_SIZE)`, default `ram_space`): 16-bit or 32-bit
  byte-addressed unified code and data space.
- `register` (`size=2`, `register_space`): 16-bit or 32-bit GPRs (`PC`, `SP`,
  `SR`, `R3`, `R4`..`R15`, `None`) with low/high byte aliases (`*_lo`, `*_hi`)
  and 16-bit aliases (`*_16`) on MSP430X, a 32-bit `contextreg` (`ctx_isHi` and
  extension/repeat/POPM/PUSHM fields), and 1-byte `CNT`.

`TI_MSP430.pspec` sets `PC` as the program counter, declares a `PLATINUM`
assembly rating for `TI_MSP430X:LE:32:default`, defines volatile peripheral
ranges (`ioRead`/`ioWrite` across `RAM:0x18..0x1ff`), and populates peripheral
and interrupt vector symbols.

Both compiler specs mark `RAM` global, base the stack on `RAM` (`SP`), and
define a single `__stdcall` prototype with `SP`, `SR`, `R3`..`R6`, and
`R8`..`R11` unaffected:

- `TI_MSP430.cspec` (`pointer_bits = 16`, `stack_bits = 16`): `extrapop="2"`,
  `stackshift="2"`; inputs in 1..2-byte `R12`..`R15` then `stack:2`
  (`align="1"`), with varargs on stack, struct/union pointer conversion,
  `<=4`-byte stackspill join, and `5..8`-byte non-spill join; outputs in
  1..2-byte `R12`..`R15` with `<=8`-byte join and struct/union hidden returns.
- `TI_MSP430X.cspec` (`pointer_bits = 32`, `stack_bits = 32`, large code
  model): `extrapop="4"`, `stackshift="4"`; inputs in 1..4-byte `R12`..`R15`
  then 2-byte-aligned `stack:2`; output in 1..4-byte `R12`.

## Ferrodora coverage

Ferrodora covers ELF32 relocatable loading for `msp430.o` and instruction
lifting for both `TI_MSP430:LE:16:default` and `TI_MSP430X:LE:32:default` via
`TI_MSP430.sla` and `TI_MSP430X.sla` (`Architecture::TiMsp430` and
`Architecture::TiMsp430X` in [packed.rs](../../../src/analysis/packed.rs),
matching 85,863 inputs across both variants in
[tests/parity/README.md](../README.md#ti-msp430)).

The `msp430` ABI selects MSP430X for ELF flags 0x2d and MSP430 otherwise.
The tests compare the default convention on both languages, including
R12–R15, masked word accesses and the distinct RET and RETA stack shifts.
MSP430 also exercises two stack arguments. The `msp-abi-thiscall` and
`msp430x-thiscall` cases compare a 2-byte or 4-byte R12 receiver, respectively,
including masked word accesses and ordered stores. Multi-register joins, variadic
and aggregate storage, and MSP430X stack arguments remain open.

See the [headless comparisons](../README.md#msp430-sparc-and-loongarch-storage) for fixtures and counts.

## Reproduce the inventory

Follow the [JDK 25 and headless setup](../README.md#run-against-ghidra-123-dev)
and run from the repository root with the pinned distribution.

```sh
work=$(mktemp -d)
XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" \
  "$GHIDRA_HEADLESS" "$work" inventory -scriptPath "$PWD/tests/parity" \
  -preScript TiMsp430Inventory.java "$work/ti_msp430.tsv" -deleteProject
diff -u tests/parity/targets/ti_msp430.tsv "$work/ti_msp430.tsv"
```

[TiMsp430Inventory.java](../TiMsp430Inventory.java) loads
`TI_MSP430:LE:16:default` and `TI_MSP430X:LE:32:default` into temporary
programs and gives each selectable name a separate `RET` (`30 41`) or `RETA`
(`10 01`) stub at `RAM:0x1000`. Before writing the TSV, it requires nonempty C
and the selected model name for all 4 selectable conventions. The probe runs
only Ghidra.

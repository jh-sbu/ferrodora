# HCS12 decompiler targets

[The inventory](hcs12.tsv) covers all **4 language and compiler ID pairs** in
the [pinned Ghidra 12.3 DEV mirror](../../../README.md#reference-and-comparisons).
All 4 languages in `HCS12.ldefs` (`HC-12:BE:16:default`, `HCS-12:BE:24:default`,
`HCS-12X:BE:24:default` and deprecated `HCS12:BE:24:default`) and all three
compiler specifications (`HC12.cspec`, `HCS12.cspec` and `HCS12X.cspec`) are
applicable. Across the 4 pairs Ghidra decompiled a return stub under **9
prototype names and 4 aliases** (13 selectable names total), with **3 resolver
entries** and **no exclusions**.

## Reading the inventory

Use `(language, compiler, convention)` as the comparison key. Each tab-separated
row lists the exact IDs, spec filename, endianness, initial context, memory and
stack widths, pointer width and default convention. Expand both `prototypes`
and `aliases` to get the selectable names for that pair. Lists use commas and
`-` means empty. The default already appears in `prototypes`.

- `aliases` records `name=parent`. None of `HC12.cspec`, `HCS12.cspec` or
  `HCS12X.cspec` declares any prototype aliases. Ghidra's `BasicCompilerSpec`
  (`BasicCompilerSpec.java:711`) synthesizes `__thiscall` using `__asmA` as its
  parent, and `PrototypeModel` marks `__thiscall` with `hasThis = true`. The
  implicit 2-byte `this` pointer fits into the 2-byte register `<pentry>` slots
  (`D`, `IY`, `IX`) and stack fallback, so all 4 synthesized `__thiscall`
  aliases decompile cleanly.
- `resolvers` records `name=choice1+choice2+...` for `<resolveprototype>`
  entries. `HC12.cspec` has none (`-`). `HCS12.cspec` and `HCS12X.cspec` each
  declare `__asmA_longcall/__asmA` (`__asmA_longcall` + `__asmA`, selected as
  `<eval_current_prototype>`) to distinguish 3-byte banked `CALL`/`RTC` frames
  from 2-byte `JSR`/`RTS` frames.
- The probe only establishes that Ghidra accepts each name and emits C for a
  bare `RTS` (`3d`) stub. Exercising actual `A`/`B`/`D`/`IY`/`IX` and stack
  parameters, `CALL`/`RTC` banked long calls (`__asmA_longcall`), XGATE
  co-processor mode (`XGATE=1` with `R2`–`R4` and `R7 = SP` injection in
  `__asm_xgate`), and paged `segment` address resolution needs dedicated
  fixtures.

## Execution modes and address spaces

All 4 HCS12-family languages are big-endian for instructions and data
(`define endian=big` in `HCS_HC12.sinc`), with 1-byte instruction alignment
(`define alignment=1`), 16-bit `SP` (`stack_bits = 16`) and 16-bit pointers
(`pointer_size = 2`). `HCS_HC12.sinc` defines a 4-byte `contextreg` with
1-bit fields `Prefix18`/`PrefixHCS12X`, `UseGPAGE` and `XGATE`, none of which
are initialized by the `.pspec` files (`context = -`). Widths are in bits.

| Language ID | Processor spec | SLA file | Compiler spec | Endian | Initial context | Memory / stack / pointer | Pairs | Selectable names |
| --- | --- | --- | --- | --- | --- | --- | ---: | ---: |
| `HC-12:BE:16:default` | `HC12.pspec` | `HC12.sla` | `HC12.cspec` | big | `-` | `RAM:16` / `SP` 16 / 16 | 1 | 2 (`__asmA`, `__thiscall`) |
| `HCS-12:BE:24:default` | `HCS12.pspec` | `HCS12.sla` | `HCS12.cspec` | big | `-` | `RAM:24` / `SP` 16 / 16 | 1 | 3 (`__asmA`, `__asmA_longcall`, `__thiscall`) |
| `HCS-12X:BE:24:default` | `HCS12X.pspec` | `HCS12X.sla` | `HCS12X.cspec` | big | `-` | `RAM:24` / `SP` 16 / 16 | 1 | 4 (`__asmA`, `__asmA_longcall`, `__asm_xgate`, `__thiscall`) |
| `HCS12:BE:24:default` (deprecated) | `HCS12X.pspec` | `HCS12X.sla` | `HCS12X.cspec` | big | `-` | `RAM:24` / `SP` 16 / 16 | 1 | 4 (`__asmA`, `__asmA_longcall`, `__asm_xgate`, `__thiscall`) |

The source files live under `Ghidra/Processors/HCS12/data/languages/`
(`HCS12.ldefs`). `HC12.slaspec`, `HCS12.slaspec` and `HCS12X.slaspec` include
`HCS_HC12.sinc` (plus `XGATE.sinc` on `HCS12X.slaspec`), creating two address
spaces:

- `RAM` (`size=2` on `HC12`, `size=3` on `HCS12`/`HCS12X`, default
  `ram_space`): byte-addressed unified code, data and memory-mapped I/O space,
  with memory-mapped page registers `DIRECT` (`RAM:0x11`), `PPAGE` (`RAM:0x30`,
  `HCS12`/`HCS12X`), and `GPAGE`/`RPAGE`/`EPAGE` (`RAM:0x10`, `0x16`, `0x17`,
  `HCS12X`).
- `register` (`size=2`, `register_space`): 8-bit `A`/`B` aliased by 16-bit `D`,
  16-bit `IX`, `IY`, `PC`, `SP`, `CCRW` (`CCRH`/`CCR`), 24-bit `PCE` and
  `physPage`, plus XGATE co-processor registers `R0`–`R7`, `XPC` and `XCCR` on
  `HCS12X`.

Each `.pspec` sets `PC` as the program counter and declares the interrupt/reset
vector table (`0xff80`–`0xfffe`). `HCS12.pspec` and `HCS12X.pspec` also define
a `segment` `<segmentop>` combining a 24-bit base (`physPage`) with a 16-bit
inner offset (`base ^ zext(inner)`) and `<tracked_set>` defaults (`PPAGE=0x3e`
on `HCS12`; `PPAGE=0xfe`, `RPAGE=0xfd`, `EPAGE=0xfe` on `HCS12X`).

All three compiler specs base a negative-growth stack on `RAM` with 16-bit `SP`
(`stack_bits = 16`, `pointer_bits = 16`) and cut the memory-mapped page
registers out of `<global>` on `HCS12`/`HCS12X` so the decompiler tracks them
as registers:

- `HC12.cspec`:
  - `__asmA` (`extrapop="2"`, `stackshift="2"`, `strategy="register"`): inputs
    in 1-byte `A`, 1-byte `B`, 2-byte `D`, 1–2-byte `IY`, 1–2-byte `IX`, then
    1-byte-aligned stack arguments at `stack:2`; output 1–2-byte `D`;
    unaffected `SP`.
- `HCS12.cspec`:
  - `__asmA` as above, plus `PPAGE` unaffected.
  - `__asmA_longcall` (`extrapop="3"`, `stackshift="3"`, `strategy="register"`):
    same register inputs/output and unaffected set, with stack arguments at
    `stack:3`.
  - Resolver `__asmA_longcall/__asmA` (`eval_current_prototype`).
- `HCS12X.cspec`:
  - `__asmA` and `__asmA_longcall` as above, with `SP`, `EPAGE`, `PPAGE`,
    `RPAGE` and `GPAGE` unaffected, plus the `__asmA_longcall/__asmA` resolver.
  - `__asm_xgate` (`extrapop="0"`, `stackshift="0"`, `strategy="register"`):
    inputs in 1–2-byte `R2`, `R3`, `R4`, 3–4-byte `join(R2, R3)` and
    `join(R3, R4)`, and 2-byte-aligned stack arguments at `stack:2`; output
    1–2-byte `R2` or 4-byte `join(R2, R3)`; unaffected `R1`, `SP`, `R7`,
    `PPAGE`; `uponentry` p-code injection `R7 = SP;`.

## Ferrodora coverage

Ferrodora covers instruction lifting for all 4 HCS12-family languages across
all three compiled SLA tables (`Architecture::Hc12`, `Architecture::Hcs12`,
`Architecture::Hcs12X` and `Architecture::Hcs12Legacy` in
[packed.rs](../../../src/analysis/packed.rs), matching 20,660 inputs in
[tests/parity/README.md](../README.md#freescale-hcs12-hc-12-hcs-12-hcs-12x)),
and models `HC12.cspec`, `HCS12.cspec` and `HCS12X.cspec` under
`--abi hcs12-asma`, `--abi hcs12-longcall`, `--abi hcs12-xgate`,
`--abi hcs12-auto` and `--abi thiscall`, including the `__asmA_longcall/__asmA`
resolver.

Headless Ghidra comparisons (`hc12*`, `hcs12*`, `hcs12x*`, `hcs12-legacy*` on
`hcs12.raw`) close out all 13 selectable conventions and all 3 resolver entries
across all 4 pairs. Paged `segment` data accesses and XGATE `R7 = SP` entry
injection remain in the broader feature suite.

## Reproduce the inventory

Follow the [JDK 25 and headless setup](../README.md#run-against-ghidra-123-dev)
and run from the repository root with the pinned distribution.

```sh
work=$(mktemp -d)
XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" \
  "$GHIDRA_HEADLESS" "$work" inventory -scriptPath "$PWD/tests/parity" \
  -preScript Hcs12Inventory.java "$work/hcs12.tsv" -deleteProject
diff -u tests/parity/targets/hcs12.tsv "$work/hcs12.tsv"
```

[Hcs12Inventory.java](../Hcs12Inventory.java) loads each HC-12, HCS-12, HCS-12X
and deprecated HCS12 language and compiler spec into a temporary program and
gives each selectable name a separate `RTS` (`3d`) return stub at `RAM:0x2000`.
Before writing the TSV, it requires nonempty C and the selected model name for
all 13 convention checks across the 4 pairs. The probe runs only Ghidra.

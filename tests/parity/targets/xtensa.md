# Xtensa decompiler targets

[The inventory](xtensa.tsv) covers both **2 language and compiler ID pairs** in
the [pinned Ghidra 12.3 DEV mirror](../../../README.md#reference-and-comparisons).
Both languages in the `Xtensa` processor module (`Xtensa:BE:32:default` and
`Xtensa:LE:32:default` in `xtensa.ldefs`) and their shared compiler
specification (`xtensa.cspec`) are applicable. Ghidra decompiled a return stub
under all **4 prototype entries and 2 aliases** (6 selectable names total),
with **no resolver entries** and **no exclusions**.

## Reading the inventory

Use `(language, compiler, convention)` as the comparison key. Each tab-separated
row lists the exact IDs, spec filename, endianness, initial context, memory and
stack widths, pointer width and default convention. Expand both `prototypes`
and `aliases` to get the selectable names for that pair. Lists use commas and
`-` means empty. The default already appears in `prototypes`.

- `aliases` records `name=parent`. `xtensa.cspec` declares no prototype
  aliases. Ghidra's `BasicCompilerSpec` (`BasicCompilerSpec.java:711`)
  synthesizes `__thiscall` using `__stdcall` as its parent, and
  `PrototypeModel` marks `__thiscall` with `hasThis = true`. The implicit
  4-byte `this` pointer maps cleanly to `a2`.
- `resolvers` is empty (`-`); `xtensa.cspec` declares no `<resolveprototype>`.
- The probe only establishes that Ghidra accepts each selectable name and emits
  C for a bare narrow `ret.n` (`d0 0f` on big-endian, `0d f0` on little-endian)
  stub. Exercising `a2`..`a7` register arguments, 4-byte-aligned stack
  arguments, 5..16-byte joined return values (`a3:a2` through `a5:a4:a3:a2`),
  windowed call/return fixups (`swap4`/`restore4`, `swap8`/`restore8`,
  `swap12`/`restore12`, `rotateRegWindow`/`restoreRegWindow`), and `__call0`
  callee-saved `a12`..`a15` needs dedicated fixtures.

## Execution modes and address spaces

Each language uses matching instruction and data endianness
(`define endian=big` in `xtensa_be.slaspec`, `define endian=little` in
`xtensa_le.slaspec`) with 1-byte instruction alignment (`define alignment=1`),
shares `xtensa.pspec` and `xtensa.cspec`, and reports no initial context
register values (`-`) at `ram:0x1000` (`xtensa.pspec` tracks `PS=0` in
`<tracked_set>` rather than `contextreg`). Widths are in bits.

| Language ID | Processor spec | SLA file | Compiler spec | Endian | Initial context | Memory / stack / pointer | Pairs | Selectable names |
| --- | --- | --- | --- | --- | --- | --- | ---: | ---: |
| `Xtensa:BE:32:default` | `xtensa.pspec` | `xtensa_be.sla` | `xtensa.cspec` | big | `-` | `ram:32` / `a1` 32 / 32 | 1 | 3 (`__stdcall`, `__call0`, `__thiscall`) |
| `Xtensa:LE:32:default` | `xtensa.pspec` | `xtensa_le.sla` | `xtensa.cspec` | little | `-` | `ram:32` / `a1` 32 / 32 | 1 | 3 (`__stdcall`, `__call0`, `__thiscall`) |

The source files live under `Ghidra/Processors/Xtensa/data/languages/`
(`xtensa.ldefs`, `xtensa_be.slaspec`, `xtensa_le.slaspec`, `xtensaArch.sinc`,
`xtensaMain.sinc`, `xtensaInstructions.sinc`, `cust.sinc`, `flix.sinc`,
`xtensa.pspec`, `xtensa.cspec`). `xtensaArch.sinc` defines two address spaces:

- `ram` (`size=4`, default `ram_space`): 32-bit byte-addressed unified code and
  data space.
- `register` (`size=4`, `register_space`): 16 address registers `a0`..`a15`,
  decompiler window-swap temporaries `t0`..`t11`, 16 floating-point registers
  `f0`..`f15`, 16 1-byte boolean registers `b0`..`b15`, 256 user registers
  (`user0`..`user255`, including `THREADPTR`, `FCR`, `FSR`), `pc`, 256 special
  registers (`LBEG`, `LEND`, `LCOUNT`, `SAR`, `BR`, `LITBASE`, `ACCLO`/`ACCHI`
  aliased as 64-bit `ACC`, `WindowBase`, `WindowStart`, `PS`, `VECBASE`, etc.),
  and a 4-byte `contextreg` (`loopMode`, `loopEnd`, transient `phase`).

`xtensa.pspec` sets `pc` as the program counter, configures
`XtensaEmulateInstructionStateModifier` and `useropLibs="xtensa"`, and tracks
`PS=0` across `ram`.

`xtensa.cspec` (`pointer_bits = 32`, `stack_bits = 32`) marks `ram` global,
bases the stack on `ram` (`a1`), defines `<callotherfixup>` rules for windowed
calls (`swap4`/`restore4`, `swap8`/`restore8`, `swap12`/`restore12`,
`rotateRegWindow`/`restoreRegWindow`), and declares two prototypes
(`extrapop="0"`, `stackshift="0"`, `returnaddress` in `a0`):

- `__stdcall` (default, windowed ABI): 1..4-byte inputs in `a2`..`a7`
  (`extension="inttype"`) then 4-byte-aligned `stack:0`; outputs in `a2`
  (1..4 bytes), `a3:a2` (5..8 bytes), `a4:a3:a2` (9..12 bytes), or
  `a5:a4:a3:a2` (13..16 bytes); unaffected `a0`, `a1`, `a8`..`a11`, `t2`..`t7`.
- `__call0` (CALL0 ABI): same inputs and outputs, with unaffected `a0`, `a1`,
  and `a12`..`a15`.

## Ferrodora coverage

Ferrodora covers instruction lifting for both `Xtensa:BE:32:default` and
`Xtensa:LE:32:default` via `xtensa_be.sla` and `xtensa_le.sla`
(`Architecture::XtensaBe` and `Architecture::XtensaLe` in
[packed.rs](../../../src/analysis/packed.rs), matching 8,288 inputs across both
variants in [tests/parity/README.md](../README.md#xtensa-be-and-le)), and
models `xtensa.cspec` under `--abi xtensa`, `--abi xtensa-call0` and
`--abi thiscall` (`a2`–`a7` plus `stack:0`, `a2` return, `a0` return address,
`a1` stack, and `__stdcall` vs `__call0` preservation).

Headless Ghidra comparisons (`xtensa-{le,be}` and their `-call0` and
`-thiscall` cases on `xtensa-le.raw` and `xtensa-be.raw`) close out all 6
selectable conventions across both pairs. Windowed call/return fixups and
multi-register `a2`–`a5` returns remain in the broader feature suite.

## Reproduce the inventory

Follow the [JDK 25 and headless setup](../README.md#run-against-ghidra-123-dev)
and run from the repository root with the pinned distribution.

```sh
work=$(mktemp -d)
XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" \
  "$GHIDRA_HEADLESS" "$work" inventory -scriptPath "$PWD/tests/parity" \
  -preScript XtensaInventory.java "$work/xtensa.tsv" -deleteProject
diff -u tests/parity/targets/xtensa.tsv "$work/xtensa.tsv"
```

[XtensaInventory.java](../XtensaInventory.java) loads `Xtensa:BE:32:default`
and `Xtensa:LE:32:default` into temporary programs and gives each selectable
name a separate narrow `ret.n` (`d0 0f` BE or `0d f0` LE) stub at `ram:0x1000`.
Before writing the TSV, it requires nonempty C and the selected model name for
all 6 selectable conventions. The probe runs only Ghidra.

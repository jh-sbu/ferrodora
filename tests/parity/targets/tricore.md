# tricore decompiler targets

[The inventory](tricore.tsv) covers all **4 language and compiler ID pairs** in
the [pinned Ghidra 12.3 DEV mirror](../../../README.md#reference-and-comparisons).
All 4 languages in the `tricore` processor module (`tricore:LE:32:default`,
`tricore:LE:32:tc29x`, `tricore:LE:32:tc172x`, and `tricore:LE:32:tc176x` in
`tricore.ldefs`) and their shared compiler specification (`tricore.cspec`) are
applicable. Ghidra decompiled a return stub under all **4 prototype entries and
4 aliases** (8 selectable names total), with **no resolver entries** and **no
exclusions**.

## Reading the inventory

Use `(language, compiler, convention)` as the comparison key. Each tab-separated
row lists the exact IDs, spec filename, endianness, initial context, memory and
stack widths, pointer width and default convention. Expand both `prototypes`
and `aliases` to get the selectable names for that pair. Lists use commas and
`-` means empty. The default already appears in `prototypes`.

- `aliases` records `name=parent`. `tricore.cspec` declares no prototype
  aliases. Ghidra's `BasicCompilerSpec` (`BasicCompilerSpec.java:711`)
  synthesizes `__thiscall` using `__stdcall` as its parent, and
  `PrototypeModel` marks `__thiscall` with `hasThis = true`. The implicit
  4-byte `this` pointer maps cleanly to `a4` (`metatype="ptr"`).
- `resolvers` is empty (`-`); `tricore.cspec` declares no `<resolveprototype>`.
- The probe only establishes that Ghidra accepts each selectable name and emits
  C for a bare 16-bit `ret` (`00 90`) stub. Exercising separate address
  (`a4`..`a7`) and data (`d4`..`d7`, `e4`, `e6`) argument lanes, hidden return
  pointers in `a4`, `a2`/`d2`/`e2` return routing, `>16`-byte struct pointer
  conversion, `prefersplit` pairs (`e4`, `e6`, `p0`, `p8`), and
  `saveCallerState`/`restoreCallerState` CSA callother fixups needs dedicated
  fixtures.

## Execution modes and address spaces

All 4 languages are little-endian for instructions and data
(`define endian=little` in `tricore.slaspec`) with 2-byte instruction alignment
(`define alignment=2`), share `tricore.sla` and `tricore.cspec`, and report no
initial context values (`-`) at `ram:0x1000`. Widths are in bits.

| Language ID | Processor spec | SLA file | Compiler spec | Endian | Initial context | Memory / stack / pointer | Pairs | Selectable names |
| --- | --- | --- | --- | --- | --- | --- | ---: | ---: |
| `tricore:LE:32:default` | `tricore.pspec` | `tricore.sla` | `tricore.cspec` | little | `-` | `ram:32` / `a10` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `tricore:LE:32:tc172x` | `tc172x.pspec` | `tricore.sla` | `tricore.cspec` | little | `-` | `ram:32` / `a10` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `tricore:LE:32:tc176x` | `tc176x.pspec` | `tricore.sla` | `tricore.cspec` | little | `-` | `ram:32` / `a10` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `tricore:LE:32:tc29x` | `tc29x.pspec` | `tricore.sla` | `tricore.cspec` | little | `-` | `ram:32` / `a10` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |

The source files live under `Ghidra/Processors/tricore/data/languages/`
(`tricore.ldefs`, `tricore.slaspec`, `tricore.sinc`, `tricore.pcp.sinc`,
`tricore.pspec`, `tc172x.pspec`, `tc176x.pspec`, `tc29x.pspec`,
`tricore.cspec`). `tricore.sinc` defines two address spaces:

- `ram` (`size=4`, default `ram_space`): 32-bit byte-addressed unified code and
  data space.
- `register` (`size=4`, `register_space`): 32-bit data GPRs `d0`..`d15`
  (paired as 64-bit `e0`, `e2`..`e14`), 32-bit address GPRs `a0`..`a15`
  (paired as 64-bit `p0`, `p2`..`p14`), `PC`, `PSW`, CSA/system registers
  (`PCXI`, `FCX`, `LCX`, `ISP`, `SYSCON`, `ICR`), PCP coprocessor registers,
  and a 4-byte `contextreg` (`PCPMode`).

All four `.pspec` files set `PC` as the program counter and configure
`TRICOREEmulateInstructionStateModifier` and `useropLibs="tricore"`; the
device-specific specs (`tc172x.pspec`, `tc176x.pspec`, `tc29x.pspec`) add
memory-mapped peripheral blocks and symbol definitions.

`tricore.cspec` (`pointer_bits = 32`, `stack_bits = 32`) marks `ram` and
address base registers `a0`, `a1`, `a8`, `a9` global, sets `a11` as the return
address register, bases the stack on `ram` (`a10`), declares `<prefersplit>`
for `e4`, `e6`, `p0`, and `p8`, stubs `saveCallerState`/`restoreCallerState`
via `<callotherfixup>`, and defines a single `__stdcall` prototype
(`extrapop="0"`, `stackshift="0"`):

- Inputs: `a4` for `hiddenret`, pointer arguments (`metatype="ptr"`) in
  `a4`..`a7`, 1..4-byte non-pointer arguments (`extension="inttype"`) in
  `d4`..`d7` and 5..8-byte non-pointer arguments in `e4`/`e6`, then
  4-byte-aligned `stack:0`, with `struct` `>=17` bytes converted to pointers.
- Outputs: 4-byte pointers in `a2`, 1..4-byte non-pointers in `d2`, and
  5..8-byte non-pointers in `e2`.
- Unaffected: `d8`..`d15`, `a0`, `a1`, `a8`..`a15`.

## Ferrodora coverage

Ferrodora covers instruction lifting for all 4 TriCore languages via
`tricore.sla` (`Architecture::Tricore`, `Architecture::TricoreTc172x`,
`Architecture::TricoreTc176x`, and `Architecture::TricoreTc29x` in
[packed.rs](../../../src/analysis/packed.rs), matching 16,576 inputs across all
4 variants in [tests/parity/README.md](../README.md#tricore-default-tc172x-tc176x-tc29x)),
and models `tricore.cspec` under `--abi tricore` and `--abi thiscall` (split
`a4`–`a7` pointer and `d4`–`d7` data lanes plus `stack:0`, `a2`/`d2` returns,
`a11` return address, `a10` stack, `d8`–`d15`/`a0`/`a1`/`a8`–`a15`
preservation, and `saveCallerState`/`restoreCallerState` no-op callother
fixups).

Headless Ghidra comparisons (`tricore-{default,tc172x,tc176x,tc29x}` and their
`-thiscall` cases on `tricore.raw`) close out all 8 selectable conventions
across all 4 pairs. 64-bit `e4`/`e6`/`e2` register pairs, hidden return
pointers and `>16`-byte struct pointer conversion remain in the broader feature
suite.

## Reproduce the inventory

Follow the [JDK 25 and headless setup](../README.md#run-against-ghidra-123-dev)
and run from the repository root with the pinned distribution.

```sh
work=$(mktemp -d)
XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" \
  "$GHIDRA_HEADLESS" "$work" inventory -scriptPath "$PWD/tests/parity" \
  -preScript TricoreInventory.java "$work/tricore.tsv" -deleteProject
diff -u tests/parity/targets/tricore.tsv "$work/tricore.tsv"
```

[TricoreInventory.java](../TricoreInventory.java) loads all 4 `tricore`
languages into temporary programs and gives each selectable name a separate
16-bit `ret` (`00 90`) stub at `ram:0x1000`. Before writing the TSV, it
requires nonempty C and the selected model name for all 8 selectable
conventions. The probe runs only Ghidra.

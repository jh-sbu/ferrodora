# Toy decompiler targets

[The inventory](toy.tsv) covers all **14 language and compiler ID pairs** in
the [pinned Ghidra 12.3 DEV mirror](../../../README.md#reference-and-comparisons).
All 13 languages in the `Toy` test processor module (`toy.ldefs`) and all 4
compiler specifications (`toy.cspec`, `toyPosStack.cspec`, `toy64.cspec`,
`toy64-long8.cspec`) are applicable. Ghidra decompiled a return stub under all
**28 prototype entries and 14 aliases** (42 selectable names total), with **no
resolver entries** and **no exclusions**.

## Reading the inventory

Use `(language, compiler, convention)` as the comparison key. Each tab-separated
row lists the exact IDs, spec filename, endianness, initial context, memory and
stack widths, pointer width and default convention. Expand both `prototypes`
and `aliases` to get the selectable names for that pair. Lists use commas and
`-` means empty. The default already appears in `prototypes`.

- `aliases` records `name=parent`. None of the four Toy compiler specs declares
  prototype aliases. Ghidra's `BasicCompilerSpec`
  (`BasicCompilerSpec.java:711`) synthesizes `__thiscall` using `__stdcall` as
  its parent, and `PrototypeModel` marks `__thiscall` with `hasThis = true`.
  The implicit 4-byte (32-bit) or 8-byte (64-bit) `this` pointer maps cleanly
  to `r12`.
- `resolvers` is empty (`-`); none of the Toy compiler specs declares
  `<resolveprototype>`.
- The probe only establishes that Ghidra accepts each selectable name and emits
  C for a bare `ret` (`f4 00` on big-endian, `00 f4` on little-endian) stub.
  Exercising `r12`..`r8` register arguments, `__stackcall` stack-only inputs,
  positive-growth stack offsets (`toyPosStack.cspec`), `long_size=8`
  (`toy64-long8.cspec`), `wordSize2` addressing, Harvard `data` accesses,
  delay slots (`brds`/`callds`), `testCallFixup`, and builder context
  instructions needs dedicated fixtures.

## Execution modes and address spaces

All 13 languages share the same endianness for instructions and data
(`define endian=big` or `define endian=little`) and report no initial context
values (`-`) at `ram:0x1000`. Alignment is 1 byte by default and 2 bytes on
`wordSize2` and `builder.align2`. Widths are in bits.

| Language ID | Processor spec | SLA file | Compiler spec(s) | Endian | Initial context | Memory / stack / pointer | Pairs | Selectable names |
| --- | --- | --- | --- | --- | --- | --- | ---: | ---: |
| `Toy:BE:32:default` | `toy.pspec` | `toy_be.sla` | `toy.cspec` | big | `-` | `ram:32` / `sp` 32 / 32 | 1 | 3 (`__stdcall`, `__stackcall`, `__thiscall`) |
| `Toy:BE:32:posStack` | `toy.pspec` | `toy_be_posStack.sla` | `toyPosStack.cspec` | big | `-` | `ram:32` / `sp` 32 / 32 | 1 | 3 (`__stdcall`, `__stackcall`, `__thiscall`) |
| `Toy:LE:32:default` | `toy.pspec` | `toy_le.sla` | `toy.cspec` | little | `-` | `ram:32` / `sp` 32 / 32 | 1 | 3 (`__stdcall`, `__stackcall`, `__thiscall`) |
| `Toy:BE:32:wordSize2` | `toy.pspec` | `toy_wsz_be.sla` | `toy.cspec` | big | `-` | `ram:32` (`wordsize=2`) / `sp` 32 / 32 | 1 | 3 (`__stdcall`, `__stackcall`, `__thiscall`) |
| `Toy:LE:32:wordSize2` | `toy.pspec` | `toy_wsz_le.sla` | `toy.cspec` | little | `-` | `ram:32` (`wordsize=2`) / `sp` 32 / 32 | 1 | 3 (`__stdcall`, `__stackcall`, `__thiscall`) |
| `Toy:BE:64:default` | `toy.pspec` | `toy64_be.sla` | `toy64.cspec`, `toy64-long8.cspec` | big | `-` | `ram:64` / `sp` 64 / 64 | 2 | 6 (3 per compiler) |
| `Toy:BE:64:harvard` | `toy_harvard.pspec` | `toy64_be_harvard.sla` | `toy64.cspec` | big | `-` | `ram:64` (data: `data:64`) / `sp` 64 / 64 | 1 | 3 (`__stdcall`, `__stackcall`, `__thiscall`) |
| `Toy:BE:64:harvard_rev` | `toy_harvard.pspec` | `toy64_be_harvard_rev.sla` | `toy64.cspec` | big | `-` | `ram:64` (data: `data:64`) / `sp` 64 / 64 | 1 | 3 (`__stdcall`, `__stackcall`, `__thiscall`) |
| `Toy:LE:64:default` | `toy.pspec` | `toy64_le.sla` | `toy64.cspec` | little | `-` | `ram:64` / `sp` 64 / 64 | 1 | 3 (`__stdcall`, `__stackcall`, `__thiscall`) |
| `Toy:BE:32:builder` | `toy.pspec` | `toy_builder_be.sla` | `toy.cspec` | big | `-` | `ram:32` / `sp` 32 / 32 | 1 | 3 (`__stdcall`, `__stackcall`, `__thiscall`) |
| `Toy:LE:32:builder` | `toy.pspec` | `toy_builder_le.sla` | `toy.cspec` | little | `-` | `ram:32` / `sp` 32 / 32 | 1 | 3 (`__stdcall`, `__stackcall`, `__thiscall`) |
| `Toy:BE:32:builder.align2` | `toy.pspec` | `toy_builder_be_align2.sla` | `toy.cspec` | big | `-` | `ram:32` / `sp` 32 / 32 | 1 | 3 (`__stdcall`, `__stackcall`, `__thiscall`) |
| `Toy:LE:32:builder.align2` | `toy.pspec` | `toy_builder_le_align2.sla` | `toy.cspec` | little | `-` | `ram:32` / `sp` 32 / 32 | 1 | 3 (`__stdcall`, `__stackcall`, `__thiscall`) |

The source files live under `Ghidra/Processors/Toy/data/languages/`
(`toy.ldefs`, `toy.sinc`, `toyInstructions.sinc`, `toy_builder.sinc`, 13
`toy*.slaspec` files, `toy.pspec`, `toy_harvard.pspec`, `toy.cspec`,
`toyPosStack.cspec`, `toy64.cspec`, `toy64-long8.cspec`). `toy.sinc` and the
Harvard slaspecs define:

- `ram` (`size=4` or `size=8`, `wordsize=1` or `wordsize=2` on `wordSize2`,
  default `ram_space`): code/data memory space containing memory-mapped `mmr0`
  at offset `0x0`.
- `data` (`size=8`, `wordsize=1`, `ram_space`): Harvard data space declared on
  `Toy:BE:64:harvard` (after `ram`) and `Toy:BE:64:harvard_rev` (before `ram`),
  selected via `<data_space space="data"/>` in `toy_harvard.pspec`.
- `register` (`size=2`, `register_space`): 16 GPRs (`r0`..`r12`, `sp`, `lr`,
  `pc`, aliased `a0`..`a15` in `toy.pspec`) with half-width low/high
  subregisters (`r0l`/`r0h`..`pcl`/`pch`), 1-byte flags (`C`, `Z`, `N`, `V`),
  and on `builder`/`builder.align2` an 8-byte `contextreg` (`fctx`, `nfctx`,
  and transient `phase`/`counter`).

All four compiler specs mark `ram` global, base the stack on `ram` (`sp`), and
define `__stdcall` (default) and `__stackcall` with `ram:0`, `sp`, and `lr`
unaffected (`r0`..`r7` also unaffected in `__stdcall`):

- `toy.cspec` (`pointer_bits = 32`, `long_size = 4`): `__stdcall`
  (`extrapop="unknown"`, `stackshift="4"`, `pointermax="8"`, 1..4-byte inputs
  `r12`..`r8` then 4-byte-aligned `stack:0`, output `r12`), `__stackcall`
  (`extrapop="4"`, `stackshift="4"`, `stack:4`), and `<callfixup name="testCallFixup">`
  targeting `fixme`.
- `toyPosStack.cspec` (`pointer_bits = 32`, `growth="positive"`): `__stdcall`
  (`stackshift="-4"`, `r12`..`r8` then `stack:0xfffffe0c`) and `__stackcall`
  (`stackshift="-4"`, `stack:0xfffffe08`).
- `toy64.cspec` (`pointer_bits = 64`, `long_size = 4`, `long_long_size = 8`):
  `__stdcall` (`extrapop="unknown"`, `stackshift="4"`, `pointermax="16"`,
  1..8-byte inputs `r12`..`r8` then `stack:0`, 1..8-byte output `r12`) and
  `__stackcall` (`extrapop="unknown"`, `stackshift="4"`, `stack:0`).
- `toy64-long8.cspec`: identical to `toy64.cspec` except `long_size = 8`.

## Ferrodora coverage

Ferrodora covers instruction lifting for all 13 Toy languages via their packed
`.sla` tables (`Architecture::ToyBe32` through `Architecture::ToyLe32BuilderAlign2`
in [packed.rs](../../../src/analysis/packed.rs), matching 53,871 inputs across
all 13 variants in [tests/parity/README.md](../README.md#toy-all-13-variants)),
and models `toy.cspec`, `toyPosStack.cspec`, `toy64.cspec`, and
`toy64-long8.cspec` under `--abi toy`, `--abi toy-stackcall` and
`--abi thiscall`.

Headless Ghidra comparisons (`toy-*` on `toy-be.raw` and `toy-le.raw`) close
out all 42 selectable conventions across all 14 pairs. Delay slots,
`testCallFixup` and builder context instructions remain in the broader feature
suite.

## Reproduce the inventory

Follow the [JDK 25 and headless setup](../README.md#run-against-ghidra-123-dev),
ensure the test-only `Toy` processor module
(`ref/ghidra/Ghidra/Processors/Toy/Module.manifest` and `data/languages`) is
copied into the unpacked Ghidra distribution as noted in
[tests/parity/README.md](../README.md#toy-all-13-variants), and run from the
repository root with the pinned distribution.

```sh
work=$(mktemp -d)
XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" \
  "$GHIDRA_HEADLESS" "$work" inventory -scriptPath "$PWD/tests/parity" \
  -preScript ToyInventory.java "$work/toy.tsv" -deleteProject
diff -u tests/parity/targets/toy.tsv "$work/toy.tsv"
```

[ToyInventory.java](../ToyInventory.java) loads all 13 `Toy` languages and 14
compiler spec pairs into temporary programs and gives each selectable name a
separate `ret` (`f4 00` BE or `00 f4` LE) stub at `ram:0x1000`. Before writing
the TSV, it requires nonempty C and the selected model name for all 42
selectable conventions. The probe runs only Ghidra.

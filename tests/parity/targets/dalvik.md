# Dalvik decompiler targets

[The inventory](dalvik.tsv) covers all **13 language and compiler ID pairs** in
the [pinned Ghidra 12.3 DEV mirror](../../../README.md#reference-and-comparisons).
All 13 languages (`Dalvik:LE:32:default` [deprecated], `Dalvik:LE:32:DEX_Base`,
`Dalvik:LE:32:DEX_KitKat`, `Dalvik:LE:32:ODEX_KitKat`,
`Dalvik:LE:32:DEX_Lollipop`, `Dalvik:LE:32:Marshmallow`,
`Dalvik:LE:32:DEX_Nougat`, `Dalvik:LE:32:DEX_Oreo`, `Dalvik:LE:32:DEX_Pie`,
`Dalvik:LE:32:DEX_Android10`, `Dalvik:LE:32:DEX_Android11`,
`Dalvik:LE:32:DEX_Android12` and `Dalvik:LE:32:DEX_Android13`) and the shared
compiler specification (`Dalvik_Base.cspec`) are applicable. Across the 13
pairs Ghidra decompiled a return stub under **13 prototype names and 13
aliases** (26 selectable names total), with **no exclusions**.

## Reading the inventory

Use `(language, compiler, convention)` as the comparison key. Each tab-separated
row lists the exact IDs, spec filename, endianness, initial context, memory and
stack widths, pointer width and default convention. Expand both `prototypes`
and `aliases` to get the selectable names for that pair. Lists use commas and
`-` means empty. The default already appears in `prototypes`.

- `aliases` records `name=parent`. `Dalvik_Base.cspec` does not declare any
  prototype aliases. Ghidra's `BasicCompilerSpec`
  (`BasicCompilerSpec.java:711`) synthesizes `__thiscall` using `__stdcall` as
  its parent, and `PrototypeModel` marks `__thiscall` with `hasThis = true`.
  The implicit 4-byte `this` pointer fits into the 1–500-byte `register:0x100`
  input `<pentry>` (`iv0`–`iv15`), so all 13 synthesized `__thiscall` aliases
  decompile cleanly.
- `resolvers` is empty (`-`) across all 13 pairs; `Dalvik_Base.cspec` does not
  declare `resolveprototype`.
- The probe only establishes that Ghidra accepts each name and emits C for a
  bare `return_void` (`0e 00`) stub. Because the synthetic probe program has no
  DEX/CDEX container header, `InjectPayloadDexParameters.getPcode` logs a
  non-fatal `Not a recognized DEX/CDEX variant` error and returns an empty
  `PcodeOp[]`, letting decompilation finish cleanly. Exercising real DEX/CDEX
  entry-parameter mapping (`InjectPayloadDexParameters`), `moveRangeToIV`
  (`InjectPayloadDexRange`), `ConstantPoolDex` resolution, `switchAssist`
  jump tables, wide 64-bit register pairs (`vw*`/`ivw*`), `resultreg`/`resultregw`
  returns and release-specific opcodes needs dedicated DEX/ODEX fixtures.

## Execution modes and address spaces

All 13 Dalvik languages are little-endian for instructions and data
(`define endian=little` in `Dalvik_Base.sinc`), with 1-byte SLEIGH alignment
(`define alignment=1`, Dalvik bytecode instructions are multiples of 16-bit
code units), no SLEIGH context registers (`context = -`), 32-bit `ram` and
32-bit `sp`/pointers. All 13 languages share `Dalvik_Base.pspec` and
`Dalvik_Base.cspec`. Widths are in bits.

| Language ID | Processor spec | SLA file | Endian | Initial context | Memory / stack / pointer | Pairs | Selectable names |
| --- | --- | --- | --- | --- | --- | ---: | ---: |
| `Dalvik:LE:32:default` (deprecated) | `Dalvik_Base.pspec` | `Dalvik_Base.sla` | little | `-` | `ram:32` / `sp` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `Dalvik:LE:32:DEX_Base` | `Dalvik_Base.pspec` | `Dalvik_Base.sla` | little | `-` | `ram:32` / `sp` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `Dalvik:LE:32:DEX_KitKat` | `Dalvik_Base.pspec` | `Dalvik_DEX_KitKat.sla` | little | `-` | `ram:32` / `sp` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `Dalvik:LE:32:ODEX_KitKat` | `Dalvik_Base.pspec` | `Dalvik_ODEX_KitKat.sla` | little | `-` | `ram:32` / `sp` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `Dalvik:LE:32:DEX_Lollipop` | `Dalvik_Base.pspec` | `Dalvik_DEX_Lollipop.sla` | little | `-` | `ram:32` / `sp` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `Dalvik:LE:32:Marshmallow` | `Dalvik_Base.pspec` | `Dalvik_DEX_Marshmallow.sla` | little | `-` | `ram:32` / `sp` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `Dalvik:LE:32:DEX_Nougat` | `Dalvik_Base.pspec` | `Dalvik_DEX_Nougat.sla` | little | `-` | `ram:32` / `sp` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `Dalvik:LE:32:DEX_Oreo` | `Dalvik_Base.pspec` | `Dalvik_DEX_Oreo.sla` | little | `-` | `ram:32` / `sp` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `Dalvik:LE:32:DEX_Pie` | `Dalvik_Base.pspec` | `Dalvik_DEX_Pie.sla` | little | `-` | `ram:32` / `sp` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `Dalvik:LE:32:DEX_Android10` | `Dalvik_Base.pspec` | `Dalvik_DEX_Android10.sla` | little | `-` | `ram:32` / `sp` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `Dalvik:LE:32:DEX_Android11` | `Dalvik_Base.pspec` | `Dalvik_DEX_Android11.sla` | little | `-` | `ram:32` / `sp` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `Dalvik:LE:32:DEX_Android12` | `Dalvik_Base.pspec` | `Dalvik_DEX_Android12.sla` | little | `-` | `ram:32` / `sp` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `Dalvik:LE:32:DEX_Android13` | `Dalvik_Base.pspec` | `Dalvik_DEX_Android12.sla` | little | `-` | `ram:32` / `sp` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |

The source files live under `Ghidra/Processors/Dalvik/data/languages/`
(`Dalvik.ldefs`). The 13 languages share `Dalvik_Base.sinc` and vary only in
release-specific opcode includes (`0x73`, `0xe3`–`0xff`), compiling to eight
distinct SLA tables (`default`/`DEX_Base` share `Dalvik_Base.sla`;
`DEX_KitKat` and `DEX_Lollipop` compile identically; `DEX_Pie`,
`DEX_Android10` and `DEX_Android11` compile identically; `DEX_Android12` and
`DEX_Android13` share `Dalvik_DEX_Android12.sla`). Dalvik defines two 32-bit
address spaces:

- `ram` (`size=4`, default `ram_space`): 32-bit byte-addressed bytecode and
  DEX/ODEX data space.
- `register` (`size=4`, `register_space`): synthetic VM registers `sp`
  (`0x0`), `fp` (`0x4`), `resultreg` (`0x8`, 4 bytes) overlapping `resultregw`
  (`0x8`, 8 bytes); 16 designated input registers `iv0`–`iv15` (`0x100`–`0x13f`)
  with overlapping 8-byte wide aliases `ivw0`–`ivw14`; and 256 local frame
  registers `v0`–`v255` (`0x1000`–`0x13ff`) with overlapping 8-byte wide
  aliases `vw0`–`vw254`.

`Dalvik_Base.pspec` disables generic analyzers in favor of Android DEX/CDEX/ODEX
analyzers, installs `ghidra.dalvik.dex.inject.PcodeInjectLibraryDex` (providing
`InjectPayloadDexParameters`, `InjectPayloadDexRange` and `ConstantPoolDex`),
restricts `<inferptrbounds>` to `ram:0..0` so bytecode constants are not
inferred as pointers, and defines the `switchAssist` `<jumpassist>` for packed
and sparse switch tables.

`Dalvik_Base.cspec` sets an explicit `<data_organization>` reflecting Java/Dalvik
types (`pointer_size=4`, `default_pointer_alignment=4`, `machine_alignment=2`,
`default_alignment=1`, `char_type signed="false"`, `char_size=2`,
`wchar_size=2`, `short_size=2`, `integer_size=4`, `long_size=8`,
`long_long_size=8`, `float_size=4`, `double_size=8`, `long_double_size=16`,
with 8-byte values aligned to 4 bytes), marks `ram` global, bases a
negative-growth stack on 32-bit `ram` with `sp` (`stack_bits = 32`), declares
a dynamic `<callotherfixup targetop="moveRangeToIV"/>`, and defines a single
`__stdcall` prototype (`extrapop="0"`, `stackshift="0"`):

- Input: 1–500-byte 4-byte-aligned register block starting at `register:0x100`
  (`iv0` onward, `extension="inttype"`), mapped into the method's trailing `v*`
  frame registers by dynamic `<pcode inject="uponentry" dynamic="true"/>`.
- Output: 1–8-byte `resultregw` (`extension="inttype"`).
- Unaffected: `fp` and the entire 256-register local frame window
  `register:0x1000` (`size=0x400`, `v0`–`v255`).

## Ferrodora coverage

Ferrodora covers instruction lifting for all 13 Dalvik languages across all
eight distinct compiled SLA tables (`Architecture::Dalvik` through
`Architecture::DalvikDexAndroid13` in [packed.rs](../../../src/analysis/packed.rs),
matching 50,562 inputs in
[tests/parity/README.md](../README.md#dalvik-dex-and-odex-across-android-releases)),
and models `Dalvik_Base.cspec` under `--abi dalvik` and `--abi thiscall`
(`sp` stack, `register:0x100` parameter window, `resultregw` output, `fp` and
`register:0x1000:0x400` preservation).

Headless Ghidra comparisons (`dalvik*` on `dalvik.raw`) close out all 26
selectable conventions across all 13 pairs. DEX/ODEX loading, dynamic
`uponentry`/`moveRangeToIV` p-code injection, constant-pool resolution and
`switchAssist` remain in the broader feature suite.

## Reproduce the inventory

Follow the [JDK 25 and headless setup](../README.md#run-against-ghidra-123-dev)
and run from the repository root with the pinned distribution.

```sh
work=$(mktemp -d)
XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" \
  "$GHIDRA_HEADLESS" "$work" inventory -scriptPath "$PWD/tests/parity" \
  -preScript DalvikInventory.java "$work/dalvik.tsv" -deleteProject
diff -u tests/parity/targets/dalvik.tsv "$work/dalvik.tsv"
```

[DalvikInventory.java](../DalvikInventory.java) loads each Dalvik language and
compiler spec into a temporary program and gives each selectable name a
separate `return_void` (`0e 00`) return stub at `ram:0x1000`. Before writing
the TSV, it requires nonempty C and the selected model name for all 26
convention checks across the 13 pairs. The probe runs only Ghidra.

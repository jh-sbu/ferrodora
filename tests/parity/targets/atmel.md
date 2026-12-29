# Atmel (AVR8 and AVR32) decompiler targets

[The inventory](atmel.tsv) covers all **7 language and compiler ID pairs** in
the [pinned Ghidra 12.3 DEV mirror](../../../README.md#reference-and-comparisons).
All 5 languages (`avr32:BE:32:default`, `avr8:LE:16:default`,
`avr8:LE:16:extended` [deprecated], `avr8:LE:16:atmega256` and
`avr8:LE:24:xmega`) and all 5 compiler specifications (`avr32a.cspec`,
`avr8gcc.cspec`, `avr8egcc.cspec`, `avr8iarV1.cspec` and
`avr8imgCraftV8.cspec`) are applicable. Across the 7 pairs Ghidra decompiled a
return stub under **11 prototype names and 7 aliases** (18 selectable names
total), with **no exclusions**.

## Reading the inventory

Use `(language, compiler, convention)` as the comparison key. Each tab-separated
row lists the exact IDs, spec filename, endianness, initial context, memory and
stack widths, pointer width and default convention. Expand both `prototypes`
and `aliases` to get the selectable names for that pair. Lists use commas and
`-` means empty. The default already appears in `prototypes`.

- `aliases` records `name=parent`. None of the five `.cspec` files declare
  explicit prototype aliases. Ghidra's `BasicCompilerSpec`
  (`BasicCompilerSpec.java:711`) synthesizes `__thiscall` when absent, using
  each pair's default `__stdcall` model as its parent, and `PrototypeModel`
  marks `__thiscall` with `hasThis = true`. All 7 synthesized `__thiscall`
  aliases decompile cleanly because every Atmel compiler spec provides register
  and/or stack `<pentry>` slots large enough for the implicit `this` pointer
  (4 bytes on AVR32, 2 bytes on AVR8).
- `resolvers` is empty (`-`) across all 7 pairs; none of the compiler specs
  declare `resolveprototype`.
- The probe only establishes that Ghidra accepts each name and emits C for a
  bare return stub (`ret` `0x9508` on AVR8, `retal r12` `0x5efc` on AVR32).
  Exercising actual register and stack parameter passing, GCC AVR8 byte-pair
  joining and odd-size rounding rules, varargs stack fallback, `Y`-based data
  stacks in IAR/ImageCraft, Harvard `code`/`codebyte`/`mem` spaces, volatile
  I/O ranges, `R1=0` tracked context, and `EIND`/`RAMP*` extended addressing
  needs dedicated fixtures.

## Execution modes and address spaces

AVR32 is big-endian with 2-byte instruction alignment (`define alignment=2` in
`avr32a.slaspec`) and a flat 32-bit `RAM` space. All four AVR8 languages are
little-endian with 2-byte instruction alignment (`define alignment=2` in
`avr8.sinc`) and a word-addressed (`wordsize=2`) Harvard `code` space alongside
byte-addressed `mem` and `codebyte` spaces. None of the `.pspec` files
initialize SLEIGH `contextreg` fields (`context = -`); the three AVR8 `.pspec`
files instead declare `<tracked_set space="code"><set name="R1" val="0"/></tracked_set>`
for the GCC zero register. Widths are in bits.

| Language ID | Processor spec | SLA file | Endian | Initial context | Memory / stack / pointer | Pairs | Selectable names |
| --- | --- | --- | --- | --- | --- | ---: | ---: |
| `avr32:BE:32:default` | `avr32a.pspec` | `avr32a.sla` | big | `-` | `RAM:32` / `SP` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `avr8:LE:16:default` | `avr8.pspec` | `avr8.sla` | little | `-` | `code:16` / `SP` or `Y` 16 / 16 | 3 | 7 (`__stdcall` ×3, `__stackcall`, `__thiscall` ×3) |
| `avr8:LE:16:extended` (deprecated) | `avr8.pspec` | `avr8eind.sla` | little | `-` | `code:24` / `SP` 16 / 16 | 1 | 3 (`__stdcall`, `__stackcall`, `__thiscall`) |
| `avr8:LE:16:atmega256` | `atmega256.pspec` | `avr8eind.sla` | little | `-` | `code:24` / `SP` 16 / 16 | 1 | 3 (`__stdcall`, `__stackcall`, `__thiscall`) |
| `avr8:LE:24:xmega` | `avr8xmega.pspec` | `avr8xmega.sla` | little | `-` | `code:24` / `SP` 16 / 16 | 1 | 3 (`__stdcall`, `__stackcall`, `__thiscall`) |

The source files live under `Ghidra/Processors/Atmel/data/languages/`
(`avr32a.ldefs` and `avr8.ldefs`).

- `avr32:BE:32:default` (`avr32a.slaspec`, `avr32a.pspec`): unified 32-bit
  default `RAM` and 16-bit `register` space containing general registers
  `R0`–`R12`, `SP`, `LR`, `PC`, status/system registers (`SR`, `EVBA`, etc.),
  individual flag bytes, and transient `noflow` `contextreg` fields.
- `avr8:LE:16:default` (`avr8.slaspec`, `avr8.pspec`): `PCBYTESIZE=2`,
  `HASEIND=0`. Harvard layout with 16-bit word-addressed (`wordsize=2`) default
  `code`, 16-bit byte-addressed `codebyte` (byte-mapped onto `code:0x0` for
  `0x10000` bytes), 16-bit byte-addressed `mem` (`regalias` `0x00..0x1f`,
  `iospace` `0x20..0xef`, `mem` `0x100..0xfff`, volatile `0x20..0x57` and
  `0x60..0xff`), and 16-bit `register` space (holding `SP` = `SPH:SPL`, `PC`,
  flags, and `contextreg` with `useSkipCond`/`phase`). General registers
  `R0`–`R25`, `X`, `Y`, `Z` live at `mem:0x00..0x1f`.
- `avr8:LE:16:extended` (`avr8eind.slaspec`, `avr8.pspec`, marked
  `deprecated="true"` in `avr8.ldefs`) and `avr8:LE:16:atmega256`
  (`avr8eind.slaspec`, `atmega256.pspec`): `PCBYTESIZE=3`, `HASEIND=1`, giving
  24-bit word-addressed `code` (`code:24`, 22-bit program counter with `EIND`
  at `mem:0x5c`) and 24-bit `codebyte` while keeping 16-bit `mem` and 16-bit
  data pointers (`pointer_bits = 16`). `atmega256.pspec` maps `iospace` at
  `mem:0x20..0x1ff`, `sram` at `mem:0x200..0x41ff`, `codebyte` of length
  `0x40000`, and interrupt vectors through `code:0x0070` (Ghidra logs a
  non-fatal `invalid symbol definition: SCRSTRLH` warning for the trailing
  space on line 265 of `atmega256.pspec`).
- `avr8:LE:24:xmega` (`avr8xmega.slaspec`, `avr8xmega.pspec`): `PCBYTESIZE=3`,
  `HASEIND=1`, `IO_START=0`, `EIND=0x3c`, and `REGISTER_SPACE=register` so
  general registers `R0`–`R25`, `X`, `Y`, `Z` live in `register` rather than
  `mem`. `avr8xmega.pspec` maps `iospace` (`mem:0x00..0xfff`), `eeprom`
  (`mem:0x1000..0x1fff`), `sram` (`mem:0x2000..0x5fff`), `codebyte` (`0x40000`
  bytes), volatile ranges `mem:0x00..0x37` and `0x40..0xfff`, and interrupt
  vectors through `code:0x00f8`.

All five compiler specifications use negative-growth stacks:

- `avr32a.cspec` (`avr32:BE:32:default` / `default`): `SP` in 32-bit `RAM`,
  `__stdcall` (`extrapop="unknown"`, `stackshift="4"`). Inputs: 1–4-byte
  `R12`–`R8`, then 4-byte-aligned `stack:0`; output: 1–4-byte `R12`;
  unaffected: `RAM:0` (4 bytes), `SP`, `LR`, `R0`–`R7`; killed by call: `Z`.
- `avr8gcc.cspec` (`avr8:LE:16:default` / `gcc`): `SP` in 16-bit `mem`,
  explicit `<data_organization>` (`pointer_size=2`, `integer_size=2`,
  `long_size=4`, `double_size=4`), `__stdcall` (`extrapop="2"`,
  `stackshift="2"`) and `__stackcall` (`extrapop="2"`, `stackshift="2"`).
  `__stdcall` inputs use byte entries `R25` down to `R8` with join rules
  (`reversesignif="true"`, odd-size rounding to even register pairs, varargs
  and overflow forced to `stack:3`) and outputs `R25` down to `R18` (padded to
  power-of-two widths); `__stackcall` takes inputs at `stack:3` and returns in
  `R25R24`. Unaffected: `SP`, `R1`–`R17`, `Y`; killed by call (in `__stdcall`):
  `R0`, `R18`–`R25`, `Xlo`, `Xhi`, `Zlo`, `Zhi`.
- `avr8egcc.cspec` (`avr8:LE:16:extended`, `avr8:LE:16:atmega256`,
  `avr8:LE:24:xmega` / `gcc`): same `<data_organization>` (`pointer_size=2`)
  and callee-saved/killed register sets as `avr8gcc.cspec`, but with
  `extrapop="3"`, `stackshift="3"` and stack arguments at `stack:4` for 3-byte
  return addresses (`PCBYTESIZE=3`). `__stdcall` declares 1–2-byte pair inputs
  `R25R24` down to `R9R8` plus `stack:4`, and both `__stdcall` and
  `__stackcall` declare joined outputs in `R25R24`, `R25R24:R23R22`, and
  `R25R24:R23R22:R21R20:R19R18`.
- `avr8iarV1.cspec` (`avr8:LE:16:default` / `iarV1`): dual-stack IAR AVR
  convention using `Y` as the 16-bit data stack pointer in `mem` (`SP` is the
  return-address code stack), `__stdcall` (`extrapop="0"`, `stackshift="0"`,
  `strategy="register"`). Inputs: 1–2-byte `R17R16`, 3–4-byte `R19R18:R17R16`,
  1–2-byte `R21R20`, 3–4-byte `R23R22:R21R20`, then `stack:0`; outputs:
  `R17R16` (1–2 bytes) or `R19R18:R17R16` (3–4 bytes); unaffected: `Y`, `SP`.
- `avr8imgCraftV8.cspec` (`avr8:LE:16:default` / `imgCraftV8`): dual-stack
  ImageCraft v8 convention using `Y` as the 16-bit data stack pointer in `mem`,
  `__stdcall` (`extrapop="0"`, `stackshift="0"`, `strategy="register"`).
  Inputs: 1–2-byte `R17R16`, 1–2-byte `R19R18`, then `stack:0`; output:
  1–2-byte `R17R16`; unaffected: `Y`, `SP`.

## Ferrodora coverage

Ferrodora covers ELF loader section placement for `avr8:LE:16:default`
(`avr.o` in [tests/parity/README.md](../README.md)) and instruction lifting for
all five Atmel languages (`Architecture::Avr32`, `Avr8`, `Avr8Extended`,
`Avr8Atmega256` and `Avr8Xmega` in [packed.rs](../../../src/analysis/packed.rs)),
but [ABI selection](../../../src/analysis/abi.rs) has no AVR8 or AVR32 calling
convention yet and no Atmel decompiled-C parity comparisons exist. Modeling
AVR32 `RAM:32` and AVR8 Harvard `code`/`codebyte`/`mem` spaces, GCC 16-bit and
24-bit (`extrapop=2` vs `extrapop=3`) register-pair/join rules, IAR/ImageCraft
`Y` data stacks, `R1=0` tracked context, and decompiler parity across all 7
pairs are closed out under `--abi avr32`, `--abi avr8-gcc`,
`--abi avr8-stackcall`, `--abi avr8-iar`, `--abi avr8-imgcraft` and
`--abi thiscall`.

Headless Ghidra comparisons (`avr32*`, `avr8*` on `avr32.raw` and `avr8.raw`)
close out all 18 selectable conventions across all 7 pairs. GCC AVR8 byte-pair
joining, varargs stack fallback, and `EIND`/`RAMP*` extended addressing remain
in the broader feature suite.

## Reproduce the inventory

Follow the [JDK 25 and headless setup](../README.md#run-against-ghidra-123-dev)
and run from the repository root with the pinned distribution.

```sh
work=$(mktemp -d)
XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" \
  "$GHIDRA_HEADLESS" "$work" inventory -scriptPath "$PWD/tests/parity" \
  -preScript AtmelInventory.java "$work/atmel.tsv" -deleteProject
diff -u tests/parity/targets/atmel.tsv "$work/atmel.tsv"
```

[AtmelInventory.java](../AtmelInventory.java) loads each compiler spec into a
temporary program and gives each selectable name a separate return stub (`ret`
`0x9508` on AVR8 at byte offset `0x200` = word address `code:0x100`, clear of
Xmega vectors through `code:0x00f8`; `retal r12` `0x5efc` on AVR32 at
`RAM:0x200`). Before writing the TSV, it requires nonempty C and the selected
model name for all 18 selectable conventions across the 7 pairs. The probe runs
only Ghidra.

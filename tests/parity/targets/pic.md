# PIC decompiler targets

[The inventory](pic.tsv) covers all **13 language and compiler ID pairs** in
the [pinned Ghidra 12.3 DEV mirror](../../../README.md#reference-and-comparisons).
All 13 languages in the `PIC` processor module across `pic12c5xx.ldefs`,
`pic16c5x.ldefs`, `pic16.ldefs`, `pic17c7xx.ldefs`, `pic18.ldefs`, and
`PIC24.ldefs` and all 7 compiler specifications (`pic12c5xx.cspec`,
`pic16c5x.cspec`, `pic16.cspec`, `pic16f.cspec`, `pic17c7xx.cspec`,
`pic18.cspec`, and `PIC24.cspec`) are applicable. Across the 13 pairs Ghidra
decompiled a return stub under **20 prototype names and 9 aliases** (29
applicable selectable names total), with **no resolver entries** and **4
excluded aliases** (`__thiscall` on `PIC-16:LE:16:PIC-16`,
`PIC-16:LE:16:PIC-16F`, `PIC-17:LE:16:PIC-17C7xx`, and `PIC-18:LE:24:PIC-18`).

## Reading the inventory

Use `(language, compiler, convention)` as the comparison key. Each tab-separated
row lists the exact IDs, spec filename, endianness, initial context, memory and
stack widths, pointer width and default convention. Expand both `prototypes`
and `aliases` to get the selectable names for that pair. Lists use commas and
`-` means empty. The default already appears in `prototypes`.

- `aliases` records `name=parent`. None of the 7 PIC compiler specs declares
  any prototype aliases. Ghidra's `BasicCompilerSpec`
  (`BasicCompilerSpec.java:711`) synthesizes `__thiscall` using the default
  convention as its parent (`__fastcall` on the 7 PIC-24/dsPIC languages,
  `__stdcall` on the 6 8-bit PIC languages), and `PrototypeModel` marks
  `__thiscall` with `hasThis = true`.
  - On all 7 PIC-24/dsPIC languages, the implicit 2-byte `this` pointer fits
    into `W0`.
  - On `PIC-12:LE:16:PIC-12C5xx` and `PIC-16:LE:16:PIC-16C5x`, `<data_space
    space="DATA"/>` selects the 8-bit `DATA` space (`size=1`), so the implicit
    1-byte `this` pointer fits into 1-byte `W`.
  - On `PIC-16:LE:16:PIC-16`, `PIC-16:LE:16:PIC-16F`, `PIC-17:LE:16:PIC-17C7xx`,
    and `PIC-18:LE:24:PIC-18`, `__thiscall` is excluded as inapplicable (see
    [Exclusions](#exclusions)).
- `resolvers` is empty (`-`); none of the 7 PIC compiler specs declares
  `<resolveprototype>`.
- The probe only establishes that Ghidra accepts each applicable name and emits
  C for a bare return stub (`RETLW 0` on PIC-12C5xx/PIC-16C5x, `RETURN` on
  PIC-16/PIC-16F/PIC-17C7xx, `RETURN 0` on PIC-18, `return` on PIC-24/dsPIC).
  Exercising banked `DATA` addressing (`FSR`/`RP`/`BSR`/`PCLATH`), hardware
  call stacks (`HWSTACK`), `PIC24` register and stack arguments (`W0`..`W7`,
  `W1W0`/`W1W0:W3W2`, positive-growth `W15` stack), and DSP accumulator
  instructions needs dedicated fixtures.

## Exclusions

Four synthesized `__thiscall` aliases are excluded from decompiler parity:

- `PIC-16:LE:16:PIC-16` (`default`, `__thiscall`)
- `PIC-16:LE:16:PIC-16F` (`default`, `__thiscall`)
- `PIC-17:LE:16:PIC-17C7xx` (`default`, `__thiscall`)
- `PIC-18:LE:24:PIC-18` (`default`, `__thiscall`)

All four compiler specs (`pic16.cspec`, `pic16f.cspec`, `pic17c7xx.cspec`,
`pic18.cspec`) define only a single 1-byte register input `<pentry>` (`W` or
`WREG`, `minsize="1" maxsize="1"`) and no stack input `<pentry>`. On `PIC-16`,
`PIC-16F`, and `PIC-17C7xx`, `<data_space space="DATA"/>` points to a 16-bit
(`size=2`) `DATA` space; on `PIC-18`, no `<data_space>` is declared so the
default `CODE` space (`size=3`, 24-bit) applies. In all four cases the implicit
2- or 3-byte `this` pointer cannot fit in the 1-byte input slot, and Ghidra's
`ParamListStandard::assignMap`
(`Ghidra/Features/Decompiler/src/decompile/cpp/fspec.cc:801`) fails with
`Low-level Error: Cannot assign parameter address for ` (`ParamUnassignedError`).
[PicInventory.java](../PicInventory.java) verifies this failure on all four
languages so any upstream change is caught.

## Execution modes and address spaces

All 13 PIC languages are little-endian Harvard architectures with separate
program (`CODE` or `rom`) and data (`DATA` or `ram`) address spaces and
2-byte instruction alignment (`define alignment=2`). Widths are in bits.

| Language ID | Processor spec | SLA file | Compiler spec | Endian | Initial context | Memory / stack / pointer | Pairs | Applicable names | Excluded names |
| --- | --- | --- | --- | --- | --- | --- | ---: | ---: | ---: |
| `PIC-12:LE:16:PIC-12C5xx` | `pic12c5xx.pspec` | `pic12c5xx.sla` | `pic12c5xx.cspec` | little | `-` | `CODE:16` / `STKPTR` 8 / 16 | 1 | 2 (`__stdcall`, `__thiscall`) | 0 |
| `PIC-16:LE:16:PIC-16` | `pic16.pspec` | `pic16.sla` | `pic16.cspec` | little | `doPseudo=0` | `CODE:16` / `STKPTR` 8 / 16 | 1 | 1 (`__stdcall`) | 1 (`__thiscall`) |
| `PIC-16:LE:16:PIC-16C5x` | `pic16c5x.pspec` | `pic16c5x.sla` | `pic16c5x.cspec` | little | `-` | `CODE:16` / `STKPTR` 8 / 16 | 1 | 2 (`__stdcall`, `__thiscall`) | 0 |
| `PIC-16:LE:16:PIC-16F` | `pic16f.pspec` | `pic16f.sla` | `pic16f.cspec` | little | `doPseudo=0` | `CODE:16` / `STKPTR` 8 / 16 | 1 | 1 (`__stdcall`) | 1 (`__thiscall`) |
| `PIC-17:LE:16:PIC-17C7xx` | `pic17c7xx.pspec` | `pic17c7xx.sla` | `pic17c7xx.cspec` | little | `-` | `CODE:16` / `STKPTR` 8 / 16 | 1 | 1 (`__stdcall`) | 1 (`__thiscall`) |
| `PIC-18:LE:24:PIC-18` | `pic18.pspec` | `pic18.sla` | `pic18.cspec` | little | `-` | `CODE:24` / `STKPTR` 8 / 24 | 1 | 1 (`__stdcall`) | 1 (`__thiscall`) |
| `PIC-24E:LE:24:default` | `PIC24.pspec` | `PIC24E.sla` | `PIC24.cspec` | little | `-` | `rom:24` / `W15` 16 / 16 | 1 | 3 (`__fastcall`, `__stdcall`, `__thiscall`) | 0 |
| `PIC-24F:LE:24:default` | `PIC24.pspec` | `PIC24F.sla` | `PIC24.cspec` | little | `-` | `rom:24` / `W15` 16 / 16 | 1 | 3 (`__fastcall`, `__stdcall`, `__thiscall`) | 0 |
| `PIC-24H:LE:24:default` | `PIC24.pspec` | `PIC24H.sla` | `PIC24.cspec` | little | `-` | `rom:24` / `W15` 16 / 16 | 1 | 3 (`__fastcall`, `__stdcall`, `__thiscall`) | 0 |
| `dsPIC30F:LE:24:default` | `PIC24.pspec` | `dsPIC30F.sla` | `PIC24.cspec` | little | `-` | `rom:24` / `W15` 16 / 16 | 1 | 3 (`__fastcall`, `__stdcall`, `__thiscall`) | 0 |
| `dsPIC33C:LE:24:default` | `PIC24.pspec` | `dsPIC33C.sla` | `PIC24.cspec` | little | `-` | `rom:24` / `W15` 16 / 16 | 1 | 3 (`__fastcall`, `__stdcall`, `__thiscall`) | 0 |
| `dsPIC33E:LE:24:default` | `PIC24.pspec` | `dsPIC33E.sla` | `PIC24.cspec` | little | `-` | `rom:24` / `W15` 16 / 16 | 1 | 3 (`__fastcall`, `__stdcall`, `__thiscall`) | 0 |
| `dsPIC33F:LE:24:default` | `PIC24.pspec` | `dsPIC33F.sla` | `PIC24.cspec` | little | `-` | `rom:24` / `W15` 16 / 16 | 1 | 3 (`__fastcall`, `__stdcall`, `__thiscall`) | 0 |

The source files live under `Ghidra/Processors/PIC/data/languages/`. The
address spaces and compiler specs group into two tiers:

- **8-bit PIC families** (`PIC-12C5xx`, `PIC-16C5x`, `PIC-16`, `PIC-16F`,
  `PIC-17C7xx`, `PIC-18`): each defines four spaces: `CODE` (default;
  word-addressed `wordsize=2` 16-bit on PIC-12/16/17, byte-addressed 24-bit on
  PIC-18), `DATA` (8-bit on PIC-12C5xx/PIC-16C5x, 16-bit on PIC-16/17/18),
  `HWSTACK` (8-bit `size=1`, positive-growth hardware call stack indexed by
  `STKPTR`), and `register` (`size=2`). `pic16.pspec` and `pic16f.pspec`
  initialize `doPseudo=0` on `CODE` and track `PCLATH` (plus `RP`/`SkipNext`
  or `BSR`). Each cspec defines a single `__stdcall` prototype (`extrapop="-2"`,
  `stackshift="-2"`, or `-4` on PIC-18) with a 1-byte `W` or `WREG` input and
  output and `<localrange>` `stack:0x0..0xf`. `pic12c5xx`, `pic16c5x`, `pic16`,
  and `pic18` also declare `<spacebase>` frame pointers (`FSR` or
  `FSR0`..`FSR2`) in `DATA`.
- **16-bit PIC-24 and dsPIC30F/33 families** (`PIC-24E/F/H`, `dsPIC30F`,
  `dsPIC33F/E/C`): all seven share `PIC24.sinc`, `PIC24.pspec` (setting
  `<data_space space="ram"/>` and `minimumDataImageBase = 0x1000`), and
  `PIC24.cspec`. They define three spaces: `rom` (`size=3`, `wordsize=2`,
  default 24-bit word-addressed program space with 32-bit instruction slots),
  `ram` (`size=2`, 16-bit byte-addressed data space with memory-mapped working
  registers `W0`..`W15` at `0x0..0x23`), and `register` (`size=2`).
  `PIC24.cspec` sets 16-bit pointers and `int`, bases a positive-growth 16-bit
  stack on `ram` (`W15`), and defines two prototypes (`extrapop="-4"`,
  `stackshift="-4"`):
  - `__fastcall` (default): 1..2-byte `W0`..`W7` inputs, then 2-byte-aligned
    `stack:0xfe0a` (`minsize="1" maxsize="500"`); 1..4-byte `W1W0` or
    5..8-byte joined `W1W0:W3W2` output; `W8`..`W15` unaffected; `W0` killed by
    call.
  - `__stdcall`: stack-only inputs (`stack:0xfe0a`), same outputs, unaffected,
    and killed-by-call sets.

## Ferrodora coverage

Ferrodora covers instruction lifting for all 13 PIC languages across all 12
distinct compiled SLA tables (`Architecture::Pic12C5xx`, `Pic16`, `Pic16C5x`,
`Pic16F`, `Pic17C7xx`, `Pic18`, `Pic24E`, `Pic24F`/`Pic24H`, `DsPic30F`,
`DsPic33F`, `DsPic33E`, and `DsPic33C` in
[packed.rs](../../../src/analysis/packed.rs), matching 556,008 inputs in
[tests/parity/README.md](../README.md#pic-pic-1216171824-and-dspic30f33)) as
well as `dsPIC30F` relocatable ELF32 split-space loading (`pic30.o`), and
models all 7 PIC compiler specs under `--abi pic12`, `--abi pic16c5x`,
`--abi pic16`, `--abi pic17`, `--abi pic18`, `--abi pic24-fastcall`,
`--abi pic24-stdcall` and `--abi thiscall` (with the 4 inapplicable
`__thiscall` aliases excluded).

Headless Ghidra comparisons (`pic12*`, `pic16*`, `pic17`, `pic18`, `pic24*`,
`dspic*`) close out all 29 applicable conventions across all 13 pairs.

## Reproduce the inventory

Follow the [JDK 25 and headless setup](../README.md#run-against-ghidra-123-dev)
and run from the repository root with the pinned distribution.

```sh
work=$(mktemp -d)
XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" \
  "$GHIDRA_HEADLESS" "$work" inventory -scriptPath "$PWD/tests/parity" \
  -preScript PicInventory.java "$work/pic.tsv" -deleteProject
diff -u tests/parity/targets/pic.tsv "$work/pic.tsv"
```

[PicInventory.java](../PicInventory.java) loads all 13 PIC languages into
temporary programs and gives each selectable name a separate little-endian
return stub (`RETLW 0` `00 08` on PIC-12C5xx and PIC-16C5x, `RETURN` `08 00` on
PIC-16 and PIC-16F, `RETURN` `02 00` on PIC-17C7xx, `RETURN 0` `12 00` on
PIC-18, and `return` `00 00 06 00` on PIC-24/dsPIC) at word/byte address
`0x1000`. Before writing the TSV, it requires nonempty C and the selected model
name for all 29 applicable conventions and verifies that `__thiscall` fails
with `Cannot assign parameter address` on `PIC-16:LE:16:PIC-16`,
`PIC-16:LE:16:PIC-16F`, `PIC-17:LE:16:PIC-17C7xx`, and `PIC-18:LE:24:PIC-18`.
The probe runs only Ghidra.

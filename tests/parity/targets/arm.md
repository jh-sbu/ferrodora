# ARM decompiler targets

[The inventory](arm.tsv) covers all **49 language and compiler ID pairs**
in the [pinned Ghidra 12.3 DEV mirror](../../../README.md#reference-and-comparisons).
All 22 languages and four compiler specifications are applicable. Across the
49 pairs Ghidra decompiled a return stub under **99 prototype names and 49
aliases** (148 selectable names total). Each count includes repeated names under
different pairs. No pair or selectable name was excluded.

## Reading the inventory

Use `(language, compiler, convention)` as the comparison key. Each tab-separated
row lists the exact IDs, spec filename, endianness, initial context, memory and
stack widths, pointer width and default convention. Expand both `prototypes`
and `aliases` to get the selectable names for that pair. Lists use commas and
`-` means empty. The default already appears in `prototypes`.

- `aliases` records `name=parent`. None of the four ARM compiler specs declare
  explicit prototype aliases. Ghidra's `BasicCompilerSpec` adds `__thiscall`
  when absent, using each pair's default model (`__stdcall`) as its parent.
  Keep each alias as a separate selection because `__thiscall` can imply a
  `this` parameter.
- `resolvers` is empty (`-`) across all 49 pairs; none of the four ARM compiler
  specs declare `resolveprototype`.
- Special models such as `processEntry` remain in scope. The probe only
  establishes that Ghidra accepts each name and emits C. Exercising their actual
  entry, register and stack behavior needs dedicated fixtures.

## Execution modes and address spaces

All 22 languages share a 32-bit byte-addressed `ram` space and 32-bit `stack`
and pointer widths, with stack pointer `sp` and two-byte function-pointer
alignment (`funcptr align="2"`, reflecting the Thumb interworking low bit).
The two `LEBE` languages (`v7LEInstruction` and `v8LEInstruction`) use
big-endian data with little-endian instructions (`big,instr=little`). Every
processor spec initializes `LRset=0` (and tracked `spsr=0`); the 18
Thumb-capable languages also initialize `TMode` (`0` for ARM default, `1` for
Thumb default), while the four non-Thumb `v4` and `v5` languages omit `TMode`.

| Language ID | Processor spec | Data / instruction endian | Default mode (`TMode`) | RAM / stack / pointer | Pairs | Selectable names |
| --- | --- | --- | --- | --- | ---: | ---: |
| `ARM:LE:32:v8` | `ARMt.pspec` | little / little | ARM (`0`) | 32 / sp 32 / 32 | 3 | 9 |
| `ARM:LE:32:v8T` | `ARMtTHUMB.pspec` | little / little | Thumb (`1`) | 32 / sp 32 / 32 | 3 | 9 |
| `ARM:LEBE:32:v8LEInstruction` | `ARMt.pspec` | big / little | ARM (`0`) | 32 / sp 32 / 32 | 3 | 11 |
| `ARM:BE:32:v8` | `ARMt.pspec` | big / big | ARM (`0`) | 32 / sp 32 / 32 | 2 | 7 |
| `ARM:BE:32:v8T` | `ARMtTHUMB.pspec` | big / big | Thumb (`1`) | 32 / sp 32 / 32 | 2 | 7 |
| `ARM:LE:32:v7` | `ARMt.pspec` | little / little | ARM (`0`) | 32 / sp 32 / 32 | 3 | 9 |
| `ARM:LEBE:32:v7LEInstruction` | `ARMt.pspec` | big / little | ARM (`0`) | 32 / sp 32 / 32 | 3 | 11 |
| `ARM:BE:32:v7` | `ARMt.pspec` | big / big | ARM (`0`) | 32 / sp 32 / 32 | 2 | 7 |
| `ARM:LE:32:Cortex` | `ARMCortex.pspec` | little / little | Thumb (`1`) | 32 / sp 32 / 32 | 2 | 7 |
| `ARM:BE:32:Cortex` | `ARMCortex.pspec` | big / big | Thumb (`1`) | 32 / sp 32 / 32 | 2 | 7 |
| `ARM:LE:32:v8-m` | `ARMCortex.pspec` | little / little | Thumb (`1`) | 32 / sp 32 / 32 | 2 | 7 |
| `ARM:BE:32:v8-m` | `ARMCortex.pspec` | big / big | Thumb (`1`) | 32 / sp 32 / 32 | 2 | 7 |
| `ARM:LE:32:v6` | `ARMt_v6.pspec` | little / little | ARM (`0`) | 32 / sp 32 / 32 | 2 | 5 |
| `ARM:BE:32:v6` | `ARMt_v6.pspec` | big / big | ARM (`0`) | 32 / sp 32 / 32 | 2 | 5 |
| `ARM:LE:32:v5t` | `ARMt_v45.pspec` | little / little | ARM (`0`) | 32 / sp 32 / 32 | 2 | 5 |
| `ARM:BE:32:v5t` | `ARMt_v45.pspec` | big / big | ARM (`0`) | 32 / sp 32 / 32 | 2 | 5 |
| `ARM:LE:32:v5` | `ARM_v45.pspec` | little / little | ARM only (no `TMode`) | 32 / sp 32 / 32 | 2 | 5 |
| `ARM:BE:32:v5` | `ARM_v45.pspec` | big / big | ARM only (no `TMode`) | 32 / sp 32 / 32 | 2 | 5 |
| `ARM:LE:32:v4t` | `ARMt_v45.pspec` | little / little | ARM (`0`) | 32 / sp 32 / 32 | 2 | 5 |
| `ARM:BE:32:v4t` | `ARMt_v45.pspec` | big / big | ARM (`0`) | 32 / sp 32 / 32 | 2 | 5 |
| `ARM:LE:32:v4` | `ARM_v45.pspec` | little / little | ARM only (no `TMode`) | 32 / sp 32 / 32 | 2 | 5 |
| `ARM:BE:32:v4` | `ARM_v45.pspec` | big / big | ARM only (no `TMode`) | 32 / sp 32 / 32 | 2 | 5 |

The source files live under `Ghidra/Processors/ARM/data/languages/`
(`ARM.ldefs`). In `ARM.sinc`, code and data share byte-addressed 32-bit `ram`
and `register` uses 32-bit offsets. `ARM_v45.cspec` also uses `join` storage
for 5–8 byte integer returns (`r1:r0`).

The four compiler specs capture distinct ARM ABI rules:

- `ARM.cspec` (AAPCS, hard-float default): 32-bit pointers, `long` and
  `wchar_t`, 8-byte alignment for 8-byte types. Default `__stdcall` passes
  integer arguments in `r0`–`r3`, float and homogeneous float aggregate (HFA)
  arguments in `s0`–`s15` (falling back to `r0`–`r3` and stack for variadics),
  4-byte aligned stack parameters at offset `0`, and returns in `r0`–`r1` or
  `s0`–`s7` (structs/unions larger than 4 bytes via hidden return), preserving
  `r4`–`r11`, `d8`–`d15`, `sp`, `lr` and `pc`. `__stdcall_softfp` passes all
  arguments in `r0`–`r3` and stack without VFP registers. `processEntry` takes
  `r0` and stack with output in `r0`. Defines `setISAMode` callotherfixup and
  six switch-table callfixups (`switch8_r3`, `switch8_r0`, `switchS8_r0`,
  `switch16_shi_r0`, `switch16_uhi_r0`, `switch32_si_r0`). Because `ARM.ldefs`
  pairs `windows` on `v7LEInstruction` and `v8LEInstruction` with `ARM.cspec`
  rather than `ARM_win.cspec`, those two languages expose 11 selectable names
  instead of 9.
- `ARM_win.cspec` (Windows ARM): 16-bit `wchar_t`, Microsoft bitfield packing,
  single `__stdcall` prototype with the same `r0`–`r3`/`s0`–`s15` parameter and
  `r0`–`r1`/`s0`–`s7` return rules as `ARM.cspec`, preserving `q4`–`q7` (and
  killing `q0`–`q3`, `q8`–`q15`), plus `setISAMode` callotherfixup. Used by
  `windows` on `ARM:LE:32:v8`, `ARM:LE:32:v8T` and `ARM:LE:32:v7`.
- `ARM_apcs.cspec` (deprecated APCS / ATPCS): 4-byte alignment for 8-byte
  types, no VFP registers. Default `__stdcall` (`-mabi=atpcs`) returns
  structs/unions larger than 4 bytes via hidden return, while `__gnu_stdcall`
  (`-mabi=apcs-gnu`) returns all structs/unions via hidden return. Both pass
  inputs in `r0`–`r3` and stack, return in `r0`–`r1`, preserve `r4`–`r11` and
  `sp`, and include `setISAMode` and the six switch-table callfixups.
- `ARM_v45.cspec` (pre-v7 AAPCS without VFP registers): used as `default` on
  `v4`, `v4t`, `v5`, `v5t` and `v6`. Single `__stdcall` prototype passing
  inputs in `r0`–`r3` and stack, returning 1–4 bytes in `r0` and 5–8 bytes in
  joined `r1:r0`, preserving `r4`–`r11` and `sp`, plus `setISAMode` and the
  six switch-table callfixups.

## Ferrodora coverage

[ABI selection](../../../src/analysis/abi.rs) currently maps every ARM
architecture variant to the AAPCS default regardless of container format, ISA
revision or target ABI.

| Ferrodora | Selection | Ghidra target |
| --- | --- | --- |
| `aapcs` | All 22 `is_arm()` variants; `--abi aapcs` selects `aapcs` explicitly | `ARM:LE:32:v8` / `default` / `__stdcall` (`r0`–`r3` integer arguments, `r0` return, 4-byte stack alignment; `r4`–`r11`, `sp`, `lr`, `pc` and `d8`–`d15` callee-saved on v7/v8/Cortex/v8-m; `r4`–`r11` and `sp` on v4–v6) |

The `aapcs` parity case compares seven `ARM:LE:32:v8` / `default` / `__stdcall`
functions in `aapcs.elf` (233 facts, including 169 ABI facts), covering four
register and two stack arguments, 16-to-32-bit sign extension, predicates,
32-bit loads and stores, pointer returns and register preservation. VFP/hard-float
(`s0`–`s15` and `q4`–`q7`) argument/return storage, 64-bit `r1:r0` returns,
aggregate and hidden return rules, Windows ARM bitfield/wchar rules, APCS/ATPCS
(`__gnu_stdcall`), `processEntry`, switch-table callfixups, Thumb/ARM
interworking in decompilation and the remaining 47 language/compiler pairs remain
open.

The [big-endian comparisons](../README.md#big-endian-comparisons) repeat
the same functions under the corresponding `:BE:` language IDs in `aapcs-be`.
They check narrow arguments and Boolean returns at the high-address end
of each register.

The [`aapcs-thiscall` and `aapcs-be-thiscall` cases](../README.md#shared-thiscall-aliases)
select the `__thiscall` alias on both v8 targets. The receiver is in r0.
Both cases check a 32-bit load and store and retain AAPCS's PC preservation rule.

Additional headless Ghidra cases close out all four ARM compiler specs and
selectable calling conventions:

- `aapcs-softfp` (`--abi aapcs-softfp`): `ARM.cspec` `__stdcall_softfp`
  (preserving `r4`–`r11` and `sp` without VFP registers).
- `aapcs-win` (`--abi aapcs-win`): `ARM_win.cspec` (`windows` compiler,
  preserving 16-byte `q4`–`q7` alongside `r4`–`r11`, `sp`, `lr`, `pc`).
- `aapcs-apcs` and `aapcs-apcs-gnu` (`--abi apcs-gnu`): `ARM_apcs.cspec`
  (`__stdcall` and `__gnu_stdcall`).
- `aapcs-entry` (`--abi process-entry`): `ARM.cspec` `processEntry` (`r0` + stack,
  preserving only `sp`).
- `aapcs-v7`, `aapcs-v6`, `aapcs-v6-be` and `aapcs-v4t`: `--language` selection
  covering `ARM.cspec` and `ARM_v45.cspec` across v7, v6 and v4t.

The [compiler matrices](../README.md#cross-compiled-matrices) cover 20 ARM
and 20 Thumb-2 builds for little-endian ARMv7-A, including predicated
moves and link-register saves restored into PC.

## Reproduce the inventory

Follow the [JDK 25 and headless setup](../README.md#run-against-ghidra-123-dev)
and run from the repository root with the pinned distribution.

```sh
work=$(mktemp -d)
XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" \
  "$GHIDRA_HEADLESS" "$work" inventory -scriptPath "$PWD/tests/parity" \
  -preScript ArmInventory.java "$work/arm.tsv" -deleteProject
diff -u tests/parity/targets/arm.tsv "$work/arm.tsv"
```

[ArmInventory.java](../ArmInventory.java) loads each compiler spec into a
temporary program. It gives each selectable name a separate return stub:
ARM `mov pc, lr` (`0xe1a0f00e`, valid from ARMv4 through ARMv8) when `TMode`
is `0` or absent, and Thumb `bx lr` (`0x4770`) when `TMode` is `1`, encoded in
each language's instruction byte order. Before writing the TSV, it requires
nonempty C and the requested model name in the decompiled prototype for every
function. The probe runs only Ghidra.

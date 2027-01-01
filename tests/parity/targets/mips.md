# MIPS decompiler targets

[The inventory](mips.tsv) covers all **56 language and compiler ID pairs**
in the [pinned Ghidra 12.3 DEV mirror](../../../README.md#reference-and-comparisons).
All 22 languages and nine compiler specifications are applicable. Across the
56 pairs Ghidra decompiled a return stub under **67 prototype names and 56
aliases** (123 selectable names total). Each count includes repeated names
under different pairs. No pair or selectable name was excluded.

## Reading the inventory

Use `(language, compiler, convention)` as the comparison key. Each tab-separated
row lists the exact IDs, spec filename, endianness, initial context, memory and
stack widths, pointer width and default convention. Expand both `prototypes`
and `aliases` to get the selectable names for that pair. Lists use commas and
`-` means empty. The default already appears in `prototypes`.

- `aliases` records `name=parent`. None of the nine MIPS compiler specs declare
  explicit prototype aliases. Ghidra's `BasicCompilerSpec` adds `__thiscall`
  when absent, using each pair's default model (`__stdcall`) as its parent.
  Keep each alias as a separate selection because `__thiscall` can imply a
  `this` parameter.
- `resolvers` is empty (`-`) across all 56 pairs; none of the nine MIPS
  compiler specs declare `resolveprototype`.
- Special models such as `processEntry` remain in scope. The probe only
  establishes that Ghidra accepts each name and emits C. Exercising their
  actual entry, register and stack behavior needs dedicated fixtures.

## Execution modes and address spaces

All 22 languages use matching data and instruction endianness (`big` or
`little`), two-byte instruction alignment (`define alignment=2`) and two-byte
function-pointer alignment (`funcptr align="2"`), accommodating 16-bit MIPS16e
and microMIPS encodings and the ISA-mode low bit. Every processor spec
initializes `PAIR_INSTRUCTION_FLAG=0` and `RELP` (`1` for MIPS16e-capable
variants, `0` for microMIPS-capable variants). The four `16e` languages also
initialize `ISA_MODE=1` to start in MIPS16e mode; all other languages start in
standard 32-bit MIPS mode (`ISA_MODE` unset). The six `R6` languages initialize
`REL6=1`; `mips32micro.pspec` explicitly initializes `REL6=0`, whereas
`mips64micro.pspec` leaves `REL6` unset. Widths are in bits.

| Language ID | Processor spec | SLA file | Endian | Initial context | RAM / stack / pointer | Pairs | Selectable names |
| --- | --- | --- | --- | --- | --- | ---: | ---: |
| `MIPS:BE:32:default` | `mips32.pspec` | `mips32be.sla` | big | `RELP=1,PAIR_INSTRUCTION_FLAG=0` | 32 / sp 32 / 32 | 3 | 8 |
| `MIPS:BE:32:16e` | `mips32_16e.pspec` | `mips32be.sla` | big | `ISA_MODE=1,RELP=1,PAIR_INSTRUCTION_FLAG=0` | 32 / sp 32 / 32 | 3 | 8 |
| `MIPS:LE:32:default` | `mips32.pspec` | `mips32le.sla` | little | `RELP=1,PAIR_INSTRUCTION_FLAG=0` | 32 / sp 32 / 32 | 3 | 8 |
| `MIPS:LE:32:16e` | `mips32_16e.pspec` | `mips32le.sla` | little | `ISA_MODE=1,RELP=1,PAIR_INSTRUCTION_FLAG=0` | 32 / sp 32 / 32 | 3 | 8 |
| `MIPS:BE:32:R6` | `mips32R6.pspec` | `mips32R6be.sla` | big | `RELP=0,REL6=1,PAIR_INSTRUCTION_FLAG=0` | 32 / sp 32 / 32 | 1 | 2 |
| `MIPS:LE:32:R6` | `mips32R6.pspec` | `mips32R6le.sla` | little | `RELP=0,REL6=1,PAIR_INSTRUCTION_FLAG=0` | 32 / sp 32 / 32 | 1 | 2 |
| `MIPS:BE:64:default` | `mips64.pspec` | `mips64be.sla` | big | `RELP=1,PAIR_INSTRUCTION_FLAG=0` | 64 / sp 64 / 64 | 1 | 2 |
| `MIPS:BE:64:16e` | `mips64_16e.pspec` | `mips64be.sla` | big | `ISA_MODE=1,RELP=1,PAIR_INSTRUCTION_FLAG=0` | 64 / sp 64 / 64 | 1 | 2 |
| `MIPS:LE:64:default` | `mips64.pspec` | `mips64le.sla` | little | `RELP=1,PAIR_INSTRUCTION_FLAG=0` | 64 / sp 64 / 64 | 2 | 4 |
| `MIPS:LE:64:16e` | `mips64_16e.pspec` | `mips64le.sla` | little | `ISA_MODE=1,RELP=1,PAIR_INSTRUCTION_FLAG=0` | 64 / sp 64 / 64 | 2 | 4 |
| `MIPS:BE:64:micro` | `mips64micro.pspec` | `mips64be.sla` | big | `RELP=0,PAIR_INSTRUCTION_FLAG=0` | 64 / sp 64 / 64 | 1 | 2 |
| `MIPS:LE:64:micro` | `mips64micro.pspec` | `mips64le.sla` | little | `RELP=0,PAIR_INSTRUCTION_FLAG=0` | 64 / sp 64 / 64 | 2 | 4 |
| `MIPS:BE:64:R6` | `mips64R6.pspec` | `mips64be.sla` | big | `RELP=0,REL6=1,PAIR_INSTRUCTION_FLAG=0` | 64 / sp 64 / 64 | 1 | 2 |
| `MIPS:LE:64:R6` | `mips64R6.pspec` | `mips64le.sla` | little | `RELP=0,REL6=1,PAIR_INSTRUCTION_FLAG=0` | 64 / sp 64 / 64 | 2 | 4 |
| `MIPS:BE:64:64-32addr` | `mips64.pspec` | `mips64be.sla` | big | `RELP=1,PAIR_INSTRUCTION_FLAG=0` | 32 / sp 32 / 32 | 4 | 8 |
| `MIPS:LE:64:64-32addr` | `mips64.pspec` | `mips64le.sla` | little | `RELP=1,PAIR_INSTRUCTION_FLAG=0` | 32 / sp 32 / 32 | 5 | 10 |
| `MIPS:LE:64:micro64-32addr` | `mips64micro.pspec` | `mips64le.sla` | little | `RELP=0,PAIR_INSTRUCTION_FLAG=0` | 32 / sp 32 / 32 | 5 | 10 |
| `MIPS:BE:64:micro64-32addr` | `mips64micro.pspec` | `mips64be.sla` | big | `RELP=0,PAIR_INSTRUCTION_FLAG=0` | 32 / sp 32 / 32 | 4 | 8 |
| `MIPS:BE:64:64-32R6addr` | `mips64R6.pspec` | `mips64be.sla` | big | `RELP=0,REL6=1,PAIR_INSTRUCTION_FLAG=0` | 32 / sp 32 / 32 | 4 | 8 |
| `MIPS:LE:64:64-32R6addr` | `mips64R6.pspec` | `mips64le.sla` | little | `RELP=0,REL6=1,PAIR_INSTRUCTION_FLAG=0` | 32 / sp 32 / 32 | 5 | 10 |
| `MIPS:BE:32:micro` | `mips32micro.pspec` | `mips32be.sla` | big | `RELP=0,REL6=0,PAIR_INSTRUCTION_FLAG=0` | 32 / sp 32 / 32 | 1 | 3 |
| `MIPS:LE:32:micro` | `mips32micro.pspec` | `mips32le.sla` | little | `RELP=0,REL6=0,PAIR_INSTRUCTION_FLAG=0` | 32 / sp 32 / 32 | 2 | 6 |

The source files live under `Ghidra/Processors/MIPS/data/languages/`
(`mips.ldefs`). In `mips.sinc`, code and data share byte-addressed `ram`
(32-bit on MIPS32, 64-bit on MIPS64, and truncated to 32-bit via
`<truncate_space space="ram" size="4"/>` on the six `64-32addr`,
`micro64-32addr` and `64-32R6addr` languages) and `register` uses 32-bit
offsets. Every compiler spec bases `stack` on `ram` with stack pointer `sp`,
declares global ranges `ram` and `register` `0x2000`–`0x2fff` (COP0 control
registers), and defines a no-op `setISAMode` callotherfixup. All five MIPS64
compiler specs enable `<aggressivetrim signext="true"/>`.

The nine compiler specs capture distinct MIPS ABI rules, each with
`extrapop="0"` and `stackshift="0"`:

- `mips32be.cspec` and `mips32le.cspec` (MIPS32 o32 with 32-bit FPR pairs,
  used by `default` and `windows` on MIPS32 `default`, `16e` and `micro`—11
  pairs total): 32-bit pointers, 8-byte `double`/`long double`, return address
  `ra`. Declares `__stdcall` and `processEntry`. `__stdcall` passes leading
  float arguments in `f12_13` and `f14_15` (consuming corresponding general
  register slots and forcing varargs floats to general registers), integer
  arguments in `a0`–`a3`, and 4-byte aligned stack parameters at offset `16`
  (treating stack `0..15` as local backup space), returns in `f0_1` or
  `v0`–`v1` (structs/unions via `hidden_return`), preserves `s0`–`s8`, `sp`,
  `gp` and `f20`–`f30`, kills `at`, `v0`, `v1`, `f0` and `f1`, and marks `gp`
  as `internal_storage`. `mips32be.cspec` adds `reversejustify="true"` for
  big-endian `struct`/`union` input joins. `processEntry` takes `v0` and stack
  at offset `0`, returns in `v0`, preserves `sp` and marks `gp` as
  `internal_storage`.
- `mips32_eabi.cspec` (MIPS32 EABI, used by `eabi` on `MIPS:BE/LE:32:default`
  and `16e`): single `__stdcall` prototype with return address `ra`. Passes
  floats and 1-primitive HFAs in `f12_13`, `f14_15`, `f16_17` and `f18_19`
  (spilling to stack), integer arguments in eight registers (`a0`–`a3`,
  `t0`–`t3`) and 4-byte aligned stack parameters at offset `0`, converts
  `struct`/`union` inputs >= 5 bytes to pointers, returns in `f0_1` or
  `v0`–`v1`, preserves `s0`–`s8`, `sp`, `gp` and even FPRs `f20`–`f30`, and
  kills `at`, `v0`, `v1`, `f0` and `f1`.
- `mips32_fp64.cspec` (MIPS32 R6 with 64-bit FPRs, used by `default` on
  `MIPS:BE/LE:32:R6`): single `__stdcall` prototype with return address `ra`.
  Passes floats in `f12` and `f14`, integer arguments in `a0`–`a3`, and 4-byte
  aligned stack parameters at offset `16` (with `0..15` local backup space),
  returns in `f0`, `v0` or joined `v0:v1`, and preserves `s0`–`s8`, `sp`, `gp`
  and even FPRs `f20`–`f30`.
- `mips64be.cspec` and `mips64le.cspec` (MIPS64 n64, used on all eight 64-bit
  address MIPS64 languages): 64-bit pointers and `long`, 32-bit `int`, 16-byte
  `long double`, no fixed `<returnaddress>` element. Single `__stdcall`
  prototype with eight grouped register slots `(f12/a0)`–`(f19/t3)` and 8-byte
  aligned stack parameters at offset `0`, dual-class struct joining
  (`join_dual_class`), returns in `f0`/`f2` (including HFA) or `v0`–`v1`,
  preserves `s0`–`s8`, `sp`, `gp` and `f24`–`f31`, and kills `at`, `v0`, `v1`,
  `f0` and `f2`. `mips64be.cspec` adds `reversejustify="true"` for big-endian
  struct, union, float and varargs joins.
- `mips64_32_o64.cspec` (MIPS64 o64, used by `default`, `o64` and little-endian
  `windows` on all six `64-32addr` languages): 32-bit pointers, 64-bit
  registers, return address `ra`. Single `__stdcall` prototype passing floats
  in `f12` and `f14`, sign-extended integer arguments in `a0`–`a3`, and 8-byte
  aligned stack parameters at offset `32`, returning in `f0`, `v0` or joined
  `v0:v1` (9–16 bytes), and preserving `s0`–`s8`, `sp` and `gp` (no saved FPRs).
- `mips64_32_n32.cspec` (MIPS64 n32, used by `n32` on all six `64-32addr`
  languages): 32-bit pointers and `long`, 2-byte `wchar_t`, 16-byte
  `long double`, no fixed `<returnaddress>` element. Single `__stdcall` prototype passing
  floats in `f12`–`f19`, sign-extended integer arguments in `a0`–`a3` and
  `t0`–`t3`, and 8-byte aligned stack parameters at offset `0`, returning in
  `f0`, `v0` or joined `v0:v1` (9–16 bytes), and preserving `s0`–`s8`, `sp`,
  `gp` and even FPRs `f20`–`f30`.
- `mips64_32_o32.cspec` (MIPS64 o32 compatibility ABI, used by `o32` on all six
  `64-32addr` languages): 32-bit pointers and `long`, 16-byte `long double`,
  return address `ra`. Single `__stdcall` prototype passing floats in `f12` and
  `f14`, sign-extended integer arguments in `a0`–`a3`, and 4-byte aligned stack
  parameters at offset `16` (with `0..15` local backup space), returning in
  `f0` or `v0`, and preserving `s0`–`s8`, `sp`, `gp` and even FPRs `f20`–`f30`.

## Ferrodora coverage

[ABI selection](../../../src/analysis/abi.rs) currently maps MIPS32 variants to
`mips-o32` and all MIPS64 variants (including 32-bit-address targets) to
`mips64`, modeling integer registers only.

| Ferrodora | Selection | Ghidra target |
| --- | --- | --- |
| `mips-o32` | All 8 MIPS32 variants (`is_mips()` and not `is_mips64()`); `--abi mips-o32` selects `mips-o32` explicitly | `MIPS:LE:32:default` / `default` / `__stdcall` (`a0`–`a3` integer arguments, `v0` return, `ra` return address, stack offset 16, 4-byte alignment; `s0`–`s8`, `gp`, `sp` and `f20`–`f30` callee-saved, with BE FPR pair offsets and R6 64-bit even FPRs) |
| `mips64` | All 14 `is_mips64()` variants; `--abi mips64` selects `mips64` explicitly | `MIPS:LE:64:default` / `default` / `__stdcall` (`a0`–`a3`/`t0`–`t3` integer arguments, `v0` return, stack offset 0, 8-byte alignment; `s0`–`s8`, `gp`, `sp` and `f24`–`f31` callee-saved) |

The `o32` and `mips64` parity cases compare 14 functions across
`MIPS:LE:32:default` (`o32.elf`, 242 facts including 197 ABI facts) and
`MIPS:LE:64:default` (`mips64.elf`, 226 facts including 173 ABI facts),
covering register and stack arguments (including O32's 16-byte home area),
sign extension, predicates, loads, stores, pointer returns, `ra` return-address
reporting on O32 and integer + FPR register preservation. Floating-point
argument and return registers (`f12`–`f19`, `f12_13`–`f18_19`, `f0`/`f2`/`f0_1`),
multi-register `v0:v1` returns, o32 leading float shadow-slot and variadic
rules, aggregate/HFA/hidden-return and pointer conversion rules, MIPS32 EABI,
MIPS32 R6 FP64, MIPS64 32-bit-address ABIs (`o64`, `n32`, `o32`),
`processEntry`, `gp` internal storage, `aggressivetrim signext`, COP0 global
range handling and the remaining 52 language/compiler pairs remain open.

The [big-endian comparisons](../README.md#big-endian-comparisons) repeat
the same functions under the corresponding `:BE:` language IDs in `o32-be` and `mips64-be`.
They check narrow arguments and Boolean returns at the high-address end
of each register.

The [four `-thiscall` cases](../README.md#shared-thiscall-aliases) cover
`o32`, `mips64` and both `-be` builds. They check a native-width load and a
32-bit store through the receiver in a0 with the parent model's saved registers.

Additional headless Ghidra cases close out all nine MIPS compiler specs and
selectable conventions:

- `mips32-eabi` and `mips32-eabi-be` (`--abi mips-eabi`): `mips32_eabi.cspec`
  (8 register args `a0`–`a3`/`t0`–`t3`, stack offset 0, even FPR preservation).
- `mips32-entry` (`--abi process-entry`): `mips32le.cspec` `processEntry`
  (`v0` input/output, preserving `sp`).
- `mips32-r6` and `mips32-r6-be`: `mips32_fp64.cspec` (`MIPS:{LE,BE}:32:R6`,
  64-bit even FPR preservation).
- `mips32-win` and `mips64-win`: Windows compiler IDs on MIPS32 and MIPS64.
- `mips64-o64` (`--abi mips-o64`), `mips64-n32` (`--abi mips-n32`) and
  `mips64-o32` (`--abi mips-o32`): all three `64-32addr` compiler specs
  (`mips64_32_o64.cspec`, `mips64_32_n32.cspec`, `mips64_32_o32.cspec`).

## Compiler coverage

The [compiler matrices](../README.md#cross-compiled-matrices) compare
little-endian [O32](../fixtures/matrix-o32.json) and
[N64](../fixtures/matrix-mips64.json). Each covers 20 GCC and Clang
builds of eight known-entry leaves, including stripped binaries. The
ten-input XOR crosses the register-to-stack boundary on both ABIs.

## Reproduce the inventory

Follow the [JDK 25 and headless setup](../README.md#run-against-ghidra-123-dev)
and run from the repository root with the pinned distribution.

```sh
work=$(mktemp -d)
XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" \
  "$GHIDRA_HEADLESS" "$work" inventory -scriptPath "$PWD/tests/parity" \
  -preScript MipsInventory.java "$work/mips.tsv" -deleteProject
diff -u tests/parity/targets/mips.tsv "$work/mips.tsv"
```

[MipsInventory.java](../MipsInventory.java) loads each compiler spec into a
temporary program. It gives each selectable name a separate return stub in the
language's instruction byte order: MIPS16e `jrc ra` (`0xe8a0`) when `ISA_MODE`
is `1`, MIPS Release 6 `jr ra; nop` (`0x03e00009`, `0x00000000`) when `REL6` is
`1`, and pre-R6 `jr ra; nop` (`0x03e00008`, `0x00000000`) otherwise. Before
writing the TSV, it requires nonempty C and the requested model name in the
decompiled prototype for every function. The probe runs only Ghidra.

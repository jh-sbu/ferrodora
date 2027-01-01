# PowerPC decompiler targets

[The inventory](powerpc.tsv) covers all **31 language and compiler ID pairs**
in the [pinned Ghidra 12.3 DEV mirror](../../../README.md#reference-and-comparisons).
All 23 languages and ten compiler specifications are applicable. Across the
31 pairs Ghidra decompiled a return stub under **31 prototype names and 31
aliases** (62 selectable names total). Each count includes repeated names
under different pairs. No pair or selectable name was excluded.

## Reading the inventory

Use `(language, compiler, convention)` as the comparison key. Each tab-separated
row lists the exact IDs, spec filename, endianness, initial context, memory and
stack widths, pointer width and default convention. Expand both `prototypes`
and `aliases` to get the selectable names for that pair. Lists use commas and
`-` means empty. The default already appears in `prototypes`.

- `aliases` records `name=parent`. None of the ten PowerPC compiler specs
  declare explicit prototype aliases. Ghidra's `BasicCompilerSpec` adds
  `__thiscall` when absent, using each pair's default model (`__stdcall`) as
  its parent. Keep each alias as a separate selection because `__thiscall` can
  imply a `this` parameter.
- `resolvers` is empty (`-`) across all 31 pairs; none of the ten PowerPC
  compiler specs declare `resolveprototype`.
- The probe only establishes that Ghidra accepts each name and emits C.
  Exercising actual entry, register, floating-point, TOC/SDA and stack behavior
  needs dedicated fixtures.

## Execution modes and address spaces

All 23 languages use matching data and instruction endianness (`big` or
`little`) and two-byte instruction alignment (`define alignment=2` in
`ppc_common.sinc`), accommodating 16-bit VLE instructions on `VLE-32addr` and
`VLEALT-32addr`. `ppc_common.sinc` defines flowing context fields `linkreg` and
`vle` (plus transient `noflow` fields `lsmul`, `regp`, `regpset`). Only
`ppc_32.pspec` initializes a context field (`linkreg=0` over `ram`);
`ppc_32_mpc8270.pspec` and `ppc_64.pspec` leave both `linkreg` and `vle` unset
(defaulting to `0`, so VLE-capable languages start in standard 32-bit Book E /
Power ISA mode unless `vle=1` is set). Widths are in bits.

| Language ID | Processor spec | SLA file | Endian | Initial context | RAM / stack / pointer | Pairs | Selectable names |
| --- | --- | --- | --- | --- | --- | ---: | ---: |
| `PowerPC:BE:32:default` | `ppc_32.pspec` | `ppc_32_be.sla` | big | `linkreg=0` | 32 / r1 32 / 32 | 2 | 4 |
| `PowerPC:LE:32:default` | `ppc_32.pspec` | `ppc_32_le.sla` | little | `linkreg=0` | 32 / r1 32 / 32 | 2 | 4 |
| `PowerPC:BE:64:default` | `ppc_64.pspec` | `ppc_64_be.sla` | big | `-` | 64 / r1 64 / 64 | 2 | 4 |
| `PowerPC:BE:64:64-32addr` | `ppc_64.pspec` | `ppc_64_be.sla` | big | `-` | 32 / r1 32 / 32 | 1 | 2 |
| `PowerPC:LE:64:64-32addr` | `ppc_64.pspec` | `ppc_64_le.sla` | little | `-` | 32 / r1 32 / 32 | 2 | 4 |
| `PowerPC:LE:64:default` | `ppc_64.pspec` | `ppc_64_le.sla` | little | `-` | 64 / r1 64 / 64 | 1 | 2 |
| `PowerPC:BE:32:4xx` | `ppc_32.pspec` | `ppc_32_4xx_be.sla` | big | `linkreg=0` | 32 / r1 32 / 32 | 1 | 2 |
| `PowerPC:LE:32:4xx` | `ppc_32.pspec` | `ppc_32_4xx_le.sla` | little | `linkreg=0` | 32 / r1 32 / 32 | 2 | 4 |
| `PowerPC:BE:32:MPC8270` | `ppc_32_mpc8270.pspec` | `ppc_32_quicciii_be.sla` | big | `-` | 32 / r1 32 / 32 | 1 | 2 |
| `PowerPC:BE:32:QUICC` | `ppc_32.pspec` | `ppc_32_quicciii_be.sla` | big | `linkreg=0` | 32 / r1 32 / 32 | 1 | 2 |
| `PowerPC:LE:32:QUICC` | `ppc_32.pspec` | `ppc_32_quicciii_le.sla` | little | `linkreg=0` | 32 / r1 32 / 32 | 2 | 4 |
| `PowerPC:BE:32:e500` | `ppc_32.pspec` | `ppc_32_e500_be.sla` | big | `linkreg=0` | 32 / r1 32 / 32 | 1 | 2 |
| `PowerPC:LE:32:e500` | `ppc_32.pspec` | `ppc_32_e500_le.sla` | little | `linkreg=0` | 32 / r1 32 / 32 | 1 | 2 |
| `PowerPC:BE:32:e500mc` | `ppc_32.pspec` | `ppc_32_e500mc_be.sla` | big | `linkreg=0` | 32 / r1 32 / 32 | 1 | 2 |
| `PowerPC:LE:32:e500mc` | `ppc_32.pspec` | `ppc_32_e500mc_le.sla` | little | `linkreg=0` | 32 / r1 32 / 32 | 1 | 2 |
| `PowerPC:BE:64:A2-32addr` | `ppc_64.pspec` | `ppc_64_isa_be.sla` | big | `-` | 32 / r1 32 / 32 | 1 | 2 |
| `PowerPC:LE:64:A2-32addr` | `ppc_64.pspec` | `ppc_64_isa_le.sla` | little | `-` | 32 / r1 32 / 32 | 2 | 4 |
| `PowerPC:BE:64:A2ALT-32addr` | `ppc_64.pspec` | `ppc_64_isa_altivec_be.sla` | big | `-` | 32 / r1 32 / 32 | 1 | 2 |
| `PowerPC:LE:64:A2ALT-32addr` | `ppc_64.pspec` | `ppc_64_isa_altivec_le.sla` | little | `-` | 32 / r1 32 / 32 | 2 | 4 |
| `PowerPC:BE:64:A2ALT` | `ppc_64.pspec` | `ppc_64_isa_altivec_be.sla` | big | `-` | 64 / r1 64 / 64 | 1 | 2 |
| `PowerPC:LE:64:A2ALT` | `ppc_64.pspec` | `ppc_64_isa_altivec_le.sla` | little | `-` | 64 / r1 64 / 64 | 1 | 2 |
| `PowerPC:BE:64:VLE-32addr` | `ppc_64.pspec` | `ppc_64_isa_vle_be.sla` | big | `-` | 32 / r1 32 / 32 | 1 | 2 |
| `PowerPC:BE:64:VLEALT-32addr` | `ppc_64.pspec` | `ppc_64_isa_altivec_vle_be.sla` | big | `-` | 32 / r1 32 / 32 | 1 | 2 |

The source files live under `Ghidra/Processors/PowerPC/data/languages/`
(`ppc.ldefs`). In `ppc_common.sinc`, code and data share byte-addressed `ram`
(32-bit on 32-bit-GPR PowerPC languages, 64-bit on 64-bit-GPR languages, and
truncated to 32-bit via `<truncate_space space="ram" size="4"/>` on the two
`e500` languages and all eight `*-32addr` 64-bit languages) and `register` uses
32-bit offsets. Every compiler spec bases `stack` on `ram` with stack pointer
`r1` and declares `ram` as its global range.

The ten compiler specs each define a single `__stdcall` prototype with
`extrapop="0"` and `stackshift="0"`:

- `ppc_32.cspec` (PowerPC 32-bit SVR4/EABI, used by `default` and little-endian
  `windows` on `32:default`, `32:4xx`, `32:QUICC` and `BE:32:MPC8270`—10 pairs
  total): 32-bit pointers, `pointermax="8"`. Passes floats in `f1`–`f8`
  (spilling to stack), integers in `r3`–`r10`, and 4-byte aligned stack
  parameters at offset `8`; converts `struct`/`union` inputs to pointers and
  joins other multi-slot values with alignment. Returns in `f1` or `r3`–`r4`
  (joined), preserves `r1`, `r2`, `r13`–`r31`, `f14`–`f31` and `cr2`–`cr4`,
  kills `r3`, `r4` and `f1`, and defines the `get_pc_thunk_lr` callfixup
  (`__get_pc_thunk_lr`).
- `ppc_32_be_Mac.cspec` (32-bit Mac OS X, used by `macosx` on
  `PowerPC:BE:32:default`): 32-bit pointers. Passes integers in `r3`–`r10` and
  4-byte aligned stack parameters at offset `56` (no float parameter entries),
  returns in `r3`, preserves `r1`, `r2` and `r13`–`r31`, and injects
  `uponreturn` p-code saving `r2` to `*(r1 + 0x14)`.
- `ppc_32_e500_be.cspec` and `ppc_32_e500_le.cspec` (PowerPC e500 with 64-bit
  GPRs and truncated 32-bit `ram`, used by `default` on `BE/LE:32:e500`):
  `pointermax="8"`, passing 1–4-byte arguments in the low 32-bit sub-registers
  `_r3`–`_r10` and 4-byte aligned stack parameters at offset `8`. Returns in
  `_r3` or a 5–8-byte join (`_r3:_r4` on BE, `_r4:_r3` on LE), preserves `r1`,
  `r2`, `r13`–`r31` (plus `cr4` on BE only), and defines `get_pc_thunk_lr`.
- `ppc_32_e500mc_be.cspec` and `ppc_32_e500mc_le.cspec` (PowerPC e500mc 32-bit,
  used by `default` on `BE/LE:32:e500mc`): `pointermax="4"`, passing arguments
  in `r3`–`r10` and 4-byte aligned stack parameters at offset `8`. Returns in
  `r3` or a 5–8-byte join (`r3:r4` on BE, `r4:r3` on LE), preserves `r1`,
  `r14`–`r31` and `cr4` (not `r2` or `r13`), and defines `get_pc_thunk_lr`.
- `ppc_64_32.cspec` (64-bit registers with 32-bit ABI and 32-bit addressing,
  used by `default` and little-endian `windows` on all eight `*-32addr`
  languages—11 pairs total): explicit 32-bit pointers (`pointer_size="4"`) and
  `<aggressivetrim signext="true"/>`. Passes floats in `f1`–`f13`,
  sign-extended integers in `r3`–`r10`, and 4-byte aligned stack parameters at
  offset `8`. Returns in `f1` or sign-extended `r3`, preserves `r1`,
  `r14`–`r31` and `cr4`, and defines `get_pc_thunk_lr`.
- `ppc_64_be.cspec` and `ppc_64_le.cspec` (PowerPC 64-bit ELF ABI, used by
  `default` on `BE/LE:64:default` and `BE/LE:64:A2ALT`): 64-bit pointers and
  `long`, 32-bit `int`, 16-byte `long double`. Passes floats and 1-primitive
  HFAs in `f1`–`f13` (consuming general register slots and spilling to stack
  after 64 bytes), integers in `r3`–`r10`, and 8-byte aligned stack parameters
  at offset `112`. Returns in `f1` or `r3` (converting `struct`/`union` returns
  to pointers), preserves `r1`, `r2`, `r2Save`, `r14`–`r31`, `f14`–`f31` and
  `cr2`–`cr4`, kills `r3` and `f1`, and injects `uponreturn` p-code writing
  `r2Save` to `*(r1 + 0x28)`. `ppc_64_be.cspec` adds `reversejustify="true"`
  for big-endian `struct`/`union` inputs >= 8 bytes.
- `ppc_64_be_Mac.cspec` (64-bit Mac OS X, used by `macosx` on
  `PowerPC:BE:64:default`): 64-bit pointers. Passes floats in `f1`–`f13`,
  integers in `r3`–`r10`, and 8-byte aligned stack parameters at offset `192`.
  Returns in `f1` or `r3` and preserves `r1` and `r14`–`r31`.

## Ferrodora coverage

[ABI selection](../../../src/analysis/abi.rs) currently maps 32-bit-GPR
PowerPC variants to `ppc32` and all 64-bit-GPR PowerPC variants (including
`e500` and all eight 32-bit-address targets) to `ppc64`, modeling integer
registers only.

| Ferrodora | Selection | Ghidra target |
| --- | --- | --- |
| `ppc32` | All 9 `is_powerpc32_gpr()` variants (`32:default`, `4xx`, `MPC8270`, `QUICC`, `e500mc`); `--abi ppc32` selects `ppc32` explicitly | `PowerPC:LE:32:default` / `default` / `__stdcall` (`r3`–`r10` integer arguments, `r3` return, stack offset 8, 4-byte alignment; `r1`/`r2`/`r13`–`r31`/`f14`–`f31`/`cr2`–`cr4` callee-saved with LE/BE FPR offsets) |
| `ppc64` | All 14 `is_powerpc64_gpr()` variants (`32:e500`, `64:default`, `64:A2ALT`, and all 8 `64:*-32addr` variants); `--abi ppc64` selects `ppc64` explicitly | `PowerPC:LE:64:default` / `default` / `__stdcall` (`r3`–`r10` integer arguments, `r3` return, stack offset 112, 8-byte alignment; `r1`/`r2`/`r2Save`/`r14`–`r31`/`f14`–`f31`/`cr2`–`cr4` callee-saved with LE/BE FPR offsets) |

The `ppc32` and `ppc64` parity cases compare 14 functions across
`PowerPC:LE:32:default` (`ppc32.elf`, 377 facts including 334 ABI facts) and
`PowerPC:LE:64:default` (`ppc64.elf`, 377 facts including 334 ABI facts),
covering eight register and two stack arguments (at offsets 8 and 112), sign
extension, predicates, loads, stores, pointer returns and integer + FPR + CR
register preservation. Floating-point argument and return registers
(`f1`–`f13`, `f1`), multi-register `r3:r4` / `_r3:_r4` returns, e500 low-32-bit
sub-register conventions, e500mc `pointermax` and preserved-register
differences, 64-bit-register / 32-bit-address ABI (`ppc_64_32.cspec`, stack
offset 8, `aggressivetrim signext`), Mac OS X 32-bit and 64-bit stack offsets
(56 and 192), `uponreturn` TOC-save injections (`r2` / `r2Save`),
`get_pc_thunk_lr` callfixup, aggregate/HFA/pointer-conversion rules, VLE mode
switching and the remaining 27 language/compiler pairs remain open.

The [big-endian comparisons](../README.md#big-endian-comparisons) repeat
the same functions under the corresponding `:BE:` language IDs in `ppc32-be` and `ppc64-be`.
They check narrow arguments and Boolean returns at the high-address end
of each register.

The [four `-thiscall` cases](../README.md#shared-thiscall-aliases) cover
`ppc32`, `ppc64` and both `-be` builds. They check a native-width load and a
32-bit store through the receiver in r3 with the parent model's saved registers.

Additional headless Ghidra cases cover all ten PowerPC compiler specs and
variant families via `--language` and `--abi`:

- `ppc32-mac` (`--abi ppc32-mac`) and `ppc64-mac` (`--abi ppc64-mac`):
  `ppc_32_be_Mac.cspec` (stack offset 56, `r1`/`r2`/`r13`–`r31` preserved) and
  `ppc_64_be_Mac.cspec` (stack offset 192, `r1`/`r14`–`r31` preserved).
- `ppc32-e500` and `ppc32-e500-be`: `ppc_32_e500_{le,be}.cspec` (`_r3`–`_r10`
  low 32-bit sub-registers, stack offset 8, `cr4` preserved on BE only).
- `ppc32-e500mc` and `ppc32-e500mc-be`: `ppc_32_e500mc_{le,be}.cspec`
  (`r1`/`r14`–`r31`/`cr4` preserved, excluding `r2` and `r13`).
- `ppc64-32addr` and `ppc64-32addr-be`: `ppc_64_32.cspec` (64-bit GPRs with
  32-bit pointers, stack offset 8, `r1`/`r14`–`r31`/`cr4` preserved).
- `ppc32-win`, `ppc32-4xx`, `ppc32-quicc`, `ppc32-mpc8270` and `ppc64-a2alt`:
  Windows compiler ID and remaining PowerPC ISA profiles.

## Compiler coverage

The [compiler matrices](../README.md#cross-compiled-matrices) cover
[big-endian PPC32](../fixtures/matrix-ppc32.json) and
[little-endian PPC64 ELFv1](../fixtures/matrix-ppc64.json). Each covers
20 GCC and Clang builds of eight known-entry leaves, including stripped
binaries. The PPC64 stack layout follows the pinned compiler specification.
ELFv2 remains outside this matrix.

## Reproduce the inventory

Follow the [JDK 25 and headless setup](../README.md#run-against-ghidra-123-dev)
and run from the repository root with the pinned distribution.

```sh
work=$(mktemp -d)
XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" \
  "$GHIDRA_HEADLESS" "$work" inventory -scriptPath "$PWD/tests/parity" \
  -preScript PowerPcInventory.java "$work/powerpc.tsv" -deleteProject
diff -u tests/parity/targets/powerpc.tsv "$work/powerpc.tsv"
```

[PowerPcInventory.java](../PowerPcInventory.java) loads each compiler spec into
a temporary program. It gives each selectable name a separate `blr` return stub
(`0x4e800020`) in the language's instruction byte order. Before writing the
TSV, it requires nonempty C and the requested model name in the decompiled
prototype for every function. The probe runs only Ghidra.

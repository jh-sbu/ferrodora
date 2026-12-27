# Sparc decompiler targets

[The inventory](sparc.tsv) covers both **2 language and compiler ID pairs** in
the [pinned Ghidra 12.3 DEV mirror](../../../README.md#reference-and-comparisons).
Both languages in the `Sparc` processor module (`sparc:BE:32:default` and
`sparc:BE:64:default` in `SparcV9.ldefs`) and their compiler specifications
(`SparcV9_32.cspec` and `SparcV9_64.cspec`) are applicable. Ghidra decompiled a
return stub under all **3 prototype entries and 2 aliases** (5 selectable names
total), with **no resolver entries** and **no exclusions**.

## Reading the inventory

Use `(language, compiler, convention)` as the comparison key. Each tab-separated
row lists the exact IDs, spec filename, endianness, initial context, memory and
stack widths, pointer width and default convention. Expand both `prototypes`
and `aliases` to get the selectable names for that pair. Lists use commas and
`-` means empty. The default already appears in `prototypes`.

- `aliases` records `name=parent`. Neither `SparcV9_32.cspec` nor
  `SparcV9_64.cspec` declares prototype aliases. Ghidra's `BasicCompilerSpec`
  (`BasicCompilerSpec.java:711`) synthesizes `__thiscall` using `__stdcall` as
  its parent, and `PrototypeModel` marks `__thiscall` with `hasThis = true`.
  The implicit 4- or 8-byte `this` pointer maps cleanly to `o0`.
- `resolvers` is empty (`-`); neither compiler spec declares
  `<resolveprototype>`.
- The probe only establishes that Ghidra accepts each selectable name and emits
  C for a bare `retl; nop` (`81 c3 e0 08 01 00 00 00`) leaf-return stub.
  Exercising register windows (`save`/`restore`, `i0`..`i7`, `l0`..`l7`,
  `o0`..`o7`), hidden-return pointers, the 64-bit SPARC V9 stack bias
  (`0x7ff`), floating-point/integer slot pairing, `__nonwindowcall` (`g1`..`g6`
  inputs), and PC-thunk callfixups needs dedicated fixtures.

## Execution modes and address spaces

Both languages are big-endian for instructions and data (`define endian=big` in
`SparcV9.sinc`) with fixed-width 4-byte instructions (`define alignment=4`).
`SparcV9.sinc` defines no SLEIGH context register (`context = -`), although
`SparcV9.pspec` seeds two tracked registers across `ram`: `didrestore=0` and
`DECOMPILE_MODE=1`. Widths are in bits.

| Language ID | Processor spec | SLA file | Compiler spec | Endian | Initial context | Memory / stack / pointer | Pairs | Selectable names |
| --- | --- | --- | --- | --- | --- | --- | ---: | ---: |
| `sparc:BE:32:default` | `SparcV9.pspec` | `SparcV9_32.sla` | `SparcV9_32.cspec` | big | `-` | `ram:32` / `sp` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `sparc:BE:64:default` | `SparcV9.pspec` | `SparcV9_64.sla` | `SparcV9_64.cspec` | big | `-` | `ram:64` / `sp` 64 / 64 | 1 | 3 (`__stdcall`, `__nonwindowcall`, `__thiscall`) |

The source files live under `Ghidra/Processors/Sparc/data/languages/`
(`SparcV9.ldefs`, `SparcV9_32.slaspec`, `SparcV9_64.slaspec`, `SparcV9.sinc`,
`SparcVIS.sinc`, `SparcV9.pspec`, `SparcV9_32.cspec`, `SparcV9_64.cspec`).
`SparcV9.sinc` defines two address spaces parameterized by `SIZE` (`4` for
32-bit, `8` for 64-bit):

- `ram` (`size=$(SIZE)`, default `ram_space`): 32-bit or 64-bit byte-addressed
  unified code and data space.
- `register` (`size=4`, `register_space`): windowed GPRs (`g0`..`g7`,
  `o0`..`o5`, `sp`, `o7`, `l0`..`l7`, `i0`..`i5`, `fp`, `i7`), register-window
  save slots (`s_l0`..`s_l7`, `s_i0`..`s_i7`, `w010`+), control/state registers
  (`PC`, `nPC`, `Y`, `CCR`, `ASR7`..`ASR31`, `ASI`, `FPRS`, `fsr`,
  `fcc0`..`fcc3`, `didrestore`, `DECOMPILE_MODE`), privileged/hyperprivileged
  state registers, and floating-point registers (`fs0`..`fs31`, `fd0`..`fd62`,
  `fq0`..`fq60`).

`SparcV9.pspec` sets `PC` as the program counter, declares `PLATINUM` assembly
ratings for both languages, defines a `Reset` entry symbol at `ram:0x0`, and
sets `addressesDoNotAppearDirectlyInCode=true`.

Both compiler specs mark `ram` global and base the stack on `ram` (`sp`):

- `SparcV9_32.cspec` (`pointer_bits = 32`, `stack_bits = 32`): defines
  `__stdcall` (`extrapop="0"`, `stackshift="0"`) with 4-byte `hiddenret` at
  `stack:64`, integer/general inputs in `o0`..`o5` then 4-byte-aligned
  `stack:0x5c` (with struct/`>=9`-byte pointer conversion and `<=8`-byte
  unaligned general join), outputs in `fs0`..`fs1` (float) or `o0`..`o1`
  (general), and `g0`..`g7`, `l0`..`l7`, `i0`..`i5`, `fp`, `i7`, `sp`,
  `didrestore` unaffected.
- `SparcV9_64.cspec` (`pointer_bits = 64`, `stack_bits = 64`): defines
  `__stdcall` with 8-byte `hiddenret` at `stack:0x7ef`, paired float
  (`fd0`..`fd10`) and general (`o0`..`o5`) register slots followed by
  8-byte-aligned `stack:0x8af` (accounting for the `0x7ff` SPARC V9 stack
  bias), outputs in `fd0`..`fd2` or `o0`, plus `__nonwindowcall` (`g1`..`g6`
  inputs, `fs0`/`fd0`/`fq0`/`g0` outputs) and three PIC `callfixup` thunks
  (`__sparc_get_pc_thunk.l7`, `.g1`, `.o0`).

## Ferrodora coverage

Ferrodora covers instruction lifting for both `sparc:BE:32:default` and
`sparc:BE:64:default` via `SparcV9_32.sla` and `SparcV9_64.sla`
(`Architecture::Sparc32` and `Architecture::Sparc64` in
[packed.rs](../../../src/analysis/packed.rs), matching 8,282 inputs across both
variants in [tests/parity/README.md](../README.md#sparc-v9-32-bit-and-64-bit-be)).

The `sparc` ABI covers big-endian ELF32 machines 2 and 18 and ELF64
machine 43. The default calling convention uses o0–o5 and returns a
single word in o0. Analysis follows the SLEIGH DECOMPILE_MODE path and
tracks a single saved register window. The tests cover both widths,
delay-slot effects, the V9 stack bias and a windowed SPARC64 function.

The [`sparc32-thiscall` and `sparc64-thiscall` cases](../README.md#shared-thiscall-aliases)
check a native-width read and a 32-bit write through o0 in return delay slots.
Rust tests check that the alias preserves the register window and the
`didrestore` flag under the same rules as the parent model.

The `sparc64-nonwindow` case (`--abi sparc-nonwindow`) covers `sparc:BE:64:default` /
`default` / `__nonwindowcall` on `sparc64-nonwindow.elf`, checking all six global
argument registers (`g1`–`g6`), two biased stack arguments (`0x8af`, `0x8b7`),
all 25 preserved registers, void return storage and a 32-bit narrow global input.
All five selectable names across both SPARC language/compiler pairs now have
headless Ghidra comparisons.

A SPARC32 SAVE / XOR / RET / RESTORE example is retained in
[`tests/abi_signature.rs`](../../abi_signature.rs). Ghidra recovered a
joined o1:o0 result for it while Ferrodora recovered o0. The Rust test
checks register rotation and frame balance. Joined returns, nested
windows and floating-point slots remain in the broader feature plan.

See the [headless comparisons](../README.md#msp430-sparc-and-loongarch-storage) for fixtures and counts.

## Reproduce the inventory

Follow the [JDK 25 and headless setup](../README.md#run-against-ghidra-123-dev)
and run from the repository root with the pinned distribution.

```sh
work=$(mktemp -d)
XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" \
  "$GHIDRA_HEADLESS" "$work" inventory -scriptPath "$PWD/tests/parity" \
  -preScript SparcInventory.java "$work/sparc.tsv" -deleteProject
diff -u tests/parity/targets/sparc.tsv "$work/sparc.tsv"
```

[SparcInventory.java](../SparcInventory.java) loads `sparc:BE:32:default` and
`sparc:BE:64:default` into temporary programs and gives each selectable name a
separate `retl; nop` (`81 c3 e0 08 01 00 00 00`) stub at `ram:0x1000`. Before
writing the TSV, it requires nonempty C and the selected model name for all 5
selectable conventions. The probe runs only Ghidra.

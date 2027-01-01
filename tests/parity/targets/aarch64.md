# AARCH64 decompiler targets

[The inventory](aarch64.tsv) covers all **11 language and compiler ID pairs**
in the [pinned Ghidra 12.3 DEV mirror](../../../README.md#reference-and-comparisons).
All five languages and five compiler specifications are applicable. Across the
11 pairs Ghidra decompiled a return stub under **36 prototype names and 12
aliases** (48 selectable names total). Each count includes repeated names under
different pairs. No pair or selectable name was excluded.

## Reading the inventory

Use `(language, compiler, convention)` as the comparison key. Each tab-separated
row lists the exact IDs, spec filename, endianness, initial context, memory and
stack widths, pointer width and default convention. Expand both `prototypes`
and `aliases` to get the selectable names for that pair. Lists use commas and
`-` means empty. The default already appears in `prototypes`.

- `aliases` records `name=parent`. `AARCH64_win.cspec` explicitly aliases
  `__stdcall` to `__cdecl`. Ghidra's `BasicCompilerSpec` adds `__thiscall`
  when absent, using each pair's default model (`__cdecl` or `abi-internal`) as
  its parent. Keep each alias as a separate selection because `__thiscall` can
  imply a `this` parameter.
- `resolvers` is empty (`-`) across all 11 pairs; none of the five AARCH64
  compiler specs declare `resolveprototype`.
- Special Go runtime conventions (`abi0`, `gcwrite_batch`, `gcwrite_buffered`,
  `duffzero`, `duffcopy`) remain in scope. The probe only establishes that
  Ghidra accepts each name and emits C. Exercising their actual entry, register
  and stack behavior needs dedicated fixtures.

## Execution modes and address spaces

A64 instructions are always 32-bit little-endian (`instructionEndian="little"`),
including on the big-endian data variants, which the TSV records as
`big,instr=little`. Widths are in bits. All five languages share
`AARCH64.pspec`, which initializes four `noflow` decompiler context flags
(`ShowPAC`, `PAC_clobber`, `ShowBTI`, `ShowMemTag`) to `0` and marks system
registers `register:0x1000..0x2fff` as volatile (`cRead`/`cWrite`).

| Language ID | Processor spec | Data / instruction endian | RAM | Stack | Default pointer | Pairs | Selectable names |
| --- | --- | --- | --- | --- | --- | ---: | ---: |
| `AARCH64:LE:64:v8A` | `AARCH64.pspec` | little / little | 64, flat | sp 64 | 64 | 3 | 12 |
| `AARCH64:BE:64:v8A` | `AARCH64.pspec` | big / little | 64, flat | sp 64 | 64 | 2 | 9 |
| `AARCH64:LE:32:ilp32` | `AARCH64.pspec` | little / little | 32, truncated | sp 32 | 32 (`default`) / 64 (`golang`) | 2 | 9 |
| `AARCH64:BE:32:ilp32` | `AARCH64.pspec` | big / little | 32, truncated | sp 32 | 32 (`default`) / 64 (`golang`) | 2 | 9 |
| `AARCH64:LE:64:AppleSilicon` | `AARCH64.pspec` | little / little | 64, flat | sp 64 | 64 | 2 | 9 |

The source files live under `Ghidra/Processors/AARCH64/data/languages/`
(`AARCH64.ldefs` and `AppleSilicon.ldefs`). In `AARCH64instructions.sinc`, code
and data share byte-addressed 64-bit `ram` and `register` uses 32-bit offsets.
Each compiler spec bases `stack` on `ram` with stack pointer `sp` and four-byte
function-pointer alignment (`funcptr align="4"`). `AARCH64_ilp32.cspec` and
`AARCH64_golang.cspec` also use `join` storage for multi-register returns.

The five compiler specs capture distinct data models and ABI rules:

- `AARCH64.cspec` (LP64 AAPCS64): 64-bit `long` and pointers, `__cdecl` with
  integer arguments in `x0`–`x7`, floating-point and HFA arguments in `q0`–`q7`,
  hidden return pointer in `x8`, 8-byte aligned stack parameters at offset `0`,
  and returns in `x0`–`x1` or `q0`–`q3`.
- `AARCH64_win.cspec` (LLP64): 32-bit `long`, 16-bit `wchar_t`, 128-bit
  `long double`, Microsoft bitfield packing, variadic floats passed in general
  registers or stack rather than vector registers, `__stdcall` aliased to
  `__cdecl`, and callfixups for `__chkstk`, `__security_push_cookie` and
  `__security_pop_cookie`.
- `AARCH64_apple.cspec` (LP64 Apple ARM64): paired with
  `AARCH64_AppleSilicon.sla` (adding AMX extensions); passes all variadic
  arguments on the stack (`varargs first="0"`).
- `AARCH64_ilp32.cspec` (ILP32): paired with `<truncate_space space="ram"
  size="4"/>`, giving 32-bit `ram`, `stack` and pointers, 32-bit `long`,
  `aggressivetrim signext="true"`, float arguments in `d0`–`d7`, 4-byte aligned
  stack parameters, and 9–16 byte integer returns joined in `x1:x0`.
- `AARCH64_golang.cspec`: 64-bit Go data organization (`integer_size=8`,
  `pointer_size=8`), default `abi-internal` (`extrapop=8`, `stackshift=8`,
  `x0`–`x15` and `q0`–`q15`, stack offset `+8` aligned to 16, joined `x0`–`x8`
  returns), stack-only `abi0`, and runtime helpers `gcwrite_batch`,
  `gcwrite_buffered`, `duffzero` and `duffcopy`. Because `AARCH64.ldefs` pairs
  both ILP32 languages with this shared 64-bit spec, Ghidra reports
  `pointer_bits=64` alongside `ram:32` and `stack_bits=32` on the two ILP32
  `golang` rows.

## Ferrodora coverage

[ABI selection](../../../src/analysis/abi.rs) maps every AArch64 architecture
variant to `aapcs64`, and `analyze` and `decompile` accept `--abi aapcs64`.

| Ferrodora | Selection | Ghidra target |
| --- | --- | --- |
| `aapcs64` | All five `is_aarch64()` variants | 64-bit `default` `__cdecl` (`x0`–`x7` integer arguments, `x0` return, 8-byte stack alignment, `x19`–`x30` and `d8`–`d15` preserved) |

The [AArch64 AAPCS64 comparisons](../README.md#aarch64-aapcs64-storage) run
the seven functions in `aapcs64.elf` under `AARCH64:LE:64:v8A` / `default`
with `__cdecl`. The case checks 187 ABI facts, including eight register and
two stack arguments, 32-to-64-bit sign extension, Boolean returns in byte 0 of
`x0`, 64-bit loads, 32-bit stores, pointer returns and all 20 preserved
registers (`x19`–`x30` and `d8`–`d15`).

Windows ARM64 LLP64 and variadic rules, Apple Silicon stack variadics, ILP32
32-bit pointers and 4-byte stack alignment, Go conventions, and
floating-point/vector and aggregate storage remain open.

The [big-endian comparisons](../README.md#big-endian-comparisons) repeat
the same functions under the corresponding `:BE:` language IDs in `aapcs64-be`.
They check narrow arguments and Boolean returns at the high-address end
of each register.

The [`aapcs64-thiscall` and `aapcs64-be-thiscall` cases](../README.md#shared-thiscall-aliases)
select the `__thiscall` alias of `__cdecl` on both v8A targets. They check
a 64-bit read and 32-bit write through the receiver in x0. Rust tests
verify that an indirect result pointer in x8 still escapes the stack frame.

Additional headless Ghidra cases close out the remaining AArch64 language,
compiler and calling-convention combinations:

- `aapcs64-apple` and `aapcs64-apple-thiscall`: `AARCH64:LE:64:AppleSilicon` / `default`
  (`__cdecl` and `__thiscall`) selected via `--language AARCH64:LE:64:AppleSilicon`.
- `aapcs64-win`, `aapcs64-win-stdcall` (`--abi stdcall`) and `aapcs64-win-thiscall`:
  `AARCH64:LE:64:v8A` / `windows` (`__cdecl`, `__stdcall`, `__thiscall`).
- `aapcs64-ilp32`, `aapcs64-ilp32-be`, `aapcs64-ilp32-thiscall` and
  `aapcs64-ilp32-be-thiscall`: `AARCH64:{LE,BE}:32:ilp32` / `default`, exercising
  4-byte stack alignment (`stack:0:4`, `stack:4:4`) and truncated 32-bit RAM
  pointer storage (`register:4000:4` LE, `register:4004:4` BE).
- `aapcs64-go-internal`, `aapcs64-go-abi0`, `aapcs64-go-gcwrite-batch`,
  `aapcs64-go-gcwrite-buffered`, `aapcs64-go-duffzero` and `aapcs64-go-duffcopy`:
  all six `AARCH64_golang.cspec` prototypes (`--abi go-abi-internal`, `go-abi0`,
  `go-gcwrite-batch`, `go-gcwrite-buffered`, `go-duffzero`, `go-duffcopy`).

The [compiler matrix](../README.md#cross-compiled-matrices) adds 20 builds
for little-endian v8A using the default AAPCS64 specification.

## Reproduce the inventory

Follow the [JDK 25 and headless setup](../README.md#run-against-ghidra-123-dev)
and run from the repository root with the pinned distribution.

```sh
work=$(mktemp -d)
XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" \
  "$GHIDRA_HEADLESS" "$work" inventory -scriptPath "$PWD/tests/parity" \
  -preScript AArch64Inventory.java "$work/aarch64.tsv" -deleteProject
diff -u tests/parity/targets/aarch64.tsv "$work/aarch64.tsv"
```

[AArch64Inventory.java](../AArch64Inventory.java) loads each compiler spec into
a temporary program. It gives each selectable name a separate 4-byte function
containing `ret` (`C0 03 5F D6`). Before writing the TSV, it requires nonempty
C and the requested model name in the decompiled prototype for every function.
The probe runs only Ghidra.

# M8C decompiler targets

[The inventory](m8c.tsv) covers the **1 language and compiler ID pair** in the
[pinned Ghidra 12.3 DEV mirror](../../../README.md#reference-and-comparisons).
The single language (`M8C:BE:16:default` in `m8c.ldefs`) and compiler
specification (`m8c.cspec`) are applicable. Ghidra decompiled a return stub
under **2 prototype names** (`__fastcall` and `stdcall`). The synthesized
`__thiscall` alias (1 alias entry) is **excluded** because Ghidra's decompiler
cannot assign parameter storage for the implicit 2-byte `this` pointer under
`m8c.cspec`'s default `__fastcall` prototype.

## Reading the inventory

Use `(language, compiler, convention)` as the comparison key. Each tab-separated
row lists the exact IDs, spec filename, endianness, initial context, memory and
stack widths, pointer width and default convention. Lists use commas and `-`
means empty. The default already appears in `prototypes`.

- `aliases` records `name=parent`. `m8c.cspec` does not declare any prototype
  aliases. Ghidra's `BasicCompilerSpec` (`BasicCompilerSpec.java:711`)
  synthesizes `__thiscall` using the default `__fastcall` prototype as its
  parent, and `PrototypeModel` marks `__thiscall` with `hasThis = true`. The
  `__thiscall` entry is excluded as inapplicable (see
  [Exclusions](#exclusions)).
- `resolvers` is empty (`-`); `m8c.cspec` does not declare `<resolveprototype>`.
- The probe only establishes that Ghidra accepts `__fastcall` and `stdcall` and
  emits C for a bare `RET` (`7f`) stub. Exercising actual 8-bit `A`/`X` and
  `stack:0xee` parameters, Harvard `CODE`/`RAM`/`BANK0`/`BANK1` accesses,
  `regbank` (`XIO`) bank switching, and positive-growth 8-bit stack behavior
  needs dedicated fixtures.

## Exclusions

`M8C:BE:16:default` (`default`, `__thiscall`) is excluded from decompiler
parity:

- `m8c.cspec`'s default `__fastcall` prototype defines only two 1-byte register
  `<pentry>` slots (`A` and `X`, each `minsize="1" maxsize="1"`) and no stack
  input `<pentry>`.
- Because the default `CODE` space is 16-bit (`pointer_bits = 16`), the
  implicit `this` parameter added by `__thiscall` is a 2-byte pointer.
- When decompiling even a bare `RET` stub with `__thiscall`, Ghidra's
  `ParamListStandard::assignMap` (`Ghidra/Features/Decompiler/src/decompile/cpp/fspec.cc:801`)
  fails with `Low-level Error: Cannot assign parameter address for `
  (`ParamUnassignedError`).
- [M8cInventory.java](../M8cInventory.java) verifies this failure so any
  upstream change to `m8c.cspec` or `BasicCompilerSpec` is caught.

## Execution modes and address spaces

`M8C:BE:16:default` is big-endian for instructions and data
(`define endian=big` in `m8c.slaspec`), with 1-byte instruction alignment
(`define alignment=1`), 16-bit `CODE` (`pointer_bits = 16`), and 8-bit `SP`
(`stack_bits = 8`). `m8c.slaspec` defines a 4-byte `contextreg` with a 1-bit
`regbank` field, which is not initialized by `m8c.pspec` (`context = -`).
Widths are in bits.

| Language ID | Processor spec | SLA file | Compiler spec | Endian | Initial context | Memory / stack / pointer | Pairs | Applicable names | Excluded names |
| --- | --- | --- | --- | --- | --- | --- | ---: | ---: | ---: |
| `M8C:BE:16:default` | `m8c.pspec` | `m8c.sla` | `m8c.cspec` | big | `-` | `CODE:16` / `SP` 8 / 16 | 1 | 2 (`__fastcall`, `stdcall`) | 1 (`__thiscall`) |

The source files live under `Ghidra/Processors/M8C/data/languages/`
(`m8c.ldefs`, `m8c.pspec`, `m8c.cspec` and `m8c.slaspec`), defining a Harvard
architecture with five address spaces:

- `CODE` (`size=2`, default `ram_space`): 16-bit program flash/ROM space.
- `RAM` (`size=1`, `ram_space`): 256-byte internal SRAM (default uninitialized
  block `RAM:0..0xff` in `m8c.pspec`).
- `BANK0` (`size=1`, `ram_space`): 256-byte I/O register bank 0 (default
  uninitialized block `BANK0:0..0xff`).
- `BANK1` (`size=1`, `ram_space`): 256-byte I/O register bank 1 (default
  uninitialized block `BANK1:0..0xff`).
- `register` (`size=1`, `register_space`): 8-bit `A`, `X`, `SP`, `F` (flag
  bits `IE`, `Z`, `C`, `S`, `XIO`), 16-bit `PC`, and 4-byte `contextreg`.

`m8c.pspec` sets `PC` as the program counter and creates the uninitialized
`RAM`, `BANK0` and `BANK1` default memory blocks.

`m8c.cspec` marks `CODE`, `RAM`, `BANK0` and `BANK1` global, bases a
positive-growth 8-bit stack on `RAM` with `SP` (`stack_bits = 8`), places the
2-byte return address at `stack:-2`, and defines two prototypes (both with
`extrapop="-2"`, `stackshift="-2"`, and `<localrange>` `stack:0x0..0xf`):

- `__fastcall` (default, `strategy="register"`): inputs in 1-byte `A` and
  1-byte `X` (no stack fallback); output 1-byte `A`; killed `X`; unaffected
  `SP`.
- `stdcall`: 1–16-byte 1-byte-aligned stack inputs starting at `stack:0xee`;
  output 1-byte `A`; unaffected `SP`, `X`.

## Ferrodora coverage

Ferrodora covers instruction lifting for `M8C:BE:16:default`
(`Architecture::M8C` in [packed.rs](../../../src/analysis/packed.rs), matching
2,597 inputs in [tests/parity/README.md](../README.md#cypress-m8c)), but
[ABI selection](../../../src/analysis/abi.rs) has no M8C calling convention
yet and no M8C decompiled-C parity comparisons exist. Modeling the Harvard
address spaces (`CODE`, `RAM`, `BANK0`, `BANK1`), 8-bit positive-growth `RAM`
stack (`SP`, return-address offset `-2`, `extrapop=-2`, `stackshift=-2`),
`__fastcall` and `stdcall` conventions are modeled under `--abi m8c-fastcall`
and `--abi m8c-stdcall` (`A`/`X` vs `stack:0xee`, `A` return, positive-growth
8-bit `SP` stack, `stack:-2:2` return address; `__thiscall` is excluded as
inapplicable).

Headless Ghidra comparisons (`m8c`, `m8c-stdcall` on `m8c.raw`) close out both
applicable conventions. `regbank` context switching remains in the broader
feature suite.

## Reproduce the inventory

Follow the [JDK 25 and headless setup](../README.md#run-against-ghidra-123-dev)
and run from the repository root with the pinned distribution.

```sh
work=$(mktemp -d)
XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" \
  "$GHIDRA_HEADLESS" "$work" inventory -scriptPath "$PWD/tests/parity" \
  -preScript M8cInventory.java "$work/m8c.tsv" -deleteProject
diff -u tests/parity/targets/m8c.tsv "$work/m8c.tsv"
```

[M8cInventory.java](../M8cInventory.java) loads `M8C:BE:16:default` and
`m8c.cspec` into a temporary program and gives each selectable name a separate
`RET` (`7f`) stub at `CODE:0x1000`. Before writing the TSV, it requires
nonempty C and the selected model name for `__fastcall` and `stdcall`, and
verifies that `__thiscall` fails with `Cannot assign parameter address`. The
probe runs only Ghidra.

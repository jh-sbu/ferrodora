# MCS96 decompiler targets

[The inventory](mcs96.tsv) covers the **1 language and compiler ID pair** in
the [pinned Ghidra 12.3 DEV mirror](../../../README.md#reference-and-comparisons).
The single language in the `MCS96` processor module (`MCS96:LE:16:default` in
`MCS96.ldefs`) and its compiler specification (`MCS96.cspec`) are applicable.
Ghidra decompiled a return stub under **1 prototype name and 1 alias** (2
selectable names total), with **no resolver entries** and **no exclusions**.

## Reading the inventory

Use `(language, compiler, convention)` as the comparison key. Each tab-separated
row lists the exact IDs, spec filename, endianness, initial context, memory and
stack widths, pointer width and default convention. Expand both `prototypes`
and `aliases` to get the selectable names for that pair. Lists use commas and
`-` means empty. The default already appears in `prototypes`.

- `aliases` records `name=parent`. `MCS96.cspec` declares no prototype aliases.
  Ghidra's `BasicCompilerSpec` (`BasicCompilerSpec.java:711`) synthesizes
  `__thiscall` using `__stdcall` as its parent, and `PrototypeModel` marks
  `__thiscall` with `hasThis = true`. Because `__stdcall` accepts stack
  parameters (`minsize="1" maxsize="500" align="2"` at `stack:0x2`), the
  implicit 2-byte `this` pointer is assigned cleanly on the stack.
- `resolvers` is empty (`-`); `MCS96.cspec` declares no `<resolveprototype>`.
- The probe only establishes that Ghidra accepts each selectable name and emits
  C for a bare `RET` (`f0`) stub. Exercising stack-passed arguments, memory-mapped
  register-file operands (`RW1C` return value, `R1A`..`R1FF`, `WSR` register
  windowing), `0xFE`-prefixed signed multiply/divide, and `REG_FILE` memory
  accesses needs dedicated fixtures.

## Execution modes and address spaces

`MCS96:LE:16:default` is little-endian for instructions and data
(`define endian=little` in `MCS96.sinc`), with 1-byte instruction alignment
(`define alignment=1`), 16-bit `RAM`, a 16-bit stack pointer (`SP`), and 16-bit
default pointers (`pointer_bits = 16`). `MCS96.sinc` declares no context
register (`context = -`). Widths are in bits.

| Language ID | Processor spec | SLA file | Compiler spec | Endian | Initial context | Memory / stack / pointer | Pairs | Selectable names |
| --- | --- | --- | --- | --- | --- | --- | ---: | ---: |
| `MCS96:LE:16:default` | `MCS96.pspec` | `MCS96.sla` | `MCS96.cspec` | little | `-` | `RAM:16` / `SP` 16 / 16 | 1 | 2 (`__stdcall`, `__thiscall`) |

The source files live under `Ghidra/Processors/MCS96/data/languages/`
(`MCS96.ldefs`, `MCS96.slaspec`, `MCS96.sinc`, `MCS96.pspec`, `MCS96.cspec`).
`MCS96.sinc` defines two address spaces:

- `RAM` (`size=2`, default `ram_space`): 16-bit byte-addressed unified code,
  data and memory-mapped register-file space. Special function registers
  (`ZR`..`IOS2`) occupy `0x00`..`0x17`, `SPR` (`SPlo`/`SPhi`) occupies
  `0x18`..`0x19`, and general-purpose byte/word/dword register-file aliases
  (`R1A`..`R1FF`, `RW1A`..`RW1FE`, `RL1C`..`RL1FC`) occupy `0x1a`..`0x1ff`.
- `register` (`size=1`, `register_space`): 16-bit `PSW`, `PC`, and `SP`.

`MCS96.pspec` sets `PC` as the program counter, defines the `VECTOR_Reset`
entry symbol at `0x2080`, and creates an uninitialized default memory block
`REG_FILE` (`RAM:0`, length `0x200`).

`MCS96.cspec` marks `RAM` global, bases a negative-growth 16-bit stack on `RAM`
(`SP`), declares a 2-byte return address at `stack:0`, and defines a single
`__stdcall` prototype (`extrapop="2"`, `stackshift="2"`):

- Input: stack at offset `2` (`minsize="1" maxsize="500" align="2"`).
- Output: 1..2-byte memory-mapped register `RW1C` (`RAM:0x1c`).
- Unaffected: `SP`.
- Local range: `stack` `0xf000`..`0xffff`.

## Ferrodora coverage

Ferrodora covers instruction lifting for `MCS96:LE:16:default` via `MCS96.sla`
(`Architecture::Mcs96` in [packed.rs](../../../src/analysis/packed.rs),
matching 5,165 inputs in
[tests/parity/README.md](../README.md#intel-mcs-96)), but
[ABI selection](../../../src/analysis/abi.rs) has no MCS96 calling convention
and models `MCS96.cspec` under `--abi mcs96` and `--abi thiscall` (stack
parameters at `stack:2`, negative-growth `SP` stack, `stack:0:2` return
address).

Headless Ghidra comparisons (`mcs96`, `mcs96-thiscall` on `mcs96.raw`) close
out both selectable conventions. Memory-mapped `RW1C` returns remain in the
broader feature suite.

## Reproduce the inventory

Follow the [JDK 25 and headless setup](../README.md#run-against-ghidra-123-dev)
and run from the repository root with the pinned distribution.

```sh
work=$(mktemp -d)
XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" \
  "$GHIDRA_HEADLESS" "$work" inventory -scriptPath "$PWD/tests/parity" \
  -preScript Mcs96Inventory.java "$work/mcs96.tsv" -deleteProject
diff -u tests/parity/targets/mcs96.tsv "$work/mcs96.tsv"
```

[Mcs96Inventory.java](../Mcs96Inventory.java) loads `MCS96:LE:16:default` into
a temporary program and gives each selectable name a separate `RET` (`f0`) stub
at `RAM:0x1000`. Before writing the TSV, it requires nonempty C and the
selected model name for both `__stdcall` and synthesized `__thiscall`. The
probe runs only Ghidra.

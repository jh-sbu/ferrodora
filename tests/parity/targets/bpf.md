# BPF decompiler targets

[The inventory](bpf.tsv) covers the **1 language and compiler ID pair** in the
[pinned Ghidra 12.3 DEV mirror](../../../README.md#reference-and-comparisons).
The single language (`BPF:LE:32:default`) and compiler specification
(`BPF.cspec`) are applicable. Ghidra decompiled a return stub under **1
prototype name and 1 alias** (2 selectable names total), with **no exclusions**.

## Reading the inventory

Use `(language, compiler, convention)` as the comparison key. Each tab-separated
row lists the exact IDs, spec filename, endianness, initial context, memory and
stack widths, pointer width and default convention. Expand both `prototypes`
and `aliases` to get the selectable names for that pair. Lists use commas and
`-` means empty. The default already appears in `prototypes`.

- `aliases` records `name=parent`. `BPF.cspec` does not declare any prototype
  aliases. Ghidra's `BasicCompilerSpec` (`BasicCompilerSpec.java:711`)
  synthesizes `__thiscall` using `__fastcall` as its parent, and
  `PrototypeModel` marks `__thiscall` with `hasThis = true`. Although
  `BPF.cspec` sets `pointer_size = 8` (64 bits), the implicit `this` pointer
  uses the default `ram` address space width (32 bits / 4 bytes), which fits
  into the 1–4-byte `A` register `<pentry>`, so `__thiscall` decompiles
  cleanly.
- `resolvers` is empty (`-`); `BPF.cspec` does not declare `resolveprototype`.
- The probe only establishes that Ghidra accepts each name and emits C for a
  bare `RETW 0x0` stub. Exercising actual `A` input and `R` output registers,
  `packet` and `mem` space loads/stores, scratch memory addressing and
  conditional jumps needs dedicated fixtures.

## Execution modes and address spaces

`BPF:LE:32:default` is little-endian for instructions and data (`define endian=little`
in `BPF_le.slaspec`), with 1-byte default alignment, fixed 64-bit instruction
encoding (`instr(64)` in `BPF.sinc`) and no context registers (`context = -`).
Widths are in bits.

| Language ID | Processor spec | SLA file | Endian | Initial context | Memory / stack / pointer | Pairs | Selectable names |
| --- | --- | --- | --- | --- | --- | ---: | ---: |
| `BPF:LE:32:default` | `BPF.pspec` | `BPF_le.sla` | little | `-` | `ram:32` / `RS` 32 / 64 | 1 | 2 (`__fastcall`, `__thiscall`) |

The source files live under `Ghidra/Processors/BPF/data/languages/`
(`BPF.ldefs`). Classic BPF defines three 32-bit memory spaces alongside a
32-bit register space:

- `ram` (`size=4`, default `ram_space`): 32-bit byte-addressed instruction and
  default data space.
- `packet` (`size=4`, `ram_space`): 32-bit packet buffer space accessed by
  packet load instructions (`LD`, `LDH`, `LDB`, `LDI*`, `LD*_MSH`).
- `mem` (`size=4`, `ram_space`): 32-bit scratch memory space accessed by `ST`,
  `STX` and scratch `LD*` instructions.
- `register` (`size=4`): 32-bit registers `A`, `X`, `RS`, `R` and `PC`, with
  16-bit (`AH`, `XH`, `RSH`, `RH`, `PCH`) and 8-bit (`AB`, `XB`, `RSB`, `RB`,
  `PCB`) subregisters.

`BPF.pspec` sets `PC` as the program counter and declares two initialized
default memory blocks (both named `BPF_packet`): `packet:800000` (length
`0x1000`) and `mem:900000` (length `0x1000`).

`BPF.cspec` sets an explicit `<data_organization>` with 64-bit pointers
(`pointer_size=8`, `default_pointer_alignment=8`, `machine_alignment=2`,
`default_alignment=1`, `short_size=2`, `integer_size=4`, `long_size=4`,
`long_long_size=8`, `float_size=4`, `double_size=8`, `long_double_size=8`),
declares `packet`, `ram` and `mem` as global ranges, bases the negative-growth
stack on 32-bit `ram` with stack pointer `RS` (`stack_bits = 32`), and defines
a single `__fastcall` prototype (`extrapop="0"`, `stackshift="0"`):

- Input: 1–4-byte register entry in `A`, with no stack parameter fallback.
- Output (`killedbycall="true"`): 1–4-byte register entry in `R`.
- Unaffected: none declared.

## Ferrodora coverage

Ferrodora covers instruction lifting for `BPF:LE:32:default`
(`Architecture::Bpf` in [packed.rs](../../../src/analysis/packed.rs), matching
3,876 inputs in [tests/parity/README.md](../README.md#classic-bpf)), and models
`BPF.cspec` under `--abi bpf` and `--abi thiscall` (`A` input, `R` output, `RS`
stack with no stack parameter fallback and no callee-saved registers).

Headless Ghidra comparisons (`bpf` and `bpf-thiscall` on `bpf.raw`) close out
both selectable conventions. `packet` and `mem` space loads/stores and
conditional jumps remain in the broader feature suite.

## Reproduce the inventory

Follow the [JDK 25 and headless setup](../README.md#run-against-ghidra-123-dev)
and run from the repository root with the pinned distribution.

```sh
work=$(mktemp -d)
XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" \
  "$GHIDRA_HEADLESS" "$work" inventory -scriptPath "$PWD/tests/parity" \
  -preScript BpfInventory.java "$work/bpf.tsv" -deleteProject
diff -u tests/parity/targets/bpf.tsv "$work/bpf.tsv"
```

[BpfInventory.java](../BpfInventory.java) loads the compiler spec into a
temporary program and gives each selectable name a separate `RETW 0x0`
(`06 00 00 00 00 00 00 00`) return stub at `ram:0x1000`. Before writing the
TSV, it requires nonempty C and the selected model name for both `__fastcall`
and `__thiscall`. The probe runs only Ghidra.

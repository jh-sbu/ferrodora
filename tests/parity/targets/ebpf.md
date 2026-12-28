# eBPF decompiler targets

[The inventory](ebpf.tsv) covers all **2 language and compiler ID pairs** in
the [pinned Ghidra 12.3 DEV mirror](../../../README.md#reference-and-comparisons).
Both languages (`eBPF:BE:64:default` and `eBPF:LE:64:default`) and the shared
compiler specification (`eBPF.cspec`) are applicable. Across the 2 pairs Ghidra
decompiled a return stub under **2 prototype names and 2 aliases** (4
selectable names total), with **no exclusions**.

## Reading the inventory

Use `(language, compiler, convention)` as the comparison key. Each tab-separated
row lists the exact IDs, spec filename, endianness, initial context, memory and
stack widths, pointer width and default convention. Expand both `prototypes`
and `aliases` to get the selectable names for that pair. Lists use commas and
`-` means empty. The default already appears in `prototypes`.

- `aliases` records `name=parent`. `eBPF.cspec` does not declare any prototype
  aliases. Ghidra's `BasicCompilerSpec` (`BasicCompilerSpec.java:711`)
  synthesizes `__thiscall` using `__fastcall` as its parent, and
  `PrototypeModel` marks `__thiscall` with `hasThis = true`. The implicit
  8-byte `this` pointer fits into the 1–8-byte `R1` register `<pentry>`, so
  both synthesized `__thiscall` aliases decompile cleanly.
- `resolvers` is empty (`-`) across both pairs; `eBPF.cspec` does not declare
  `resolveprototype`.
- The probe only establishes that Ghidra accepts each name and emits C for a
  bare `EXIT` (`95 00 00 00 00 00 00 00`) stub. Exercising actual `R1`–`R5`
  inputs, `R0` return values, `R6`–`R9` callee-saved registers, `R10` frame
  stack accesses, `syscall` helper calls, 16-byte `LDDW` immediates, `CALLX`
  indirect calls and atomic operations needs dedicated fixtures.

## Execution modes and address spaces

`eBPF:BE:64:default` and `eBPF:LE:64:default` are big-endian and little-endian
respectively for instructions and data (`define endian=$(ENDIAN)` in
`eBPF.sinc`), with 1-byte default alignment, 64-bit base instruction encoding
(`instr(64)` plus 64-bit `immtoken(64)` for 16-byte `LDDW`) and no SLEIGH
context registers (`context = -`). Both languages share `eBPF.pspec`,
`eBPF.cspec` and `eBPF.dwarf`. Widths are in bits.

| Language ID | Processor spec | SLA file | Endian | Initial context | Memory / stack / pointer | Pairs | Selectable names |
| --- | --- | --- | --- | --- | --- | ---: | ---: |
| `eBPF:BE:64:default` | `eBPF.pspec` | `eBPF_be.sla` | big | `-` | `ram:64` / `R10` 64 / 64 | 1 | 2 (`__fastcall`, `__thiscall`) |
| `eBPF:LE:64:default` | `eBPF.pspec` | `eBPF_le.sla` | little | `-` | `ram:64` / `R10` 64 / 64 | 1 | 2 (`__fastcall`, `__thiscall`) |

The source files live under `Ghidra/Processors/eBPF/data/languages/`
(`eBPF.ldefs`). eBPF defines two memory spaces alongside a 32-bit register
space:

- `ram` (`size=8`, default `ram_space`): 64-bit byte-addressed code and data
  space.
- `syscall` (`size=4`, `ram_space`): 32-bit synthetic helper call space
  targeted by helper `CALL` instructions.
- `register` (`size=4`, `register_space`): twelve 64-bit registers `R0`–`R10`
  and `PC`.

`eBPF.pspec` sets `PC` as the program counter, declares an initialized default
memory block `eBPFHelper_functions` at `syscall:0` (length `0x400`), and
defines 64 default helper symbols `bpf_unspec` (`syscall:0x0`) through
`bpf_msg_apply_bytes` (`syscall:0x3f`).

`eBPF.cspec` sets an explicit `<data_organization>` (`pointer_size=8`,
`default_pointer_alignment=8`, `machine_alignment=2`, `default_alignment=1`,
`wchar_size=2`, `short_size=2`, `integer_size=4`, `long_size=4`,
`long_long_size=8`, `float_size=4`, `double_size=8`, `long_double_size=8`,
with natural alignment for 1/2/4/8-byte sizes), declares `ram` and `syscall` as
global ranges, bases the negative-growth stack on 64-bit `ram` with `R10`
(`stack_bits = 64`), and defines a single `__fastcall` prototype (`extrapop="0"`,
`stackshift="0"`):

- Input: five 1–8-byte register entries in `R1`, `R2`, `R3`, `R4`, `R5`, with
  no stack parameter fallback.
- Output: 1–8-byte register entry in `R0`.
- Unaffected: `R6`, `R7`, `R8`, `R9`, `R10`, plus `ram:8` (`size=8`).

## Ferrodora coverage

Ferrodora covers instruction lifting for both eBPF languages
(`Architecture::EbpfBe` and `Architecture::EbpfLe` in
[packed.rs](../../../src/analysis/packed.rs), matching 8,288 inputs in
[tests/parity/README.md](../README.md#ebpf-be-and-le)), and models `eBPF.cspec`
under `--abi ebpf` and `--abi thiscall` (`R1`–`R5` inputs, `R0` output,
`R6`–`R10` preservation, 64-bit `R10` stack, no stack parameters).

Headless Ghidra comparisons (`ebpf-le`, `ebpf-le-thiscall`, `ebpf-be`,
`ebpf-be-thiscall` on `ebpf-le.raw` and `ebpf-be.raw`) close out all 4
selectable conventions across both pairs. `syscall` helper calls, 16-byte
`LDDW` immediates, `CALLX` indirect calls and atomic operations remain in the
broader feature suite.

## Reproduce the inventory

Follow the [JDK 25 and headless setup](../README.md#run-against-ghidra-123-dev)
and run from the repository root with the pinned distribution.

```sh
work=$(mktemp -d)
XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" \
  "$GHIDRA_HEADLESS" "$work" inventory -scriptPath "$PWD/tests/parity" \
  -preScript EbpfInventory.java "$work/ebpf.tsv" -deleteProject
diff -u tests/parity/targets/ebpf.tsv "$work/ebpf.tsv"
```

[EbpfInventory.java](../EbpfInventory.java) loads each eBPF language and
compiler spec into a temporary program and gives each selectable name a
separate `EXIT` (`95 00 00 00 00 00 00 00`) return stub at `ram:0x1000`.
Before writing the TSV, it requires nonempty C and the selected model name for
all 4 convention checks across both pairs. The probe runs only Ghidra.

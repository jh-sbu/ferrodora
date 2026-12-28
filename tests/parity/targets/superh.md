# SuperH decompiler targets

[The inventory](superh.tsv) covers all **3 language and compiler ID pairs** in
the [pinned Ghidra 12.3 DEV mirror](../../../README.md#reference-and-comparisons).
All three languages in the `SuperH` processor module (`SuperH:BE:32:SH-1`,
`SuperH:BE:32:SH-2`, and `SuperH:BE:32:SH-2A` in `superh.ldefs`) and both
compiler specifications (`superh.cspec` and `superh2a.cspec`) are applicable.
Ghidra decompiled a return stub under all **3 prototype entries and 3 aliases**
(6 selectable names total), with **no resolver entries** and **no exclusions**.

## Reading the inventory

Use `(language, compiler, convention)` as the comparison key. Each tab-separated
row lists the exact IDs, spec filename, endianness, initial context, memory and
stack widths, pointer width and default convention. Expand both `prototypes`
and `aliases` to get the selectable names for that pair. Lists use commas and
`-` means empty. The default already appears in `prototypes`.

- `aliases` records `name=parent`. Neither `superh.cspec` nor `superh2a.cspec`
  declares prototype aliases. Ghidra's `BasicCompilerSpec`
  (`BasicCompilerSpec.java:711`) synthesizes `__thiscall` using `__stdcall` as
  its parent, and `PrototypeModel` marks `__thiscall` with `hasThis = true`.
  The implicit 4-byte `this` pointer maps cleanly to `r4`.
- `resolvers` is empty (`-`); neither compiler spec declares
  `<resolveprototype>`.
- The probe only establishes that Ghidra accepts each selectable name and emits
  C for a bare `rts; nop` (`00 0b 00 09`) stub. Exercising integer arguments in
  `r4`..`r7`, SH-2A floating-point arguments in `fr4`..`fr7`, `r0`/`r1:r0` and
  `fr0` returns, stack arguments, delay slots, and SH-2A 32-bit instructions
  and register banks needs dedicated fixtures.

## Execution modes and address spaces

All three languages are big-endian for instructions and data (`define endian=big`
in `superh.sinc`), with byte alignment (`define alignment=1`), 16-bit
instructions (plus 32-bit instructions on SH-2A), 32-bit `ram`, a 32-bit stack
pointer (`r15`), and 32-bit default pointers (`pointer_bits = 32`).
`superh.sinc` defines no SLEIGH context register and `superh.pspec` sets no
initial context (`context = -`). Widths are in bits.

| Language ID | Processor spec | SLA file | Compiler spec | Endian | Initial context | Memory / stack / pointer | Pairs | Selectable names |
| --- | --- | --- | --- | --- | --- | --- | ---: | ---: |
| `SuperH:BE:32:SH-1` | `superh.pspec` | `sh-1.sla` | `superh.cspec` | big | `-` | `ram:32` / `r15` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `SuperH:BE:32:SH-2` | `superh.pspec` | `sh-2.sla` | `superh.cspec` | big | `-` | `ram:32` / `r15` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `SuperH:BE:32:SH-2A` | `superh.pspec` | `sh-2a.sla` | `superh2a.cspec` | big | `-` | `ram:32` / `r15` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |

The source files live under `Ghidra/Processors/SuperH/data/languages/`
(`superh.ldefs`, `sh-1.slaspec`, `sh-2.slaspec`, `sh-2a.slaspec`,
`superh.sinc`, `superh.pspec`, `superh.cspec`, `superh2a.cspec`).
`superh.sinc` defines two address spaces:

- `ram` (`size=4`, `wordsize=1`, default `ram_space`): 32-bit byte-addressed
  unified code and data space.
- `register` (`size=4`, `register_space`): 32-bit GPRs `r0`..`r15`, system
  registers (`sr`, `gbr`, `vbr`, `mach`, `macl`, `pr`, `pc`), plus on `SH-2A`
  only: `tbr`, single/double-precision FPU registers (`fr0`..`fr15`,
  `dr0`..`dr14`), FPU system registers (`fpscr`, `fpul`), and a 40,960-byte
  `resbank_base` register-bank region at `register:0x10000`.

`superh.pspec` sets `pc` as the program counter.

Both compiler specs mark `ram` global, base the 32-bit stack on `ram` (`r15`),
and define a single `__stdcall` prototype (`extrapop="0"`, `stackshift="0"`):

- `superh.cspec` (`SH-1` and `SH-2`): inputs in `r4`..`r7` (1..4 bytes) then
  4-byte-aligned `stack:0`; outputs in `r0` (1..4 bytes) or joined `r1:r0`
  (5..8 bytes, `killedbycall="true"`); `r8`..`r15` and `gbr` unaffected; `r2`
  and `r3` killed by call.
- `superh2a.cspec` (`SH-2A`): extends `superh.cspec` with 4-byte float inputs
  in `fr4`..`fr7` and 4-byte float return in `fr0`.

## Ferrodora coverage

Ferrodora covers instruction lifting for all three SuperH languages via
`sh-1.sla`, `sh-2.sla`, and `sh-2a.sla` (`Architecture::Sh1`,
`Architecture::Sh2`, and `Architecture::Sh2a` in
[packed.rs](../../../src/analysis/packed.rs), matching 12,423 inputs across all
three variants in
[tests/parity/README.md](../README.md#hitachirenesas-superh-sh-1-sh-2-sh-2a)),
and models `superh.cspec` / `superh2a.cspec` under `--abi superh` and
`--abi thiscall` (`r4`–`r7` register and `stack:0` inputs, `r0` output,
`r8`–`r15` and `gbr` preservation, `r15` stack, delay-slot `rts; nop`).

Headless Ghidra comparisons (`superh-sh-1`, `superh-sh-2`, `superh-sh-2a` and
their `-thiscall` cases on `superh.raw`) close out all 6 selectable conventions
across all 3 pairs. SH-2A floating-point slots (`fr4`–`fr7`, `fr0`) and joined
`r1:r0` returns remain in the broader feature suite.

## Reproduce the inventory

Follow the [JDK 25 and headless setup](../README.md#run-against-ghidra-123-dev)
and run from the repository root with the pinned distribution.

```sh
work=$(mktemp -d)
XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" \
  "$GHIDRA_HEADLESS" "$work" inventory -scriptPath "$PWD/tests/parity" \
  -preScript SuperHInventory.java "$work/superh.tsv" -deleteProject
diff -u tests/parity/targets/superh.tsv "$work/superh.tsv"
```

[SuperHInventory.java](../SuperHInventory.java) loads `SuperH:BE:32:SH-1`,
`SuperH:BE:32:SH-2`, and `SuperH:BE:32:SH-2A` into temporary programs and gives
each selectable name a separate `rts; nop` (`00 0b 00 09`) stub at `ram:0x1000`.
Before writing the TSV, it requires nonempty C and the selected model name for
all 6 selectable conventions. The probe runs only Ghidra.

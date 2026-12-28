# SuperH4 decompiler targets

[The inventory](superh4.tsv) covers all **3 language and compiler ID pairs** in
the [pinned Ghidra 12.3 DEV mirror](../../../README.md#reference-and-comparisons).
Both languages in the `SuperH4` processor module (`SuperH4:BE:32:default` and
`SuperH4:LE:32:default` in `SuperH4.ldefs`) and both compiler specifications
(`SuperH4_be.cspec` and `SuperH4_le.cspec`, with `SuperH4:LE:32:default`
sharing `SuperH4_le.cspec` across `default` and `windows`) are applicable.
Ghidra decompiled a return stub under all **3 prototype entries and 3 aliases**
(6 selectable names total), with **no resolver entries** and **no exclusions**.

## Reading the inventory

Use `(language, compiler, convention)` as the comparison key. Each tab-separated
row lists the exact IDs, spec filename, endianness, initial context, memory and
stack widths, pointer width and default convention. Expand both `prototypes`
and `aliases` to get the selectable names for that pair. Lists use commas and
`-` means empty. The default already appears in `prototypes`.

- `aliases` records `name=parent`. Neither `SuperH4_be.cspec` nor
  `SuperH4_le.cspec` declares prototype aliases. Ghidra's `BasicCompilerSpec`
  (`BasicCompilerSpec.java:711`) synthesizes `__thiscall` using `__stdcall` as
  its parent, and `PrototypeModel` marks `__thiscall` with `hasThis = true`.
  The implicit 4-byte `this` pointer maps cleanly to `r4`.
- `resolvers` is empty (`-`); neither compiler spec declares
  `<resolveprototype>`.
- The probe only establishes that Ghidra accepts each selectable name and emits
  C for a bare `rts; nop` stub (`00 0b 00 09` big-endian, `0b 00 09 00`
  little-endian). Exercising `strategy="register"` allocation across
  `fr4`..`fr11`, `dr4`/`dr6`/`dr8`/`dr10`, and `r4`..`r7`, 64-bit returns
  (`r0:r1` on BE vs `r1:r0` on LE), `fr0`/`dr0` float returns, stack arguments,
  `FPSCR` precision/size modes, and delay slots needs dedicated fixtures.

## Execution modes and address spaces

Both languages use fixed 16-bit instructions (`define alignment=2`), 32-bit
`ram`, a 32-bit negative-growth stack pointer (`r15`), and 32-bit default
pointers (`pointer_bits = 32`), differing in endianness (`big` vs `little`).
`SuperH4.sinc` defines no SLEIGH context register (`context = -`), although
`SuperH4.pspec` seeds a tracked register across `register` space:
`FPSCR=0x40001`. Widths are in bits.

| Language ID | Processor spec | SLA file | Compiler spec | Endian | Initial context | Memory / stack / pointer | Pairs | Selectable names |
| --- | --- | --- | --- | --- | --- | --- | ---: | ---: |
| `SuperH4:BE:32:default` | `SuperH4.pspec` | `SuperH4_be.sla` | `SuperH4_be.cspec` | big | `-` | `ram:32` / `r15` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `SuperH4:LE:32:default` | `SuperH4.pspec` | `SuperH4_le.sla` | `SuperH4_le.cspec` (`default`, `windows`) | little | `-` | `ram:32` / `r15` 32 / 32 | 2 | 4 (`__stdcall`, `__thiscall` × 2) |

The source files live under `Ghidra/Processors/SuperH4/data/languages/`
(`SuperH4.ldefs`, `SuperH4_be.slaspec`, `SuperH4_le.slaspec`, `SuperH4.sinc`,
`SuperH4.pspec`, `SuperH4_be.cspec`, `SuperH4_le.cspec`).
`SuperH4.sinc` defines two address spaces:

- `ram` (`size=4`, default `ram_space`): 32-bit byte-addressed unified code and
  data space.
- `register` (`size=4`, `register_space`): 32-bit GPRs `r0`..`r15` and banked
  `R0_BANK`..`R7_BANK`, single/double/extended FPU registers (`fr0`..`fr15`,
  `xf0`..`xf15`, `dr0`..`dr14`, `xd0`..`xd14`, with swapped even/odd `fr`
  offsets between big-endian and little-endian), and control/system registers
  (`PC`, `PR`, `MACH`, `MACL`, `GBR`, `VBR`, `SR`, `SSR`, `SPC`, `SGR`, `DBR`,
  `FPSCR`, `FPUL`, and status flag bytes `M`, `Q`, `S`, `T`).

`SuperH4.pspec` sets `PC` as the program counter, declares `PLATINUM` assembly
ratings for both languages, and sets `FPSCR=0x40001` in `<tracked_set>`.

Both compiler specs mark `ram` global, base a negative-growth 32-bit stack on
`ram` (`r15`), and define a single `__stdcall` prototype (`extrapop="0"`,
`stackshift="0"`, `strategy="register"`):

- Input: 1..4-byte floats in `fr4`..`fr11`, 5..8-byte floats in `dr4`, `dr6`,
  `dr8`, `dr10`, 1..4-byte general values in `r4`..`r7`, then 4-byte-aligned
  `stack:0`.
- Output: 1..4-byte float in `fr0`, 5..8-byte float in `dr0`, 1..4-byte general
  in `r0`, and 5..8-byte general in joined `r0:r1` (`SuperH4_be.cspec`) or
  `r1:r0` (`SuperH4_le.cspec`).
- Unaffected: `r8`..`r15`.
- Killed by call: `r0`..`r3`, `fr0`..`fr3`, `MACH`, `MACL`, `PR`, `FPUL`, `S`,
  `M`, `Q`, `T`.

## Ferrodora coverage

Ferrodora covers instruction lifting for both `SuperH4:BE:32:default` and
`SuperH4:LE:32:default` via `SuperH4_be.sla` and `SuperH4_le.sla`
(`Architecture::SuperH4Be` and `Architecture::SuperH4Le` in
[packed.rs](../../../src/analysis/packed.rs), matching 8,282 inputs across both
variants in
[tests/parity/README.md](../README.md#hitachirenesas-superh4-be-and-le)),
and models `SuperH4_be.cspec` and `SuperH4_le.cspec` under `--abi superh4` and
`--abi thiscall` (`r4`–`r7` register and `stack:0` inputs, `r0` output,
`r8`–`r15` preservation, `r15` stack, delay-slot `rts; nop`).

Headless Ghidra comparisons (`superh4-be`, `superh4-le`, `superh4-le-win` and
their `-thiscall` cases on `superh.raw` and `superh4-le.raw`) close out all 6
selectable conventions across all 3 pairs. Floating-point slots
(`fr4`–`fr11`/`dr4`–`dr10`, `fr0`/`dr0`) and endian-specific 64-bit joined
returns remain in the broader feature suite.

## Reproduce the inventory

Follow the [JDK 25 and headless setup](../README.md#run-against-ghidra-123-dev)
and run from the repository root with the pinned distribution.

```sh
work=$(mktemp -d)
XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" \
  "$GHIDRA_HEADLESS" "$work" inventory -scriptPath "$PWD/tests/parity" \
  -preScript SuperH4Inventory.java "$work/superh4.tsv" -deleteProject
diff -u tests/parity/targets/superh4.tsv "$work/superh4.tsv"
```

[SuperH4Inventory.java](../SuperH4Inventory.java) loads `SuperH4:BE:32:default`
and `SuperH4:LE:32:default` (for both `default` and `windows`) into temporary
programs and gives each selectable name a separate `rts; nop` stub
(`00 0b 00 09` on BE, `0b 00 09 00` on LE) at `ram:0x1000`. Before writing the
TSV, it requires nonempty C and the selected model name for all 6 selectable
conventions. The probe runs only Ghidra.

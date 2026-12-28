# Hexagon decompiler targets

[The inventory](hexagon.tsv) covers the **1 language and compiler ID pair** in
the [pinned Ghidra 12.3 DEV mirror](../../../README.md#reference-and-comparisons).
The sole language in `hexagon.ldefs` (`Hexagon:LE:32:default`) and its compiler
specification (`hexagon.cspec`) are applicable. Ghidra decompiled a return stub
under **1 prototype name and 1 alias** (2 selectable names total), with **no
resolver entries** and **no exclusions**.

## Reading the inventory

Use `(language, compiler, convention)` as the comparison key. Each tab-separated
row lists the exact IDs, spec filename, endianness, initial context, memory and
stack widths, pointer width and default convention. Expand both `prototypes`
and `aliases` to get the selectable names for that pair. Lists use commas and
`-` means empty. The default already appears in `prototypes`.

- `aliases` records `name=parent`. `hexagon.cspec` declares no prototype
  aliases. Ghidra's `BasicCompilerSpec` (`BasicCompilerSpec.java:711`)
  synthesizes `__thiscall` using `__stdcall` as its parent, and
  `PrototypeModel` marks `__thiscall` with `hasThis = true`. The implicit
  4-byte `this` pointer fits into `R0` (`minsize="1" maxsize="4"`), so the
  synthesized `__thiscall` alias decompiles cleanly.
- `resolvers` is empty (`-`); `hexagon.cspec` declares no `resolveprototype`.
- The probe only establishes that Ghidra accepts each name and emits C for a
  single-instruction `jumpr LR` (`00 c0 9f 52`) packet. Exercising VLIW
  multi-instruction packets, duplex instructions, 64-bit register pairs
  (`R1R0`–`R5R4`), varargs and >8-byte stack rules, `prolog_save_regs` /
  `prolog_restore_regs` callfixups, and HVX vector registers needs dedicated
  fixtures.

## Execution modes and address spaces

`Hexagon:LE:32:default` is little-endian for instructions and data
(`define endian=little` in `hexagon.slaspec`), with 4-byte instruction
alignment (`define alignment=4`), 32-bit `ram`, 32-bit `SP` (`R29`), and 32-bit
pointers (`pointer_size = 4`, unsigned `char`, 8-byte `long long`/`double`).
`hexagon.pspec` initializes `packetOffset=0` across `ram` (also reflected in
its 1-bit subfields `packetOffset1=0` and `packetOffset0=0`) and sets tracked
registers `USR=0` and `FRAMEKEY=0`. Widths are in bits.

| Language ID | Processor spec | SLA file | Compiler spec | Endian | Initial context | Memory / stack / pointer | Pairs | Selectable names |
| --- | --- | --- | --- | --- | --- | --- | ---: | ---: |
| `Hexagon:LE:32:default` | `hexagon.pspec` | `hexagon.sla` | `hexagon.cspec` | little | `packetOffset=0,packetOffset1=0,packetOffset0=0` | `ram:32` / `SP` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |

The source files live under `Ghidra/Processors/Hexagon/data/languages/`
(`hexagon.ldefs`, `hexagon.pspec`, `hexagon.cspec`, `hexagon.slaspec` and its
`.sinc` includes), creating two address spaces:

- `ram` (`size=4`, default `ram_space`): 4 GiB byte-addressed unified code and
  data space.
- `register` (`size=4`, `register_space`): 32-bit general-purpose registers
  `R0`–`R28`, `SP` (`R29`), `FP` (`R30`), `LR` (`R31`) with 64-bit pair aliases
  (`R1R0`–`R31R30`), shadow registers for end-of-packet commits, control
  registers (`SA0`/`LC0`, `SA1`/`LC1`, `P3P0`, `M0`/`M1`, `USR`, `PC`, `UGP`,
  `GP`, `UPCYCLE`), supervisor registers `S0`–`S63` (`0x800`–`0x8ff`, marked
  global and volatile), and 128-byte HVX vector registers.

`hexagon.cspec` marks `ram` and supervisor registers `S0`–`S63` global, bases a
negative-growth stack on `ram` with `SP`, adds `inhalf` `<prefersplit>` entries
for `R1R0`–`R25R24` and their shadow pairs, defines `prolog_save_regs` and
`prolog_restore_regs` callfixups, and declares a single `__stdcall` prototype
(`extrapop="0"`, `stackshift="0"`):

- Input: 1–4-byte `R0`–`R5`, then 1–500-byte stack arguments at `stack:0`, with
  prototype rules sending varargs and >8-byte arguments to the stack and
  joining up to 8-byte arguments into aligned register pairs without stack
  splitting (`join align="true" stackspill="false"`).
- Output: 1–8-byte `R1R0`.
- Unaffected: `R16`–`R27`, `SP`, `FP`, `LC0`, `LC1`, `SA0`, `SA1`, `P3P0`,
  `M0`, `M1`, `GP`, `UGP`.

## Ferrodora coverage

Ferrodora covers instruction lifting for `Hexagon:LE:32:default`
(`Architecture::Hexagon` in [packed.rs](../../../src/analysis/packed.rs),
matching 4,141 inputs in
[tests/parity/README.md](../README.md#qualcomm-hexagon-qdsp6)), and models
`hexagon.cspec` under `--abi hexagon` and `--abi thiscall` (`R0`–`R5` plus
`stack:0`, `R0` return, `SP` stack, and `R16`–`R27`/`SP`/`FP`/`LC0`/`LC1`/
`SA0`/`SA1`/`P3P0`/`M0`/`M1`/`GP`/`UGP` preservation).

Headless Ghidra comparisons (`hexagon` and `hexagon-thiscall` on `hexagon.raw`)
close out both selectable conventions. 64-bit register pairs, multi-instruction
packets and `prolog_save_regs`/`prolog_restore_regs` callfixups remain in the
broader feature suite.

## Reproduce the inventory

Follow the [JDK 25 and headless setup](../README.md#run-against-ghidra-123-dev)
and run from the repository root with the pinned distribution.

```sh
work=$(mktemp -d)
XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" \
  "$GHIDRA_HEADLESS" "$work" inventory -scriptPath "$PWD/tests/parity" \
  -preScript HexagonInventory.java "$work/hexagon.tsv" -deleteProject
diff -u tests/parity/targets/hexagon.tsv "$work/hexagon.tsv"
```

[HexagonInventory.java](../HexagonInventory.java) loads `Hexagon:LE:32:default`
and `hexagon.cspec` into a temporary program and gives each selectable name a
separate `jumpr LR` (`00 c0 9f 52`) single-instruction packet at `ram:0x1000`.
Before writing the TSV, it requires nonempty C and the selected model name for
both convention checks. The probe runs only Ghidra.

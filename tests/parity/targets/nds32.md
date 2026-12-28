# NDS32 decompiler targets

[The inventory](nds32.tsv) covers both **2 language and compiler ID pairs** in
the [pinned Ghidra 12.3 DEV mirror](../../../README.md#reference-and-comparisons).
Both languages in the `NDS32` processor module (`NDS32:BE:32:default` and
`NDS32:LE:32:default` in `nds32.ldefs`) and their shared compiler specification
(`nds32.cspec`) are applicable. Across the 2 pairs Ghidra decompiled a return
stub under **2 prototype names and 2 aliases** (4 selectable names total), with
**no resolver entries** and **no exclusions**.

## Reading the inventory

Use `(language, compiler, convention)` as the comparison key. Each tab-separated
row lists the exact IDs, spec filename, endianness, initial context, memory and
stack widths, pointer width and default convention. Expand both `prototypes`
and `aliases` to get the selectable names for that pair. Lists use commas and
`-` means empty. The default already appears in `prototypes`.

- `aliases` records `name=parent`. `nds32.cspec` declares no prototype aliases.
  Ghidra's `BasicCompilerSpec` (`BasicCompilerSpec.java:711`) synthesizes
  `__thiscall` using `__stdcall` as its parent, and `PrototypeModel` marks
  `__thiscall` with `hasThis = true`. The implicit 4-byte `this` pointer maps
  cleanly to `a0` on both variants.
- `resolvers` is empty (`-`); `nds32.cspec` declares no `<resolveprototype>`.
- The probe only establishes that Ghidra accepts each selectable name and emits
  C for a bare 16-bit `ret5 lp` (`dd 9e`) stub. Exercising register and
  register-pair parameters (`a0`..`a5`, `a1:a0`/`a3:a2`/`a5:a4`), stack
  overflow arguments, 32-bit vs 16-bit compressed encodings, load/store
  multiple (`lsmw.sinc`), and `csreg` system-register accesses needs dedicated
  fixtures.

## Execution modes and address spaces

Both NDS32 languages encode 16- and 32-bit instructions in big-endian byte
order (`instructionEndian="big"` in `nds32.ldefs`, `define endian=big` and
`define alignment=2` in `nds32.sinc`), while `nds32le.slaspec` sets
`ENDIAN = "little"` for data accesses (`little,instr=big`). Both use 32-bit
`ram`, a 32-bit stack pointer (`sp`), and 32-bit pointers (`pointer_bits = 32`).
Although `nds32.sinc` defines a 64-bit `contextreg` (`counter` and `regNum`
fields used during load/store-multiple expansion), `nds32.pspec` sets no
initial context values (`context = -`). Widths are in bits.

| Language ID | Processor spec | SLA file | Compiler spec | Endian | Initial context | Memory / stack / pointer | Pairs | Selectable names |
| --- | --- | --- | --- | --- | --- | --- | ---: | ---: |
| `NDS32:BE:32:default` | `nds32.pspec` | `nds32be.sla` | `nds32.cspec` | big | `-` | `ram:32` / `sp` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `NDS32:LE:32:default` | `nds32.pspec` | `nds32le.sla` | `nds32.cspec` | little,instr=big | `-` | `ram:32` / `sp` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |

The source files live under `Ghidra/Processors/NDS32/data/languages/`
(`nds32.ldefs`, `nds32be.slaspec`, `nds32le.slaspec`, `nds32.sinc`,
`lsmw.sinc`, `nds32.pspec`, `nds32.cspec`, `nds32.dwarf`). Both languages
define three address spaces:

- `ram` (`size=4`, default `ram_space`): 32-bit byte-addressed unified code and
  data space.
- `csreg` (`size=2`, `wordsize=4`, `ram_space`): 16-bit word-addressed
  control/system register space (`ipc` at `0x0a9`, plus CSR symbols in
  `nds32.pspec`).
- `register` (`size=4`, `register_space`): 32-bit GPRs (`a0`..`a5`, `s0`..`s8`,
  `ta`, `t0`..`t9`, `p0`, `p1`, `fp`, `gp`, `lp`, `sp`), `pc`, 64-bit
  accumulators `d0`/`d1` (aliased by `d0.hi`/`d0.lo`, `d1.hi`/`d1.lo`),
  hardware loop/control registers (`itb`, `lb`, `lc`, `le`, `ifc_lp`, `fpcsr`,
  `fpcfg`), 32-bit `fs0`..`fs31` and 64-bit `fd0`..`fd31` floating-point
  registers, and 64-bit `contextreg`.

`nds32.pspec` sets `pc` as the program counter, creates an uninitialized
default memory block `csr` (`csreg:0x0`, length `0x8000`), and defines system
register symbols across `csreg`.

`nds32.cspec` marks `ram` and `csreg` global, bases a negative-growth 32-bit
stack on `ram` (`sp`), declares `lp` as the return address register, sets
32-bit `int`/`long`/pointer and 16-bit `wchar_t`/`short` data organization, and
defines a single `__stdcall` prototype (`extrapop="0"`, `stackshift="0"`):

- Input: 1..4-byte integer-extended `a0`..`a5`, 5..8-byte joined pairs
  `a1:a0`, `a3:a2`, `a5:a4`, then 4-byte-aligned `stack:0x0` (`minsize="1"
  maxsize="500"`).
- Output (`killedbycall="true"`): 1..4-byte `a0` or 5..8-byte `a1:a0`.
- Unaffected: `s0`..`s8`, `p0`, `p1`, `fp`, `gp`, `lp`, `sp`.
- Killed by call: `a0`..`a5`, `ta`, `t0`..`t9`.

## Ferrodora coverage

Ferrodora covers instruction lifting for both NDS32 languages across both
compiled SLA tables (`Architecture::Nds32Be` and `Architecture::Nds32Le` in
[packed.rs](../../../src/analysis/packed.rs), matching 8,282 inputs in
[tests/parity/README.md](../README.md#andes-nds32-be-and-le)), and models
`nds32.cspec` under `--abi nds32` and `--abi thiscall` (`a0`–`a5` plus
`stack:0`, `a0` return, `lp` return address, `sp` stack, and `s0`–`s8`,
`p0`/`p1`, `fp`, `gp`, `lp`, `sp` preservation).

Headless Ghidra comparisons (`nds32-{be,le}` and their `-thiscall` cases on
`nds32.raw`) close out all 4 selectable conventions across both pairs. Joined
64-bit register pairs remain in the broader feature suite.

## Reproduce the inventory

Follow the [JDK 25 and headless setup](../README.md#run-against-ghidra-123-dev)
and run from the repository root with the pinned distribution.

```sh
work=$(mktemp -d)
XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" \
  "$GHIDRA_HEADLESS" "$work" inventory -scriptPath "$PWD/tests/parity" \
  -preScript Nds32Inventory.java "$work/nds32.tsv" -deleteProject
diff -u tests/parity/targets/nds32.tsv "$work/nds32.tsv"
```

[Nds32Inventory.java](../Nds32Inventory.java) loads `NDS32:BE:32:default` and
`NDS32:LE:32:default` into temporary programs and gives each selectable name a
separate big-endian 16-bit `ret5 lp` (`dd 9e`) stub at `ram:0x1000`. Before
writing the TSV, it requires nonempty C and the selected model name for all 4
selectable conventions. The probe runs only Ghidra.

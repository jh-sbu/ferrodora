# PA-RISC decompiler targets

[The inventory](pa-risc.tsv) covers the **1 language and compiler ID pair** in
the [pinned Ghidra 12.3 DEV mirror](../../../README.md#reference-and-comparisons).
The single language in the `PA-RISC` processor module (`pa-risc:BE:32:default`
in `pa-risc.ldefs`) and its compiler specification (`pa-risc32.cspec`) are
applicable. Ghidra decompiled a return stub under **1 prototype name and 1
alias** (2 selectable names total), with **no resolver entries** and **no
exclusions**.

## Reading the inventory

Use `(language, compiler, convention)` as the comparison key. Each tab-separated
row lists the exact IDs, spec filename, endianness, initial context, memory and
stack widths, pointer width and default convention. Expand both `prototypes`
and `aliases` to get the selectable names for that pair. Lists use commas and
`-` means empty. The default already appears in `prototypes`.

- `aliases` records `name=parent`. `pa-risc32.cspec` declares no prototype
  aliases. Ghidra's `BasicCompilerSpec` (`BasicCompilerSpec.java:711`)
  synthesizes `__thiscall` using `__stdcall` as its parent, and
  `PrototypeModel` marks `__thiscall` with `hasThis = true`. The implicit
  4-byte `this` pointer maps cleanly to `r26`.
- `resolvers` is empty (`-`); `pa-risc32.cspec` declares no
  `<resolveprototype>`.
- The probe only establishes that Ghidra accepts each selectable name and emits
  C for a bare `BV (rp); NOP` (`e8 40 c0 00 08 00 02 40`) stub. Exercising
  register and positive-growth stack arguments (`r26`..`r23`, negative stack
  offsets starting at `0xfffffddc`), `r28` return values, nullified delay slots,
  space/control registers, and floating-point registers needs dedicated
  fixtures.

## Execution modes and address spaces

`pa-risc:BE:32:default` is big-endian for instructions and data
(`define endian=big` via `pa-risc32be.slaspec` and `pa-risc.sinc`), with
fixed-width 4-byte instructions (`define alignment=4`), 32-bit `ram`, a 32-bit
positive-growth stack pointer (`sp`), and 32-bit default pointers
(`pointer_bits = 32`). Although `pa-risc.sinc` defines a 96-bit `contextreg`
for delay-slot and nullify tracking, `pa-risc32.pspec` sets no initial context
values (`context = -`). Widths are in bits.

| Language ID | Processor spec | SLA file | Compiler spec | Endian | Initial context | Memory / stack / pointer | Pairs | Selectable names |
| --- | --- | --- | --- | --- | --- | --- | ---: | ---: |
| `pa-risc:BE:32:default` | `pa-risc32.pspec` | `pa-risc32be.sla` | `pa-risc32.cspec` | big | `-` | `ram:32` / `sp` 32 / 32 | 1 | 2 (`__stdcall`, `__thiscall`) |

The source files live under `Ghidra/Processors/PA-RISC/data/languages/`
(`pa-risc.ldefs`, `pa-risc32be.slaspec`, `pa-risc.sinc`,
`pa-riscInstructions.sinc`, `pa-risc32.pspec`, `pa-risc32.cspec`).
`pa-risc.sinc` defines two address spaces:

- `ram` (`size=4`, default `ram_space`): 32-bit byte-addressed unified code and
  data space.
- `register` (`size=4`, `register_space`): 32-bit GPRs (`r0`, `r1`, `rp`,
  `r3`..`r26`, `dp`, `r28`, `r29`, `sp`, `r31`), 64-bit floating-point
  registers (`fr0`, `fpe23`, `fpe45`, `fpe67`, `fr4`..`fr31`) aliased by
  32-bit halves, space registers `sr0`..`sr7` (`0x3000`..`0x301f`), PSW flag
  bytes (`0x4000`+), control registers `cr0`..`cr31` (`0x5000`..`0x507f`, with
  `cr11` named `sar`), instruction address queues (`iasq_front`, `iasq_back`,
  `iaoq_front`, `iaoq_back`), internal branch/nullify scratch registers, and
  96-bit `contextreg`.

`pa-risc32.pspec` sets `iaoq_front` as the program counter and declares the
`assemblyRating:pa-risc:BE:32:default` property (`PLATINUM`).

`pa-risc32.cspec` marks `ram`, space registers (`register:0x3000..0x3fff`), and
control registers (`register:0x5000..0x5fff`) global, bases a
**positive-growth** 32-bit stack on `ram` (`sp`), and defines a single
`__stdcall` prototype (`extrapop="0"`, `stackshift="0"`):

- Input: 1..4-byte `r26`, `r25`, `r24`, `r23` (in descending register order),
  then 4-byte-aligned `stack:0xfffffddc` (`minsize="1" maxsize="500"`).
- Output: 1..4-byte `r28`.
- Unaffected: `r0`, `r1`, `rp`, `r3`..`r22`, `dp`, `sp`, `r31`.

## Ferrodora coverage

Ferrodora covers instruction lifting for `pa-risc:BE:32:default` via
`pa-risc32be.sla` (`Architecture::PaRisc32Be` in
[packed.rs](../../../src/analysis/packed.rs), matching 4,141 inputs in
[tests/parity/README.md](../README.md#hp-pa-risc-32-bit-be)), and models
`pa-risc32.cspec` under `--abi pa-risc` and `--abi thiscall` (descending
`r26`–`r23` inputs, positive-growth `sp` stack with negative parameter offsets,
`r28` return, and `r0`/`r1`/`rp`/`r3`–`r22`/`dp`/`sp`/`r31` preservation).

Headless Ghidra comparisons (`pa-risc` and `pa-risc-thiscall` on `pa-risc.raw`)
close out both selectable conventions. Nullified delay slots, space/control
registers and floating-point registers remain in the broader feature suite.

## Reproduce the inventory

Follow the [JDK 25 and headless setup](../README.md#run-against-ghidra-123-dev)
and run from the repository root with the pinned distribution.

```sh
work=$(mktemp -d)
XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" \
  "$GHIDRA_HEADLESS" "$work" inventory -scriptPath "$PWD/tests/parity" \
  -preScript PaRiscInventory.java "$work/pa-risc.tsv" -deleteProject
diff -u tests/parity/targets/pa-risc.tsv "$work/pa-risc.tsv"
```

[PaRiscInventory.java](../PaRiscInventory.java) loads `pa-risc:BE:32:default`
into a temporary program and gives each selectable name a separate `BV (rp);
NOP` (`e8 40 c0 00 08 00 02 40`) stub at `ram:0x1000`. Before writing the TSV,
it requires nonempty C and the selected model name for both `__stdcall` and
synthesized `__thiscall`. The probe runs only Ghidra.

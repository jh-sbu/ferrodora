# HCS08 decompiler targets

[The inventory](hcs08.tsv) covers all **6 language and compiler ID pairs** in
the [pinned Ghidra 12.3 DEV mirror](../../../README.md#reference-and-comparisons).
All 6 languages across `HC05.ldefs`, `HC08.ldefs` and `HCS08.ldefs`
(`HC05:BE:16:default`, `HC05:BE:16:M68HC05TB`, `HC08:BE:16:default`,
`HC08:BE:16:MC68HC908QY4`, `HCS08:BE:16:default` and `HCS08:BE:16:MC9S08GB60`)
and both compiler specifications (`HC05.cspec` and `HCS08.cspec`) are
applicable. Across the 6 pairs Ghidra decompiled a return stub under **6
prototype names and 6 aliases** (12 selectable names total), with **no
exclusions**.

## Reading the inventory

Use `(language, compiler, convention)` as the comparison key. Each tab-separated
row lists the exact IDs, spec filename, endianness, initial context, memory and
stack widths, pointer width and default convention. Expand both `prototypes`
and `aliases` to get the selectable names for that pair. Lists use commas and
`-` means empty. The default already appears in `prototypes`.

- `aliases` records `name=parent`. Neither `HC05.cspec` nor `HCS08.cspec`
  declares any prototype aliases. Ghidra's `BasicCompilerSpec`
  (`BasicCompilerSpec.java:711`) synthesizes `__thiscall` using `__stdcall` as
  its parent, and `PrototypeModel` marks `__thiscall` with `hasThis = true`.
  The implicit 2-byte `this` pointer fits into the 2-byte register `<pentry>`
  (`join(X, A)` in `HC05.cspec`, `HIX` in `HCS08.cspec`) and stack fallback,
  so all 6 synthesized `__thiscall` aliases decompile cleanly.
- `resolvers` is empty (`-`) across all 6 pairs; neither `.cspec` declares
  `resolveprototype`.
- The probe only establishes that Ghidra accepts each name and emits C for a
  bare `RTS` (`81`) stub. Exercising actual 8-bit `A` and 16-bit `join(X, A)`
  / `HIX` inputs and returns, stack-passed arguments (`stack:2` in `HC05.cspec`,
  `stack:3` in `HCS08.cspec`), `0x9e` SP-indexed addressing (`HC08`/`HCS08`),
  volatile I/O ranges and interrupt vectors needs dedicated fixtures.

## Execution modes and address spaces

All 6 HCS08-family languages are big-endian for instructions and data
(`define endian=big` in `HCS_HC.sinc`), with 1-byte instruction alignment
(`define alignment=1`), no SLEIGH context registers (`context = -`), 16-bit
`RAM` and 16-bit `SP`/pointers. Widths are in bits.

| Language ID | Processor spec | SLA file | Compiler spec | Endian | Initial context | Memory / stack / pointer | Pairs | Selectable names |
| --- | --- | --- | --- | --- | --- | --- | ---: | ---: |
| `HC05:BE:16:default` | `HC05.pspec` | `HC05.sla` | `HC05.cspec` | big | `-` | `RAM:16` / `SP` 16 / 16 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `HC05:BE:16:M68HC05TB` | `HC05-M68HC05TB.pspec` | `HC05.sla` | `HC05.cspec` | big | `-` | `RAM:16` / `SP` 16 / 16 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `HC08:BE:16:default` | `HC08.pspec` | `HC08.sla` | `HCS08.cspec` | big | `-` | `RAM:16` / `SP` 16 / 16 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `HC08:BE:16:MC68HC908QY4` | `HC08-MC68HC908QY4.pspec` | `HC08.sla` | `HCS08.cspec` | big | `-` | `RAM:16` / `SP` 16 / 16 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `HCS08:BE:16:default` | `HCS08.pspec` | `HCS08.sla` | `HCS08.cspec` | big | `-` | `RAM:16` / `SP` 16 / 16 | 1 | 2 (`__stdcall`, `__thiscall`) |
| `HCS08:BE:16:MC9S08GB60` | `HCS08-MC9S08GB60.pspec` | `HCS08.sla` | `HCS08.cspec` | big | `-` | `RAM:16` / `SP` 16 / 16 | 1 | 2 (`__stdcall`, `__thiscall`) |

The source files live under `Ghidra/Processors/HCS08/data/languages/`
(`HC05.ldefs`, `HC08.ldefs` and `HCS08.ldefs`). All three `.slaspec` files
include `HCS_HC.sinc` with `HC05`, `HC08` or `HCS08` defined, creating two
address spaces:

- `RAM` (`size=2`, default `ram_space`): 64 KiB byte-addressed unified code,
  data and memory-mapped I/O space.
- `register` (`size=1`, `register_space`): 8-bit `A` and `CCR`, 16-bit `PC`
  (`PCH`/`PCL`) and `SP` (`SPH`/`SPL`), plus either 8-bit `X` (`HC05`) or
  16-bit `HIX` aliased by 8-bit `HI` and `X` (`HC08`/`HCS08`).

Each `.pspec` sets `PC` as the program counter and adds device-specific memory
maps, volatile ranges and interrupt/reset vector symbols:

- `HC05.pspec` / `HC05-M68HC05TB.pspec`: volatile `RAM:0x0..0x1f`, uninitialized
  `IO`/`LOW_RAM` (plus `USER_RAM` on `M68HC05TB`) blocks, and vector/register
  symbols.
- `HC08.pspec` / `HC08-MC68HC908QY4.pspec`: reset/SWI/IRQ vectors (`0xfffa`–`0xfffe`)
  and, on `MC68HC908QY4`, volatile I/O ranges and uninitialized register/RAM/ROM/flash
  blocks.
- `HCS08.pspec` / `HCS08-MC9S08GB60.pspec`: non-volatile register symbols and
  vectors (`0xfff8`–`0xfffe`) and, on `MC9S08GB60`, volatile I/O ranges and
  uninitialized register/RAM/flash blocks.

Both compiler specs mark `RAM` global, base a negative-growth stack on 16-bit
`RAM` with `SP` (`stack_bits = 16`, `pointer_bits = 16` from default data
organization), declare `<returnaddress>` at `stack:1` (`size=2`, reflecting
post-decrement push / pre-increment pull), and define a single `__stdcall`
prototype (`extrapop="2"`, `stackshift="2"`, `strategy="register"`):

- `HC05.cspec`:
  - Input: 1-byte `A`, 2-byte `join(X, A)`, then 1–500-byte 1-byte-aligned
    stack arguments at `stack:2`.
  - Output: 1-byte `A` or 2-byte `join(X, A)`.
  - Unaffected: `SP`, `X`.
- `HCS08.cspec` (shared by `HC08` and `HCS08`):
  - Input: 1-byte `A`, 2-byte `HIX`, then 1–500-byte 1-byte-aligned stack
    arguments at `stack:3`.
  - Output: 1-byte `A` or 2-byte `HIX`.
  - Unaffected: `SP`.

## Ferrodora coverage

Ferrodora covers instruction lifting for all 6 HCS08-family languages across
all three compiled SLA tables (`Architecture::Hc05`,
`Architecture::Hc05M68Hc05Tb`, `Architecture::Hc08`,
`Architecture::Hc08Mc68Hc908Qy4`, `Architecture::Hcs08` and
`Architecture::Hcs08Mc9S08Gb60` in [packed.rs](../../../src/analysis/packed.rs),
matching 25,870 inputs in
[tests/parity/README.md](../README.md#freescale-hcs08-hc05-hc08-hcs08)), and
models `HC05.cspec` and `HCS08.cspec` under `--abi hc05`, `--abi hcs08` and
`--abi thiscall` (`A`/`HIX` and stack inputs, `A` return, `SP` stack, `X`
preservation on HC05, and `stack:1:2` return address).

Headless Ghidra comparisons (`hc05*`, `hc08*`, `hcs08*` on `hc05.raw` and
`hcs08.raw`) close out all 12 selectable conventions across all 6 pairs.

## Reproduce the inventory

Follow the [JDK 25 and headless setup](../README.md#run-against-ghidra-123-dev)
and run from the repository root with the pinned distribution.

```sh
work=$(mktemp -d)
XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" \
  "$GHIDRA_HEADLESS" "$work" inventory -scriptPath "$PWD/tests/parity" \
  -preScript Hcs08Inventory.java "$work/hcs08.tsv" -deleteProject
diff -u tests/parity/targets/hcs08.tsv "$work/hcs08.tsv"
```

[Hcs08Inventory.java](../Hcs08Inventory.java) loads each HC05, HC08 and HCS08
language and compiler spec into a temporary program and gives each selectable
name a separate `RTS` (`81`) return stub at `RAM:0x2000`. Before writing the
TSV, it requires nonempty C and the selected model name for all 12 convention
checks across the 6 pairs. The probe runs only Ghidra.

# DATA decompiler targets

[The inventory](data.tsv) covers all **6 language and compiler ID pairs** in
the [pinned Ghidra 12.3 DEV mirror](../../../README.md#reference-and-comparisons).
Both languages (`DATA:LE:64:default` and `DATA:BE:64:default`) and all three
compiler specifications (`data-ptr64.cspec`, `data-ptr32.cspec` and
`data-ptr16.cspec`) are **excluded** from decompiler parity (all 6 pairs: 6
`__stdcall` prototype entries and 6 synthesized `__thiscall` aliases, 12
selectable names total) because `DATA` is a data-only language with no
executable instruction set.

## Reading the inventory

Use `(language, compiler, convention)` as the comparison key. Each tab-separated
row lists the exact IDs, spec filename, endianness, initial context, memory and
stack widths, pointer width and default convention. Lists use commas and `-`
means empty. The default already appears in `prototypes`.

- `aliases` records `name=parent`. None of `data-ptr64.cspec`,
  `data-ptr32.cspec` or `data-ptr16.cspec` declares any prototype aliases.
  Ghidra's `BasicCompilerSpec` (`BasicCompilerSpec.java:711`) synthesizes
  `__thiscall` using `__stdcall` as its parent, and `PrototypeModel` marks
  `__thiscall` with `hasThis = true`.
- `resolvers` is empty (`-`) across all 6 pairs; none of the DATA `.cspec`
  files declares `resolveprototype`.
- All 6 pairs (and all 12 selectable names) are excluded as inapplicable (see
  [Exclusions](#exclusions)).

## Exclusions

All 6 DATA `(language, compiler)` pairs (`DATA:LE:64:default` and
`DATA:BE:64:default` across `pointer64`, `pointer32` and `pointer16`, covering
12 selectable names) are excluded from decompiler parity:

- `data.ldefs` defines `DATA` strictly for raw data files (`Raw Data File
  (Little Endian)` and `Raw Data File (Big Endian)`).
- `data.sinc` defines only a single placeholder SLEIGH constructor (`:nop is
  test=1 unimpl`, commented `# AT LEAST ONE INSTRUCTION IS REQUIRED`), gated
  on context bit `test=1` and marked `unimpl` with no instruction bytes or
  p-code semantics.
- `data.pspec` is empty, so `test` is never set (`context = -`), and
  disassembly at `ram:0x1000` returns an empty `AddressSet` across all 6
  pairs.
- When forced to decompile a synthetic 1-byte function at `ram:0x1000`,
  Ghidra's decompiler logs `Unable to resolve constructor` and emits only
  `halt_baddata()` for all 6 `__stdcall` entries and both `pointer64`
  `__thiscall` entries.
- Additionally, on `pointer32` (`data-ptr32.cspec`) and `pointer16`
  (`data-ptr16.cspec`), the synthesized `__thiscall` alias fails even before
  producing `halt_baddata()` with `Low-level Error: Cannot assign parameter
  address for ` (`ParamUnassignedError`), because `r0`'s `<pentry>` is capped
  at `maxsize="4"` with no stack fallback while the implicit `this` pointer
  uses the 8-byte default `ram` space width.
- [DataInventory.java](../DataInventory.java) verifies both the empty
  disassembly and these decompiler outcomes across all 6 pairs so any upstream
  change to `DATA` is caught.

## Execution modes and address spaces

`DATA:LE:64:default` and `DATA:BE:64:default` define 64-bit byte-addressed
`ram` (`size=8`, `define alignment=1`) in little-endian and big-endian byte
orders respectively. `data.sinc` defines a 1-bit context field `test=(0,0)` on
4-byte `contextreg` (`register:0x100`), which `data.pspec` leaves unset
(`context = -`). Widths are in bits.

| Language ID | Processor spec | SLA file | Endian | Initial context | Memory / stack / pointer | Pairs | Applicable names | Excluded names |
| --- | --- | --- | --- | --- | --- | ---: | ---: | ---: |
| `DATA:LE:64:default` | `data.pspec` | `data-le-64.sla` | little | `-` | `ram:64` / `sp` 64 / 64, 32, 16 | 3 | 0 | 6 (3 `__stdcall`, 3 `__thiscall`) |
| `DATA:BE:64:default` | `data.pspec` | `data-be-64.sla` | big | `-` | `ram:64` / `sp` 64 / 64, 32, 16 | 3 | 0 | 6 (3 `__stdcall`, 3 `__thiscall`) |

The source files live under `Ghidra/Processors/DATA/data/languages/`
(`data.ldefs`). Both languages include `data.sinc` with `ENDIAN` set to
`little` or `big` and `RAMSIZE` set to `8`, defining two address spaces:

- `ram` (`size=8`, default `ram_space`): 64-bit byte-addressed data space.
- `register` (`size=4`, `register_space`): placeholder 8-byte registers `sp`
  (`0x0`) and `r0` (`0x8`), plus 4-byte `contextreg` (`0x100`) carrying
  `test=(0,0)`.

`data.pspec` is an empty `<processor_spec/>` with no program counter, default
memory blocks, default symbols or context defaults.

The three compiler specs (`data-ptr64.cspec`, `data-ptr32.cspec`,
`data-ptr16.cspec`) differ only in `<pointer_size>` (`8`, `4`, `2` bytes) and
`r0`'s `<pentry maxsize>`:

- Global ranges: `ram` and `register`.
- Stack pointer: `sp` in 64-bit `ram` (`growth="negative"`, `stack_bits = 64`).
- Default prototype: `__stdcall` (`extrapop="0"`, `stackshift="0"`) with `r0`
  as sole input and output (`minsize="1"`, `maxsize="8"` in `data-ptr64.cspec`,
  `maxsize="4"` in `data-ptr32.cspec` and `data-ptr16.cspec`), and no
  `<unaffected>` registers.

## Ferrodora coverage

Ferrodora covers instruction lifting parity for both DATA languages
(`Architecture::DataLe` and `Architecture::DataBe` in
[packed.rs](../../../src/analysis/packed.rs), matching 8,212 rejected inputs
against Ghidra 12.3 DEV in
[tests/parity/README.md](../README.md#data-data-only-le-and-be)). Because
`DATA` has no executable instruction set, no decompiler ABI or decompiled-C
parity comparison applies.

## Reproduce the inventory

Follow the [JDK 25 and headless setup](../README.md#run-against-ghidra-123-dev)
and run from the repository root with the pinned distribution.

```sh
work=$(mktemp -d)
XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" \
  "$GHIDRA_HEADLESS" "$work" inventory -scriptPath "$PWD/tests/parity" \
  -preScript DataInventory.java "$work/data.tsv" -deleteProject
diff -u tests/parity/targets/data.tsv "$work/data.tsv"
```

[DataInventory.java](../DataInventory.java) loads each DATA language and
compiler spec into a temporary program at `ram:0x1000`, verifies that
disassembly returns an empty `AddressSet`, confirms that a forced 1-byte
function decompiles only to `halt_baddata()` for all 6 `__stdcall` entries and
both `pointer64` `__thiscall` entries, and verifies that the 4 `pointer32` and
`pointer16` `__thiscall` entries fail with `Cannot assign parameter address`.
The probe runs only Ghidra.

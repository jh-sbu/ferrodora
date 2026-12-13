# Ferrodora

Ferrodora is an early Rust port of Ghidra. The current milestone is a headless
binary inspector with no external Rust dependencies.

```sh
cargo run -- info /path/to/program
cargo run -- read /path/to/program 0x401000 64
cargo run -- symbols /path/to/elf
cargo run -- symbols /path/to/library.dll
cargo run -- tls /path/to/program.exe
cargo run -- load-config tests/parity/fixtures/config64.pe
cargo run -- certificates tests/parity/fixtures/certificates.pe
cargo run -- debug /path/to/program.exe
cargo run -- resources tests/parity/fixtures/tables.pe
cargo run -- exceptions tests/parity/fixtures/tables.pe
cargo run -- imports /path/to/program.exe
cargo run -- imports --delay /path/to/program.exe
cargo run -- imports --bound /path/to/program.exe
cargo run -- relocations /path/to/elf
cargo run -- info /path/to/universal-macho
cargo run -- info --slice 0 /path/to/universal-macho
cargo run -- read --reloc-base 0x10000 object.o 0x10000 16
cargo run -- info --raw 0x8000 image.bin
cargo run -- read --raw 0x8000 image.bin 0x8000 16
cargo test --offline
```

`info` identifies ELF32/64, PE32/PE32+, and thin or universal Mach-O. It
reports executable metadata and the address map, or lists the slices in a
universal container. Pass a zero-based `--slice INDEX` to inspect or read an
individual Mach-O image. Its mapped file offsets are relative to the slice.
`read` prints bytes at virtual addresses and reads across adjacent blocks,
zero-fills mapped tails, and reports gaps or overlapping mappings. The
`symbols` and `relocations` commands list ELF symbol and relocation records,
including expanded RELR offsets. Addresses and lengths accept decimal or
hexadecimal with a `0x` prefix. Raw imports use the supplied base.

Executable ELF images use `PT_LOAD` segments. Relocatable ELF objects use
synthetic addresses for allocated sections in table order, aligned from
`0x10000` by default. MSP430 and MSP430X objects start at `0x1000` in
byte-addressed spaces of 16 and 32 bits respectively, matching Ghidra's
language definitions. Use `--reloc-base` to change the starting address.
AVR relocatable objects place code in the default space, using byte offsets,
and place data in space 1. For example, `read object.o
1:0x100 2` reads data. dsPIC30F ELF32 objects use 24-bit word-addressed ROM and 16-bit
RAM in space 1 at `0x1000`. Each RAM byte has one zero padding byte on disk.
RAM section sizes are halved on import, including BSS. Both split-space loaders
require zero section addresses. Other mappings use original bytes and zero-filled
sections. Symbols and relocations retain their file values. The relocatable
map rejects allocated TLS and compressed sections.

PE reports file and section alignment, directory RVAs, and file offsets for
unambiguously backed ranges. The certificate directory stores a file offset
directly. PE maps aligned headers and sections at its preferred image base.
Directory payloads require both declared and effective file-backed ranges. Zero
alignment leaves values unchanged. `Pe::parse` validates declared ranges strictly.
CLI commands and program imports use `Pe::parse_recovering`. They clip header
padding and raw tails to EOF, cap directory counts at 16 and the space available,
and substitute virtual size for negative signed raw sizes. Missing raw pointers
yield zero-filled mappings. `info` reports recovery warnings. Truncated structural
headers, raw starts beyond EOF and overflowing layouts still fail import. For PE, `symbols` lists
export RVAs, ordinals, aliases, and forwarder strings.
`relocations` lists PE base relocation types and HIGHADJ companions.
`imports` lists regular PE import libraries and their IAT slot RVAs, names and
hints, or ordinals. The command escapes names for display and produces no
output when the import directory is absent. It uses the declared file-backed
directory range.
`imports --delay` lists delay-loaded libraries, their descriptor timestamps and
IAT slots, with names and hints or ordinals. `imports --bound` lists bound
libraries, descriptor timestamps and any forwarder libraries and their
timestamps. Timestamps are hexadecimal. Libraries without entries or
forwarders still appear; absent directories produce no output. Names use the
same escaping as regular imports.

For PE32 and PE32+, `tls` lists the thread-local storage template bounds,
index address, callback table address, zero-fill byte count, and characteristics.
It prints each callback in table order. All addresses are preferred virtual
addresses. The callback table must be file-backed through its null terminator.
An absent TLS directory produces no output.

`load-config` lists load configuration fields in file order through the declared
structure size. It reads PE32 and PE32+ fields through UmaFunctionPointers.
The Rust API preserves unknown extension bytes. Pointers are not followed.

`certificates` lists file offsets, lengths, revisions and types of WIN_CERTIFICATE
records. The Rust API exposes payloads without inter-record padding. This
command does not verify signatures.

`debug` lists PE32 and PE32+ debug directory records in file order, including
type, timestamp, version, characteristics, data size, RVA and raw file offset.
The Rust API reads payloads separately with `PeDebugEntry::payload` so that a
file-only payload can live beyond the mapped sections.

`resources` walks the PE32 or PE32+ resource tree in file order. Each leaf
shows its path (typically type, name and language), data RVA, byte count,
code page and reserved field. Quoted UTF-16 names distinguish strings from
numeric IDs. `Pe::resources` preserves directory headers and empty branches.
`PeResourceData::payload` resolves the payload separately against the image.
The parser rejects cycles, paths deeper than 32 directories and expansion of
directory tables and names beyond four times the declared directory size.

`exceptions` lists runtime functions in table order. AMD64 entries show the
begin RVA, exclusive end RVA and unwind RVA. ARM32 and ARM64 entries retain
the original begin RVA and raw unwind word, which may encode packed data.
Other machine layouts are unsupported. The command does not interpret unwind
programs. Both commands print nothing for an absent directory.

Thin Mach-O maps segments and skips the page-zero guard.

## Analyze and navigate a function

```sh
cargo run -- analyze tests/parity/fixtures/flow.elf 0x401000
cargo run -- project tests/parity/fixtures/flow.elf 0x401000 flow.frd
printf 'next\nnext\nshow\n' | cargo run -- open flow.frd at-return.frd
cargo run -- open at-return.frd
```

`analyze` accepts a known function entry in an x86-64 ELF, PE or thin Mach-O.
It reports reachable ranges, basic blocks, direct edges, instruction text and
p-code. The native long-mode decoder handles one-byte NOP, near RET, short
and near direct JMP, and immediate MOV to the first eight 32-bit or 64-bit
registers (B8–BF with optional REX.W byte 48). A constant reaching RAX at
RET produces a C return statement. Analysis stops on revisiting an instruction
and rejects unsupported encodings, overlapping instructions, code outside
executable blocks and functions exceeding 65,536 instructions. The Rust
lifting API assumes x86-64 for explicitly imported raw bytes.

`project` saves a self-contained image and entry. `open` recomputes the analysis
and restores the cursor. Use `show` for the current instruction, `list` for the
function, `next` to follow control flow, `go ADDRESS` for a reachable instruction,
`home` to return to the entry and `quit` to exit. Piped scripts stop on errors.
Rust callers can extend the commands through `Project::navigate`.
Supply a new output path to `open` to save the cursor. Both commands refuse
to overwrite files. The FRD2 format stores the entry, cursor and image length
as little-endian u64 values after the magic, then the image. The reader also
accepts FRD1 (entry and image) and starts at the entry.

## Reference and comparisons

The source baseline is Ghidra 12.3 DEV, commit
`89a3e1f6f0cf3749f0e894f9dd4cce771955dde7`, mirrored under `ref/ghidra/`.
See [LICENSE](LICENSE) and [NOTICE](NOTICE).

The opt-in [Ghidra comparison corpus](tests/parity/README.md) compares selected
bytes and metadata for raw, ELF, PE, and Mach-O fixtures. Its ELF objects
exercise AVR and dsPIC30F code and data spaces, MSP430 placement, and
big-endian PowerPC alignment and permissions. Universal Mach-O containers
cover x86-64 and ARM64 slices with 32-bit and 64-bit offsets. PE fixtures compare
named export RVAs, bound and delay import metadata, TLS directory fields,
callback addresses, debug records, HIGHLOW relocations, resource paths and data entries,
AMD64 runtime functions, load configuration fields, certificate records and
recovery of truncated and oversized sections. Two additional
x86-64 programs compare lifting, control flow and constant returns.

**All 136 facts matched across 24 cases** against the local Ghidra 12.3 DEV
build from December 13, 2026. The distribution records the exact source
commit above. See the [parity instructions](tests/parity/README.md#run-against-ghidra-123-dev)
to run the suite with the archive in `ref/ghidra/build/dist/` and JDK 25.

## Port plan

| Milestone | Upstream reference | Acceptance check |
| --- | --- | --- |
| Headless import foundation | `Framework/SoftwareModeling` address model and `Features/Base` loaders | Inspect and read raw, ELF, PE, and thin Mach-O fixtures. Exercise widths, byte orders, truncation, mapping boundaries, and ELF table references. |
| Program model and loader parity | `Framework/SoftwareModeling` and `Features/Base` importers | Compare addresses, sections, symbols, and relocations with Ghidra on a pinned fixture corpus. Cover relocatable objects, PE alignment and directories, universal Mach-O containers, and distinct address spaces. |
| Processor lifting | `Framework/SoftwareModeling` SLEIGH and p-code, and `Processors` | Match instruction text and p-code for a representative language first, then expand to the mirrored language catalog. Check context changes and address-space semantics. |
| Analysis and decompilation | `Features/Base` analyzers and `Features/Decompiler` | Compare function boundaries, references, control-flow graphs, and decompiler output for representative programs with normalized output and explicit parity tolerances. |
| Projects, UI, and extensibility | `Framework/DB`, `Project`, `Docking`, and feature modules | Verify project persistence and migrations, repeatable headless analysis, interactive code navigation, and extension and scripting interfaces. Track each mirrored module until it has a parity test. |

The headless import foundation is implemented. Loader parity is in progress.
Open loader work includes CLR metadata, nested load configuration tables,
recovery of partially missing section tables, and relocation effects.
The comparison corpus covers selected cases for each supported file format.
The x86-64 subset, constant propagation, single-function snapshots and terminal
navigation are initial implementations. A SLEIGH engine, broader language
coverage, automatic function discovery, general decompilation, multi-program
projects, desktop UI and plugin compatibility remain open. Run
`python3 tests/parity/inventory.py` with the mirror present to list scoped
comparisons and outstanding modules and language IDs.

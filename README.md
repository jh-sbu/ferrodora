# Ferrodora

Ferrodora is an early Rust port of Ghidra. The current milestone is a headless
binary inspector with no external Rust dependencies.

```sh
cargo run -- info /path/to/program
cargo run -- read /path/to/program 0x401000 64
cargo run -- symbols /path/to/elf
cargo run -- symbols /path/to/library.dll
cargo run -- tls /path/to/program.exe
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
1:0x100 2` reads data. The map uses original file bytes and zero-filled
sections. Symbols and relocations retain their file values. The relocatable
map rejects allocated TLS and compressed sections.

PE reports file and section alignment, directory RVAs, and file offsets for
unambiguously backed ranges. The certificate directory stores a file offset
directly. PE maps aligned headers and sections at its preferred image base.
Directory payloads require both declared and effective file-backed ranges. Zero
alignment leaves values unchanged. Ferrodora rejects overflowing section
layouts and declared raw ranges outside the file. For PE, `symbols` lists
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

Thin Mach-O maps segments and skips the page-zero guard.

The source baseline is Ghidra 12.3 DEV, commit
`89a3e1f6f0cf3749f0e894f9dd4cce771955dde7`, mirrored under `ref/ghidra/`.
See [LICENSE](LICENSE) and [NOTICE](NOTICE).

The opt-in [Ghidra comparison corpus](tests/parity/README.md) compares selected
bytes and metadata for raw, ELF, PE, and Mach-O fixtures. Its ELF objects
exercise AVR code and data spaces and MSP430 placement. Its universal Mach-O
fixture exercises x86-64 and ARM64 slices, and its pinned PE fixtures compare
named export RVAs, bound and delay import metadata, TLS directory fields,
and callback addresses.
Run `cargo build --offline && python3 tests/parity/run.py --headless /path/to/analyzeHeadless`.
The local comparison uses Ghidra 12.1.2 DEV. The 12.3 DEV source baseline
remains unverified by this corpus.

## Port plan

| Milestone | Upstream reference | Acceptance check |
| --- | --- | --- |
| Headless import foundation | `Framework/SoftwareModeling` address model and `Features/Base` loaders | Inspect and read raw, ELF, PE, and thin Mach-O fixtures. Exercise widths, byte orders, truncation, mapping boundaries, and ELF table references. |
| Program model and loader parity | `Framework/SoftwareModeling` and `Features/Base` importers | Compare addresses, sections, symbols, and relocations with Ghidra on a pinned fixture corpus. Cover relocatable objects, PE alignment and directories, universal Mach-O containers, and distinct address spaces. |
| Processor lifting | `Framework/SoftwareModeling` SLEIGH and p-code, and `Processors` | Match instruction text and p-code for a representative language first, then expand to the mirrored language catalog. Check context changes and address-space semantics. |
| Analysis and decompilation | `Features/Base` analyzers and `Features/Decompiler` | Compare function boundaries, references, control-flow graphs, and decompiler output for representative programs with normalized output and explicit parity tolerances. |
| Projects, UI, and extensibility | `Framework/DB`, `Project`, `Docking`, and feature modules | Verify project persistence and migrations, repeatable headless analysis, interactive code navigation, and extension and scripting interfaces. Track each mirrored module until it has a parity test. |

The headless import foundation is implemented. Loader parity is in progress.
Remaining work includes other PE directory payloads, PE recovery behavior,
more architecture-specific ELF object placement, and expanding the comparison
corpus to additional metadata and formats.
SLEIGH, disassembly, analysis, decompilation, persistence, and the desktop
interface are open.

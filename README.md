# Ferrodora

Ferrodora is an early Rust port of Ghidra. The current milestone is a headless
binary inspector with no external Rust dependencies.

```sh
cargo run -- info /path/to/program
cargo run -- read /path/to/program 0x401000 64
cargo run -- symbols /path/to/elf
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
`0x10000` by default. Use `--reloc-base` to change that starting address.
The map uses original file bytes and zero-filled sections. Symbols and
relocations retain their file values. Allocated TLS and compressed sections
remain unsupported by the relocatable map.

PE reports file and section alignment, directory RVAs, and file offsets for
unambiguously backed ranges. The certificate directory stores a file offset
directly. PE maps headers and sections at its preferred image base using
declared offsets and sizes. Thin Mach-O maps segments and skips the page-zero
guard. The library provides typed address-space primitives for future loaders.
Current program maps still use one flat address space.

The source baseline is Ghidra 12.3 DEV, commit
`89a3e1f6f0cf3749f0e894f9dd4cce771955dde7`, mirrored under `ref/ghidra/`.
See [LICENSE](LICENSE) and [NOTICE](NOTICE).

## Port plan

| Milestone | Upstream reference | Acceptance check |
| --- | --- | --- |
| Headless import foundation | `Framework/SoftwareModeling` address model and `Features/Base` loaders | Inspect and read raw, ELF, PE, and thin Mach-O fixtures. Exercise widths, byte orders, truncation, mapping boundaries, and ELF table references. |
| Program model and loader parity | `Framework/SoftwareModeling` and `Features/Base` importers | Compare addresses, sections, symbols, and relocations with Ghidra on a pinned fixture corpus. Cover relocatable objects, PE alignment and directories, universal Mach-O containers, and distinct address spaces. |
| Processor lifting | `Framework/SoftwareModeling` SLEIGH and p-code, and `Processors` | Match instruction text and p-code for a representative language first, then expand to the mirrored language catalog. Check context changes and address-space semantics. |
| Analysis and decompilation | `Features/Base` analyzers and `Features/Decompiler` | Compare function boundaries, references, control-flow graphs, and decompiler output for representative programs with normalized output and explicit parity tolerances. |
| Projects, UI, and extensibility | `Framework/DB`, `Project`, `Docking`, and feature modules | Verify project persistence and migrations, repeatable headless analysis, interactive code navigation, and extension and scripting interfaces. Track each mirrored module until it has a parity test. |

The headless import foundation is implemented. Loader parity is in progress.
Remaining work includes Ghidra's PE alignment adjustments and directory
payloads, architecture-specific ELF object placement, multiple spaces in the
program memory model, and a pinned comparison corpus. SLEIGH, disassembly,
analysis, decompilation, persistence, and the desktop interface are open.

# Ferrodora

Ferrodora is an early Rust port of Ghidra. The current milestone is a headless
binary inspector with no external Rust dependencies.

```sh
cargo run -- info /path/to/program
cargo run -- read /path/to/program 0x401000 64
cargo run -- symbols /path/to/elf
cargo run -- relocations /path/to/elf
cargo run -- info --raw 0x8000 image.bin
cargo run -- read --raw 0x8000 image.bin 0x8000 16
cargo test --offline
```

`info` identifies ELF32/64, PE32/PE32+, and 32/64-bit thin Mach-O. It reports
the executable metadata and address map. `read` prints bytes at virtual
addresses using the file's declared layout. It reads across adjacent blocks,
zero-fills mapped tails, and reports gaps or overlapping mappings. The
`symbols` and `relocations` commands list ELF symbol and relocation records,
including expanded RELR offsets. Addresses and lengths accept decimal or hexadecimal with a `0x`
prefix. Raw imports use the supplied base.

The ELF map comes from `PT_LOAD` segments. Relocatable objects can be inspected
for metadata before section placement is implemented. PE maps headers and sections at its
preferred image base from the declared virtual and raw sizes, with simplified
alignment. Thin Mach-O maps segment commands and skips the page-zero guard.
The library provides a checked byte reader, a flat 64-bit address model, and
p-code data types.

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

The headless import foundation is implemented. The subsequent milestones are
open, including SLEIGH, disassembly, analysis, decompilation, persistence, and
the desktop interface.

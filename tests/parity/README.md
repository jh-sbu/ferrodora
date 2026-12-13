# Headless comparison corpus

This is an opt-in integration comparison, separate from `cargo test`. It imports the same pinned fixtures into Ghidra and Ferrodora, then compares independently exported facts. A mismatch or failed import/export makes the runner exit nonzero; no Ferrodora output is treated as a Ghidra golden file.

Requirements: Python 3, Java and a Ghidra installation with `support/analyzeHeadless`, and Rust/Cargo. Run from the repository root:

```sh
cargo build --offline
python3 tests/parity/run.py --headless /opt/ghidra/support/analyzeHeadless
```

`GHIDRA_HEADLESS` supplies the default launcher path; `--headless` overrides it. `--ferrodora PATH` selects a different built binary. The runner prints the selected installation's application version, release and build date. Projects, settings and caches are isolated in a temporary directory. It verifies the committed fixture SHA-256 hashes before importing.

The repository's upstream source reference is Ghidra 12.3 DEV commit `89a3e1f6f0cf3749f0e894f9dd4cce771955dde7`; a comparison is authoritative for that baseline only when the selected Ghidra build corresponds to it. The locally available installation used for the initial run reports **12.1.2 DEV**, build date 2026-Jun-29, and is not that reference build. The launcher properties do not establish a source commit.

## Scope and limitations

| Fixture | Explicit compared facts |
| --- | --- |
| `avr.o` | AVR ELF relocatable `.text`, aligned `.text.second`, `.data`, and `.bss` address spaces, byte offsets and sizes; first two bytes of initialized sections |
| `msp430.o` | MSP430 ELF relocatable `.text`, aligned `.text.second`, `.data`, and `.bss` address spaces, byte offsets and sizes; first two bytes of initialized sections |
| `sample.raw` | Six mapped bytes at base `0x1000`, using Ghidra's raw binary loader and x86-64 language |
| `sample.elf` | Bytes at `.text` and `.data` addresses; addresses of `_start` and `payload` global symbols |
| `flow.elf` | x86-64 direct jump over unreachable padding, two basic blocks, constant return |
| `width.elf` | x86-64 REX.W immediate load, NOP, 32-bit overwrite and constant return |
| `config32.pe`, `config64.pe` | Load configuration size, critical section timeout, SE handler table and count, Guard CF function table and count |
| `certificates.pe` | File offsets, lengths, revisions and types of two synthetic certificates with inter-record padding |
| `tables.pe` | PE32+ RCDATA type, UTF-16 name, language IDs and all four data fields for two leaves, plus both AMD64 runtime function triples |
| `metadata.pe` | All eight fields of two PE debug records and the target RVAs and types of two HIGHLOW relocations |
| `short.pe` | Four surviving bytes and four zero-fill bytes with a truncated section, oversized header and excessive directory count |
| `oversized.pe` | Eight bytes inside VirtualSize when SizeOfRawData is 0xffffffff |
| `sample.pe` | Four bytes in an aligned PE32 `.text` section |
| `tls.pe` | All six PE32 TLS directory fields and two callback virtual addresses in table order |
| `imports.pe` | Bound module and forwarder names and timestamps; delay module name, timestamp, named and ordinal imports and IAT slot RVAs |
| `exports.pe` | Relative virtual addresses of the two named, non-forwarded PE32 exports `alpha` and `beta` |
| `sample.macho` | Four bytes in a thin Mach-O x86-64 `__TEXT,__text` section |
| `sample.fat` | For both x86-64 and ARM64 slices: four mapped bytes and the selected block's inclusive start/end and read/write/execute permissions |

The AVR ELF32 relocatable object was assembled from `avr.s` using `clang --target=avr -mmcu=atmega103 -c`; its committed hash pins the result. Ghidra is imported as `avr8:LE:16:default` with image base `8000` (word units) and data image base `100` (byte units). The runner compares Ghidra byte offsets with Ferrodora byte offsets, normalizing its default code space and space 1 to Ghidra `code` and `mem`, respectively. Ghidra 12.1.2 logs a conflict with its predefined `mem` block but maps the imported data section.

The MSP430 ELF32 object was assembled from `msp430.s` with `/usr/bin/clang --target=msp430 -c`; its hash pins the result. Both imports use their default image base `0x1000`; the runner normalizes Ferrodora's default address space to Ghidra's `RAM` name. This fixture exercises section placement and alignment, not relocation records or the extended address model.

The ELF executable is x86-64 little-endian with fixed addresses. Fixture hashes are embedded in `run.py`; `sample.s` and `sample.ld` document the executable's construction. The committed binary itself is authoritative, since assembler/linker versions may produce different files. To regenerate intentionally, run `as --64 -o /tmp/sample.o tests/parity/fixtures/sample.s` and `ld --build-id=none -T tests/parity/fixtures/sample.ld -o tests/parity/fixtures/sample.elf /tmp/sample.o`, then review the binary and update its hash. The PE fixtures, thin Mach-O and universal Mach-O binaries are generated deterministically by `python3 tests/parity/fixtures/generate.py`.

For `exports.pe`, the runner subtracts the imported image base from the addresses of two Ghidra global symbols created during import. It compares the resulting RVAs with Ferrodora `symbols` output for the same two named exports.

For the universal case the runner independently parses the big-endian fat32 table and extracts each slice to a temporary file for Ghidra to import as a thin Mach-O. Ferrodora imports the original container using `--slice`. The comparison identifies the Ghidra block by the selected address and the Ferrodora block by its segment name, then compares inclusive boundaries and permissions; Ghidra's section/block names and Ferrodora's segment name are not equated. The fixture has a single section occupying the full mapped segment in each slice, so this does not cover differing section and segment boundaries.

For `imports.pe`, Ghidra’s PE directory parsers independently read metadata from the original file, and the runner compares it with Ferrodora’s import commands. The bound directory resides in headers where its RVA equals its file offset, accommodating Ghidra’s raw-offset interpretation. The delay directory uses a section-backed RVA and compares lookup metadata, not runtime binding effects.

Only the listed facts are compared. Other section and segment boundaries and permissions, zero-fill, other relocation records and relocation effects, other ET_REL architectures and placement, other PE directories and alignment edge cases, and other universal Mach-O formats are not yet covered. In particular, matching these few bytes and symbols does not establish general loader parity.

For `tables.pe`, the exporter traverses Ghidra’s resource tree and reads the
three components of each runtime function structure created by the PE loader.
Rust tests cover payload access, malformed trees and ARM record layouts.
The comparison excludes payload contents and unwind programs.

For `tls.pe`, Ghidra reads the directory fields from the file and the null-terminated array of 32-bit callback addresses from imported memory. The comparison covers the preferred image base. PE32+ TLS is covered separately by Rust tests.

## Analysis comparisons

Only `flow.elf` and `width.elf` enable Ghidra automatic analysis. Both use
the known entry 0x401000. The runner requires repeated Ferrodora analysis
to be byte-identical. It compares facts by key, ignoring line order and
rejecting duplicate keys. Function body ranges and basic block endpoints
are inclusive. Jump references, block successors, instruction text and
ordered p-code operations must match exactly. Operand offsets are hexadecimal
and sizes are bytes. The LOAD space identifier is normalized to zero only
after checking that Ghidra selected default RAM. For decompilation, compare
the complete body inside the outer braces after trimming and collapsing
whitespace. Function signatures, calling conventions and names are excluded.

To rebuild the fixtures with GNU binutils, run these commands in `fixtures/`
and review hashes before changing the pins.

```sh
as --64 -o /tmp/ferroflow.o flow.s
ld --build-id=none -e answer -o flow.elf /tmp/ferroflow.o
as --64 -o /tmp/ferrowidth.o width.s
ld --build-id=none -e narrow -o width.elf /tmp/ferrowidth.o
```

`python3 tests/parity/inventory.py` enumerates every `Module.manifest` and
language ID under the mirror, including build templates. It lists the scoped
tests associated with each item. A listed comparison establishes only the
specific facts described above.

The recovery comparisons stay within the declared virtual size. On an earlier
four-byte VirtualSize variant, Ghidra 12.1.2 stopped at the fourth byte.
Ferrodora follows the mirrored PeLoader and SectionHeader alignment rules
and retains the aligned tail. Rust tests check the boundary of file backing.

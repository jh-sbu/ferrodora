# Headless comparison corpus

This is an opt-in integration comparison, separate from `cargo test`. It imports the same pinned fixtures into Ghidra and Ferrodora, then compares independently exported facts. A mismatch or failed import/export makes the runner exit nonzero; no Ferrodora output is treated as a Ghidra golden file.

## Run against Ghidra 12.3 DEV

The runner has 1,086 cases, including 260 [compiler builds](#running-the-compiler-matrices).
The December 13, 2026 build from the local mirror records the pinned commit
`89a3e1f6f0cf3749f0e894f9dd4cce771955dde7` in `application.revision.ghidra`.

The mirror and build archive are local and excluded from Git. With the archive
available, run these commands from the repository root using Python 3, Cargo,
`unzip` and JDK 25. Adjust `JAVA_HOME` for your installation.

```sh
export JAVA_HOME=/usr/lib/jvm/java-25-openjdk
export PATH="$JAVA_HOME/bin:$PATH"
cargo build --offline
unzip -qn ref/ghidra/build/dist/ghidra_12.3_DEV_20261213.zip -d target/ghidra-20261213
export GHIDRA_HEADLESS="$PWD/target/ghidra-20261213/ghidra_12.3_DEV/support/analyzeHeadless"
python3 tests/parity/run.py
```

For an existing installation, set `GHIDRA_HEADLESS` to its launcher or pass
`--headless PATH` to override it. The runner otherwise defaults to
`/opt/ghidra/support/analyzeHeadless`, which points to 12.1.2 DEV on the
original test machine. Check the revision property above when selecting a
build. The runner prints the version, release and build date. It isolates
projects, settings and caches in a temporary directory. Use `--ferrodora PATH`
to select a different Ferrodora binary.

Use `--case ppc --case fat64-0` to select specific comparisons. The default
runs the entire corpus. The runner checks every fixture hash even when filtering.
Each Ghidra script writes a final completion marker so an interrupted export
cannot pass as a shorter set of facts.

The runner stops at the first failure by default. Use `--keep-going` to run
every selected case after a mismatch or case error. The summary counts
passed and failed cases and lists the failed case IDs. Any failure still
produces a nonzero exit status. Setup and fixture hash checks must pass
before any cases run.

Run `python3 tests/parity/test_run.py` to test this behavior without Ghidra.

## Scope and limitations

| Fixture | Explicit compared facts |
| --- | --- |
| `ppc.o` | Big-endian ELF32 PowerPC object with a 16-byte aligned second code section and 8-byte aligned BSS |
| `pic30.o` | dsPIC30F ELF32 ROM and RAM section addresses, sizes, alignment and initialized bytes after removing RAM padding |
| `avr.o` | AVR ELF relocatable `.text`, aligned `.text.second`, `.data`, and `.bss` address spaces, byte offsets and sizes; first two bytes of initialized sections |
| `msp430.o` | MSP430 ELF relocatable `.text`, aligned `.text.second`, `.data`, and `.bss` address spaces, byte offsets and sizes; first two bytes of initialized sections |
| `sample.raw` | Six mapped bytes at base `0x1000`, using Ghidra's raw binary loader and x86-64 language |
| `sample.elf` | Bytes at `.text` and `.data` addresses; addresses of `_start` and `payload` global symbols |
| `flow.elf` | x86-64 direct jump over unreachable padding, two basic blocks, constant return |
| `width.elf` | x86-64 REX.W immediate load, NOP, 32-bit overwrite and constant return |
| `diamond.elf` | x86-64 conditional jump, unreachable padding, two paths joining at a shared constant return |
| `sysv.elf` | System V AMD64 XOR of six register arguments and two stack arguments, all 64 bits wide |
| `win64.pe` | Seven Win64 exports under both Windows compiler IDs, covering four register and two stack arguments, sign extension, predicates, loads, stores and pointer returns |
| `cdecl.elf` | Seven x86-32 `gcc` `__cdecl` functions covering four stack arguments, 16-to-32-bit sign extension, predicates, 32-bit loads, stores and pointer returns |
| `cdecl.pe` | Four PE32 `__cdecl` exports under `windows` and `clangwindows` covering caller cleanup, preserved registers, stack arguments, loads, stores and pointer returns |
| `aapcs64.elf` | Seven AArch64 `default` `__cdecl` functions covering eight register and two stack arguments, 32-to-64-bit sign extension, predicates, 64-bit loads, 32-bit stores and pointer returns |
| `aapcs.elf` | Seven ARM32 `default` `__stdcall` functions covering four register and two stack arguments, 16-to-32-bit sign extension, predicates, 32-bit loads, 32-bit stores and pointer returns |
| `rv32.elf` | Seven RV32 `gcc` `__stdcall` functions covering eight register and two stack arguments, 16-to-32-bit sign extension, predicates, 32-bit loads, 32-bit stores and pointer returns |
| `rv64.elf` | Seven RV64 `gcc` `__stdcall` functions covering eight register and two stack arguments, 32-to-64-bit sign extension, predicates, 64-bit loads, 32-bit stores and pointer returns |
| `o32.elf` | Seven MIPS32 `default` `__stdcall` functions covering four register and two stack arguments (past the 16-byte home area), 16-to-32-bit sign extension, predicates, 32-bit loads, 32-bit stores and pointer returns |
| `mips64.elf` | Seven MIPS64 `default` `__stdcall` functions covering eight register and two stack arguments, 32-to-64-bit sign extension, predicates, 64-bit loads, 32-bit stores and pointer returns |
| `ppc32.elf` | Seven PowerPC 32-bit `default` `__stdcall` functions covering eight register and two stack arguments (at stack offset 8), 16-to-32-bit sign extension, predicates, 32-bit loads, 32-bit stores and pointer returns |
| `ppc64.elf` | Seven PowerPC 64-bit `default` `__stdcall` functions covering eight register and two stack arguments (at stack offset 112), 32-to-64-bit sign extension, predicates, 64-bit loads, 32-bit stores and pointer returns |
| `typed.elf` | Six System V x86-64 functions covering sign extension, unsigned and signed predicates, a 64-bit load, a 32-bit store and a returned pointer |
| `loop.elf` | x86-64 countdown loop with a backward conditional jump, fallthrough exit and final constant return |
| `arithmetic.elf` | x86-64 multiply, add and XOR across register aliases, returning 42 |
| `calls.elf` | x86-64 caller with two direct references to one helper, a branch around the second call and a shared constant return. The call graph also checks the helper's body and both sites. |
| `switch.elf` | x86-64 guarded switch with four absolute pointers, three distinct targets and a default |
| `relative.elf` | x86-64 guarded switch with four negative 32-bit offsets relative to the table base |
| `indirect.elf` | x86-64 RIP-relative LEA followed by a register call to a helper |
| `recursive.elf` | Stripped x86-64 image with four functions, six call sites, a shared callee, self-recursion and mutual recursion |
| `fixups.o` | 16 relocated bytes covering R_X86_64_64, PC32 and 32 |
| `clr.pe` | COR20 runtime, flags, entry point, metadata version and two stream headers |
| `nested.pe` | SafeSEH, Guard CF entries and flags, address-taken IAT, long-jump, EH continuation and lock prefix entries |
| `partial.pe` | Four bytes in the first section when the declared table overlaps its payload |
| `metadata.pe`, `rebase64.pe` | Two HIGHLOW and two DIR64 targets after rebasing |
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
| `sample.fat`, `sample.fat64` | For both x86-64 and ARM64 slices: four mapped bytes and the selected block's inclusive start/end and read/write/execute permissions |

For the PowerPC, dsPIC30F, AVR and MSP430 objects the runner compares block start addresses, spaces,
sizes and read/write/execute permissions for `.text`, `.text.second`, `.data`
and `.bss`, plus two bytes per initialized section. Rebuild the PowerPC
fixture in `fixtures/` with `clang --target=powerpc -c ppc.s -o ppc.o`.

The synthetic dsPIC30F object is generated by `fixtures/generate.py`. Ghidra uses
`dsPIC30F:LE:24:default`, ROM base `8000` in words and RAM base `1000` in bytes.
The comparison uses byte offsets in both spaces.

The AVR ELF32 relocatable object was assembled from `avr.s` using `clang --target=avr -mmcu=atmega103 -c`; its committed hash pins the result. Ghidra is imported as `avr8:LE:16:default` with image base `8000` (word units) and data image base `100` (byte units). The runner compares Ghidra byte offsets with Ferrodora byte offsets, normalizing its default code space and space 1 to Ghidra `code` and `mem`, respectively. Ghidra 12.1.2 logs a conflict with its predefined `mem` block but maps the imported data section.

The MSP430 ELF32 object was assembled from `msp430.s` with `/usr/bin/clang --target=msp430 -c`; its hash pins the result. Both imports use their default image base `0x1000`; the runner normalizes Ferrodora's default address space to Ghidra's `RAM` name. This fixture exercises section placement and alignment, not relocation records or the extended address model.

The ELF executable is x86-64 little-endian with fixed addresses. Fixture hashes are embedded in `run.py`; `sample.s` and `sample.ld` document the executable's construction. The committed binary itself is authoritative, since assembler/linker versions may produce different files. To regenerate intentionally, run `as --64 -o /tmp/sample.o tests/parity/fixtures/sample.s` and `ld --build-id=none -T tests/parity/fixtures/sample.ld -o tests/parity/fixtures/sample.elf /tmp/sample.o`, then review the binary and update its hash. The PE fixtures, thin Mach-O and universal Mach-O binaries are generated deterministically by `python3 tests/parity/fixtures/generate.py`.

For `fixups.o`, both loaders place the object at 0x10000. Ferrodora applies
static RELA fixups with `--fixup-base`. To rebuild from the fixtures directory,
run `as --64 -o fixups.o fixups.s` and review the hash before updating the pin.

For `rebase32` and `rebase64`, the exporter moves the program image to
0x500000 and 0x130000000 respectively, then runs Ghidra's PE32 or PE64
relocation fixup handler on the two imported relocation records. The default
PE import alone leaves the preferred base intact. The runner compares all
bytes of the patched targets with Ferrodora's `read --pe-base` output.

For `nested.pe`, the exporter follows the fixture's PE32 table pointers in
Ghidra memory and derives the Guard CF stride from GuardFlags. For `clr.pe`,
it uses Ghidra's CLI parser on the original file. Rust tests cover sparse
table row counts and dynamic relocation record bounds separately. The
`partial.pe` comparison checks surviving data. Rust tests also verify the
retained header count and recovery when EOF cuts through a header.

For `exports.pe`, the runner subtracts the imported image base from the addresses of two Ghidra global symbols created during import. It compares the resulting RVAs with Ferrodora `symbols` output for the same two named exports.

For the universal cases the runner independently parses the big-endian fat32 or fat64 table and extracts each slice to a temporary file for Ghidra to import as a thin Mach-O. Ferrodora imports the original container using `--slice`. The comparison identifies the Ghidra block by the selected address and the Ferrodora block by its segment name, then compares inclusive boundaries and permissions; Ghidra's section/block names and Ferrodora's segment name are not equated. The fat64 fixture reverses the slice order. Both fixtures have a single section occupying the full mapped segment in each slice, so this does not cover differing section and segment boundaries.

For `imports.pe`, Ghidra’s PE directory parsers independently read metadata from the original file, and the runner compares it with Ferrodora’s import commands. The bound directory resides in headers where its RVA equals its file offset, accommodating Ghidra’s raw-offset interpretation. The delay directory uses a section-backed RVA and compares lookup metadata, not runtime binding effects.

Only the listed facts are compared. Other section and segment boundaries and permissions, zero-fill, other relocation records and relocation effects, other ET_REL architectures and placement, other PE directories and alignment edge cases, and other universal Mach-O formats are not yet covered. In particular, matching these few bytes and symbols does not establish general loader parity.

For `tables.pe`, the exporter traverses Ghidra’s resource tree and reads the
three components of each runtime function structure created by the PE loader.
Rust tests cover payload access, malformed trees and ARM record layouts.
The comparison excludes payload contents and unwind programs.

For `tls.pe`, Ghidra reads the directory fields from the file and the null-terminated array of 32-bit callback addresses from imported memory. The comparison covers the preferred image base. PE32+ TLS is covered separately by Rust tests.

The pinned PE recovery cases stay within the declared virtual size. In two
additional checks with `VirtualSize` set to four bytes, Ghidra 12.3 DEV and
Ferrodora both returned four file bytes followed by four zero bytes.
Ghidra 12.1.2 stopped at the fourth byte in the earlier check.

## Instruction lifting

Run `python3 tests/parity/lifting.py` with the JDK and `GHIDRA_HEADLESS` set
as above. All 152 languages run by default. Use `--arch` to select one.
Run `python3 tests/parity/lifting.py --help` to list the supported names.
The runner uses Python 3.9+ and verifies the SHA-256
of the installed language file and each generated input batch. It also checks
the embedded tables against the installed file. PowerPC runs validate the
processor-spec hash and embedded rename maps. Each `.packed` file begins with a
one-line modification notice followed by the decompressed SLA v4 payload. To regenerate it from
the pinned distribution, run from the repository root

```sh
python3 - <<'PY'
from pathlib import Path
import os, zlib
root = Path(os.environ['GHIDRA_HEADLESS']).resolve().parent.parent
for name, processor, spec in [('x86-64', 'x86', 'x86-64'), ('x86', 'x86', 'x86'),
                              ('aarch64', 'AARCH64', 'AARCH64'),
                              ('aarch64_be', 'AARCH64', 'AARCH64BE'),
                              ('aarch64_apple', 'AARCH64', 'AARCH64_AppleSilicon'),
                              ('arm32', 'ARM', 'ARM8_le'),
                              ('arm8_be', 'ARM', 'ARM8_be'),
                              ('arm8m_le', 'ARM', 'ARM8m_le'),
                              ('arm8m_be', 'ARM', 'ARM8m_be'),
                              ('arm7_le', 'ARM', 'ARM7_le'),
                              ('arm7_be', 'ARM', 'ARM7_be'),
                              ('arm6_le', 'ARM', 'ARM6_le'),
                              ('arm6_be', 'ARM', 'ARM6_be'),
                              ('arm5t_le', 'ARM', 'ARM5t_le'),
                              ('arm5t_be', 'ARM', 'ARM5t_be'),
                              ('arm5_le', 'ARM', 'ARM5_le'),
                              ('arm5_be', 'ARM', 'ARM5_be'),
                              ('arm4t_le', 'ARM', 'ARM4t_le'),
                              ('arm4t_be', 'ARM', 'ARM4t_be'),
                              ('arm4_le', 'ARM', 'ARM4_le'),
                              ('arm4_be', 'ARM', 'ARM4_be'),
                              ('riscv32', 'RISCV', 'riscv.ilp32d'),
                              ('andestar_v5', 'RISCV', 'andestar_v5'),
                              ('riscv64', 'RISCV', 'riscv.lp64d'),
                              ('mips32be', 'MIPS', 'mips32be'),
                              ('mips32le', 'MIPS', 'mips32le'),
                              ('mips32r6be', 'MIPS', 'mips32R6be'),
                              ('mips32r6le', 'MIPS', 'mips32R6le'),
                              ('mips64be', 'MIPS', 'mips64be'),
                              ('mips64le', 'MIPS', 'mips64le'),
                              ('powerpc32', 'PowerPC', 'ppc_32_be'),
                              ('powerpc32_le', 'PowerPC', 'ppc_32_le'),
                              ('powerpc32_4xx_be', 'PowerPC', 'ppc_32_4xx_be'),
                              ('powerpc32_4xx_le', 'PowerPC', 'ppc_32_4xx_le'),
                              ('powerpc32_quicciii_be', 'PowerPC', 'ppc_32_quicciii_be'),
                              ('powerpc32_quicciii_le', 'PowerPC', 'ppc_32_quicciii_le'),
                              ('powerpc32_e500_be', 'PowerPC', 'ppc_32_e500_be'),
                              ('powerpc32_e500_le', 'PowerPC', 'ppc_32_e500_le'),
                              ('powerpc32_e500mc_be', 'PowerPC', 'ppc_32_e500mc_be'),
                              ('powerpc32_e500mc_le', 'PowerPC', 'ppc_32_e500mc_le'),
                              ('powerpc64', 'PowerPC', 'ppc_64_be'),
                              ('powerpc64_le', 'PowerPC', 'ppc_64_le'),
                              ('powerpc64_isa_be', 'PowerPC', 'ppc_64_isa_be'),
                              ('powerpc64_isa_le', 'PowerPC', 'ppc_64_isa_le'),
                              ('powerpc64_isa_altivec_be', 'PowerPC', 'ppc_64_isa_altivec_be'),
                              ('powerpc64_isa_altivec_le', 'PowerPC', 'ppc_64_isa_altivec_le'),
                              ('powerpc64_isa_vle_be', 'PowerPC', 'ppc_64_isa_vle_be'),
                              ('powerpc64_isa_altivec_vle_be', 'PowerPC', 'ppc_64_isa_altivec_vle_be'),
                              ('ti_msp430', 'TI_MSP430', 'TI_MSP430'),
                              ('ti_msp430x', 'TI_MSP430', 'TI_MSP430X'),
                              ('avr32a', 'Atmel', 'avr32a'),
                              ('avr8', 'Atmel', 'avr8'),
                              ('avr8eind', 'Atmel', 'avr8eind'),
                              ('avr8xmega', 'Atmel', 'avr8xmega'),
                              ('pic12c5xx', 'PIC', 'pic12c5xx'),
                              ('pic16', 'PIC', 'pic16'),
                              ('pic16c5x', 'PIC', 'pic16c5x'),
                              ('pic16f', 'PIC', 'pic16f'),
                              ('pic17c7xx', 'PIC', 'pic17c7xx'),
                              ('pic18', 'PIC', 'pic18'),
                              ('pic24e', 'PIC', 'PIC24E'),
                              ('pic24f', 'PIC', 'PIC24F'),
                              ('dspic30f', 'PIC', 'dsPIC30F'),
                              ('dspic33f', 'PIC', 'dsPIC33F'),
                              ('dspic33e', 'PIC', 'dsPIC33E'),
                              ('dspic33c', 'PIC', 'dsPIC33C'),
                              ('6502', '6502', '6502'),
                              ('65c02', '6502', '65c02'),
                              ('m68040', '68000', '68040'),
                              ('m68030', '68000', '68030'),
                              ('m68020', '68000', '68020'),
                              ('coldfire', '68000', 'coldfire'),
                              ('cpu32', '68000', 'CPU32'),
                              ('8048', '8048', '8048'),
                              ('8051', '8051', '8051'),
                              ('80251', '8051', '80251'),
                              ('80390', '8051', '80390'),
                              ('mx51', '8051', 'mx51'),
                              ('cip51', '8051', 'cip-51'),
                              ('8085', '8085', '8085'),
                              ('bpf', 'BPF', 'BPF_le'),
                              ('cp1600', 'CP1600', 'CP1600'),
                              ('cr16c', 'CR16', 'CR16C'),
                              ('data_le', 'DATA', 'data-le-64'),
                              ('data_be', 'DATA', 'data-be-64'),
                              ('dalvik_base', 'Dalvik', 'Dalvik_Base'),
                              ('dalvik_dex_kitkat', 'Dalvik', 'Dalvik_DEX_KitKat'),
                              ('dalvik_odex_kitkat', 'Dalvik', 'Dalvik_ODEX_KitKat'),
                              ('dalvik_dex_marshmallow', 'Dalvik', 'Dalvik_DEX_Marshmallow'),
                              ('dalvik_dex_nougat', 'Dalvik', 'Dalvik_DEX_Nougat'),
                              ('dalvik_dex_oreo', 'Dalvik', 'Dalvik_DEX_Oreo'),
                              ('dalvik_dex_pie', 'Dalvik', 'Dalvik_DEX_Pie'),
                              ('dalvik_dex_android12', 'Dalvik', 'Dalvik_DEX_Android12'),
                              ('hc05', 'HCS08', 'HC05'),
                              ('hc08', 'HCS08', 'HC08'),
                              ('hcs08', 'HCS08', 'HCS08'),
                              ('hc12', 'HCS12', 'HC12'),
                              ('hcs12', 'HCS12', 'HCS12'),
                              ('hcs12x', 'HCS12', 'HCS12X'),
                              ('hexagon', 'Hexagon', 'hexagon'),
                              ('jvm', 'JVM', 'JVM'),
                              ('loongarch32_f32', 'Loongarch', 'loongarch32_f32'),
                              ('loongarch32_f64', 'Loongarch', 'loongarch32_f64'),
                              ('loongarch64_f32', 'Loongarch', 'loongarch64_f32'),
                              ('loongarch64_f64', 'Loongarch', 'loongarch64_f64'),
                              ('m16c_60', 'M16C', 'M16C_60'),
                              ('m16c_80', 'M16C', 'M16C_80'),
                              ('m8c', 'M8C', 'm8c'),
                              ('m6805', 'MC6800', '6805'),
                              ('m6809', 'MC6800', '6809'),
                              ('h6309', 'MC6800', 'H6309'),
                              ('mcs96', 'MCS96', 'MCS96'),
                              ('nds32be', 'NDS32', 'nds32be'),
                              ('nds32le', 'NDS32', 'nds32le'),
                              ('pa_risc32be', 'PA-RISC', 'pa-risc32be'),
                              ('sparcv9_32', 'Sparc', 'SparcV9_32'),
                              ('sparcv9_64', 'Sparc', 'SparcV9_64'),
                              ('sh1', 'SuperH', 'sh-1'),
                              ('sh2', 'SuperH', 'sh-2'),
                              ('sh2a', 'SuperH', 'sh-2a'),
                              ('superh4_be', 'SuperH4', 'SuperH4_be'),
                              ('superh4_le', 'SuperH4', 'SuperH4_le')]:
    sla = (root / f'Ghidra/Processors/{processor}/data/languages/{spec}.sla').read_bytes()
    assert sla[:4] == b'sla\x04'
    notice = b"Ferrodora removed the SLA v4 header and decompressed Ghidra's SLEIGH payload. See NOTICE.\n"
    Path(f'src/analysis/{name}.packed').write_bytes(notice + zlib.decompress(sla[4:]))
PY
```

The PowerPC text aliases come from the processor specs. Regenerate the
included rename maps with this script.

```sh
python3 - <<'PY'
from pathlib import Path
import os
import xml.etree.ElementTree as ET
root = Path(os.environ['GHIDRA_HEADLESS']).resolve().parent.parent
src = root / 'Ghidra/Processors/PowerPC/data/languages'
for out, pspec in [('powerpc32.aliases', 'ppc_32.pspec'),
                   ('powerpc32_mpc8270.aliases', 'ppc_32_mpc8270.pspec'),
                   ('powerpc64.aliases', 'ppc_64.pspec')]:
    spec = ET.parse(src / pspec)
    aliases = sorted((r.attrib['name'], r.attrib['rename']) for r in spec.iter('register')
                     if 'rename' in r.attrib)
    Path(f'src/analysis/{out}').write_text(
        f"# Ferrodora extracted and sorted register renames from Ghidra's {pspec}. See NOTICE.\n"
        + ''.join(f'{name}={alias}\n' for name, alias in aliases))
PY
```

`LiftFacts.java` uses Ghidra's pseudo-disassembler at the start of each
16-byte slot, starting at 0x401000 (or 0x10000 for 16-bit Real Mode), with
automatic analysis disabled.
The Rust test compares rejection or exact length, text and every ordered
p-code operation, including temporary offsets and operand sizes. LOAD and
STORE space IDs are translated by name to Ferrodora's local IDs.

### x86 lifting

All six x86 languages in `x86.ldefs` are covered across `x86-64.sla`
(`x86:LE:64:default`, `x86:LE:64:compat32`) and `x86.sla` (`x86:LE:32:default`,
`x86:LE:32:System Management Mode`, `x86:LE:16:Protected Mode`,
`x86:LE:16:Real Mode`).

The 57 long-mode examples in `lift.hex`, 68 32-bit examples in `x86-32.hex` /
`x86-64-compat32.hex`, and 68 16-bit examples in `x86-16-real.hex` /
`x86-16-protected.hex` / `x86-32-smm.hex` cover prefixes, addressing,
segmented far transfers, arithmetic, stack and control transfers, string
operations, x87, SSE, AVX and AVX-512. `cargo test --offline` checks each
fixture against its Ghidra `.facts` file and repeats decoding with truncated
input.

Two seeded batches sweep opcode bytes with different prefixes and ModR/M
values and include random byte sequences (81,984 generated inputs per variant).
Across all three batches, `x86:LE:64:default` matched 82,041 inputs (49,546
instructions / 404,852 p-code operations and 32,495 rejected inputs), and each
of the five remaining x86 variants matched 82,052 inputs (410,260 additional
inputs, 492,301 total across x86). These checks cover each variant's default
processor context. They do not establish exhaustive encoding coverage, CPU
execution semantics, or function-level control flow.

### AArch64 lifting

All five AArch64 languages in `AARCH64.ldefs` and `AppleSilicon.ldefs` are
covered across all three compiled SLA tables (`AARCH64.sla`, `AARCH64BE.sla`,
and `AARCH64_AppleSilicon.sla`), including `v8A` (LE/BE), `ilp32` (LE/BE with
32-bit RAM truncation), and `AppleSilicon` (with AMX matrix extensions).

Each variant has checked-in `.hex` and `.facts` fixtures (48 examples for `v8A`
and `ilp32`, plus 5 AMX examples for `AppleSilicon`, covering integer and
floating-point operations, bitfield aliases, PC-relative addressing, branches,
stack accesses, exclusives, system operations, vector instructions, and AMX).
`cargo test --offline` compares them with their `.facts` files and checks each
truncated prefix. The live comparison also exercises two generated batches per
variant:

* 65,536 words cover every high halfword with a seeded low halfword.
* 25,822 distinct words (`v8A` and `ilp32`) or 25,956 distinct words
  (`AppleSilicon`) come from the instruction decision tree. The
  `aarch64_patterns` test fills unconstrained bits with zeros, ones,
  alternating bits and two mixed values, then sorts and deduplicates.

Across all five AArch64 languages, **457,169 inputs** matched Ghidra 12.3 DEV
(91,406 for `AARCH64:LE:64:v8A`, plus 365,763 across the other four variants).
The records include `UNIMPLEMENTED` where Ghidra emits it for missing templates
such as `setffr` and expansion errors for some indexed `bfdot` and `usdot`
forms. The batches sample the encoding space in each variant's default context
and do not verify CPU execution or alternative contexts.

### ARM32 and Thumb lifting

All 22 ARM languages in `ARM.ldefs` are covered across all 16 compiled SLA
tables (`ARM4`, `ARM4t`, `ARM5`, `ARM5t`, `ARM6`, `ARM7`, `ARM8`, and `ARM8m`
in both little- and big-endian forms, including `Cortex`, `v8T`, `v8-m`, and
the mixed-endian `v7LEInstruction` / `v8LEInstruction` variants). Default
`TMode` is 0 for ARM-mode languages and 1 for `v8T`, `Cortex`, and `v8-m`.

Each variant has checked-in `.hex` and `.facts` fixtures (23 to 41 examples per
variant, covering arithmetic, predication, memory, register lists, branches,
interworking, system operations, floating point, NEON, and ARMv8-M TrustZone /
CDE). `cargo test --offline` checks the exact facts and rejects every truncated
example prefix.

For each ARM-mode language (16 variants), the generated batch visits every high
halfword with a seeded low halfword (65,536 words per variant). For each
Thumb-mode language (6 variants), the first batch visits every initial halfword
with a seeded second halfword (65,536 inputs) and the second visits every
second halfword with a seeded wide prefix from 0xe800 through 0xffff (65,536
inputs). Across all 22 ARM languages, **1,835,698 inputs** matched Ghidra 12.3
DEV (196,676 for `ARM:LE:32:v8` and `ARM:LE:32:v8T`, plus 1,639,022 across the
other 20 variants). These samples compare independent instructions in each
variant's default context.

Separate Rust tests exercise IT blocks, LRset, LE and BE BLX target and
fallthrough modes, version-specific instruction availability (`v4` vs `v4t`,
`v8-m` CDE vs `Cortex`), address wraparound and mixed ARM/data/Thumb ELF
mapping symbols. Rebuild the mixed object in `fixtures/` with
`clang -target armv8-none-eabi -c interwork.s -o interwork.o`.

### Little-endian RISC-V

All 12 RISC-V languages across `riscv.ldefs`, `andestar_v5.ldefs`, and
`old/riscv_deprecated.ldefs` are covered across all three compiled SLA tables
(`riscv.ilp32d.sla`, `andestar_v5.sla`, and `riscv.lp64d.sla`), including
`default`, `AndeStar_v5`, and the deprecated RV32 (`RV32I`, `RV32IC`,
`RV32IMC`, `RV32G`, `RV32GC`) and RV64 (`RV64I`, `RV64IC`, `RV64G`, `RV64GC`)
languages.

Each RV32 and RV64 language has 19 checked-in examples (25 for `AndeStar_v5`,
adding `addigp`, `bbc`, `bfos`, CoDense `exec.it` / `ex9.it` targeting the
16-bit `ExecTable` space, and `vln8.v`) covering compressed and full-width
instructions, branches, floating point, atomics, and control registers. The
live comparison visits all 65,536 initial halfwords with seeded trailing bytes
and all 4,096 CSR indices in `csrrw a0,csr,a1`. The `csreg` space uses word
indices in assembly and byte offsets in p-code. Across all 12 RISC-V languages,
**835,818 inputs** matched Ghidra 12.3 DEV (139,302 for `RISCV:LE:32:default`
and `RISCV:LE:64:default`, plus 696,516 across the other 10 variants). These
batches sample 32-bit encodings and check all compressed encodings.

Rebuild the objects in `fixtures/` using
`clang -target riscv32 -march=rv32gc -c riscv32.s -o riscv32.o` and
`clang -target riscv64 -march=rv64gc -c riscv64.s -o riscv64.o`.

### MIPS32 and MIPS64

All 22 MIPS languages in `mips.ldefs` are covered across all 6 compiled SLA
tables (`mips32be`, `mips32le`, `mips32R6be`, `mips32R6le`, `mips64be`, and
`mips64le`), including default, MIPS16e (`16e`), microMIPS (`micro`), Release 6
(`R6`), and 32-bit-addressed MIPS64 (`64-32addr`, `micro64-32addr`,
`64-32R6addr`) variants in both byte orders.

Each variant has checked-in `.hex` and `.facts` fixtures (18 to 39 examples per
variant). For the 18 word-mode variants, a sweep visits every high halfword with
a seeded low halfword, followed by a valid `li`, `lw`, `sw` or `addu` to
exercise delay slots (65,536 inputs per variant). For the 4 MIPS16e variants, a
sweep visits all 65,536 initial halfwords with a seeded second halfword and a
valid MIPS16e delay slot (`nop`, `li`, or PC-relative `addiu` for `ext_delay`).
Across all 22 MIPS languages, **1,442,364 inputs** matched Ghidra 12.3 DEV
(262,232 for the four default variants, plus 1,180,132 across the other 18
variants).

Each line of the MIPS hex fixtures holds one instruction and, when needed,
its delay slot. Ghidra reports the first instruction's length and inlines
the slot's p-code at the template directive. The tests check both details,
along with `jalx` interworking, R6 compact branches, and 32-bit address
truncation. Rebuild the function fixtures from `fixtures/` with

```sh
for t in mips mipsel mips64 mips64el; do
    clang -target "$t-unknown-linux-gnu" -c mips-delay.s -o "$t-delay.o"
done
```

### PowerPC

All 23 PowerPC languages in `ppc.ldefs` are covered across all 18 compiled SLA
tables (`ppc_32`, `ppc_32_4xx`, `ppc_32_quicciii`, `ppc_32_e500`, `ppc_32_e500mc`,
`ppc_64`, `ppc_64_isa`, `ppc_64_isa_altivec` in both byte orders, plus
`ppc_64_isa_vle_be` and `ppc_64_isa_altivec_vle_be`), including `MPC8270`,
`QUICC`, `64-32addr`, `A2-32addr`, `A2ALT`, `A2ALT-32addr`, `VLE-32addr`, and
`VLEALT-32addr`.

Each variant has checked-in `.hex` and `.facts` fixtures (8 to 14 examples per
variant covering arithmetic, loads/stores, comparisons, branches, 4xx cache/DCR,
QUICC/MPC8270 TLB and SPR renames, e500 SPE/EVX, Altivec, and Power ISA 3.0).
The offline tests compare exact text and ordered p-code and reject truncated
prefixes. PowerPC processor-spec register renames (`ppc_32.pspec`,
`ppc_32_mpc8270.pspec`, `ppc_64.pspec`) are applied to instruction text. The
live runner also checks 65,536 words per variant, cycling through every primary
opcode with seeded values in the remaining fields. Across all 23 PowerPC
languages, **1,507,615 inputs** matched Ghidra 12.3 DEV (131,088 for
`PowerPC:BE:32:default` and `PowerPC:BE:64:default`, plus 1,376,527 across the
other 21 variants). Rebuild the ELF examples in `fixtures/` with
`clang -target powerpc -c powerpc32.s -o powerpc32.o` and
`clang -target powerpc64 -c powerpc64.s -o powerpc64.o`.

### TI MSP430

Both TI MSP430 languages in `TI_MSP430.ldefs` are covered across both compiled
SLA tables (`TI_MSP430.sla` for 16-bit `TI_MSP430:LE:16:default` and
`TI_MSP430X.sla` for 20-bit/32-bit `TI_MSP430X:LE:32:default`).

`ti-msp430.hex` (49 examples at base `0x1000`) and `ti-msp430x.hex` (54
examples at base `0x401000`) cover single- and double-operand formats,
addressing modes, emulated instructions, jumps, MSP430X 20-bit address
operations (`MOVA`, `ADDA`, `SUBA`, `CMPA`, `CALLA`, `RETA`, `PUSHM`, `POPM`),
and extension-word prefixed forms. The live comparison sweeps 3,840 16-bit
words at `0x1000` for `TI_MSP430:LE:16:default`, all 65,536 primary 16-bit
words for `TI_MSP430X:LE:32:default`, and 16,384 extension-word prefixed inputs
for `TI_MSP430X:LE:32:default`. Across both languages, **85,863 inputs**
matched Ghidra 12.3 DEV (3,889 for `TI_MSP430` and 81,974 for `TI_MSP430X`).

### Atmel (AVR32 and AVR8)

All five Atmel languages in `avr32a.ldefs` and `avr8.ldefs` are covered across
all four compiled SLA tables (`avr32a.sla` for big-endian `avr32:BE:32:default`,
`avr8.sla` for `avr8:LE:16:default`, `avr8eind.sla` for `avr8:LE:16:extended`
and `avr8:LE:16:atmega256`, and `avr8xmega.sla` for `avr8:LE:24:xmega`).

Each variant has checked-in `.hex` and `.facts` fixtures (42 to 60 examples per
variant covering arithmetic, logic, shifts, word-addressed `code` transfers,
`mem` and `codebyte` accesses, memory-mapped I/O registers such as `SREG` and
`RAMPD`, extended `eijmp`/`eicall`/`elpm`, XMEGA `des`/`xch`/`las`/`lac`/`lat`,
and 16/32-bit big-endian AVR32 instructions). The live comparison sweeps all
65,536 initial halfwords for `avr32`, `avr8-extended`, `avr8-atmega256`, and
`avr8-xmega`, plus 7,680 16-bit words at byte base `0x2000` (word base `0x1000`)
for 16-bit `avr8`. Across all five Atmel languages, **270,065 inputs** matched
Ghidra 12.3 DEV.

### PIC (PIC-12/16/17/18/24 and dsPIC30F/33)

All 13 PIC languages across `pic12c5xx.ldefs`, `pic16.ldefs`, `pic16c5x.ldefs`,
`pic17c7xx.ldefs`, `pic18.ldefs`, and `PIC24.ldefs` are covered across all 12
distinct compiled SLA tables (`pic12c5xx`, `pic16`, `pic16c5x`, `pic16f`,
`pic17c7xx`, `pic18`, `PIC24E`, `PIC24F`/`PIC24H`, `dsPIC30F`, `dsPIC33F`,
`dsPIC33E`, and `dsPIC33C`).

Each variant has checked-in `.hex` and `.facts` fixtures (27 to 40 distinct
mnemonics per variant covering word-addressed `CODE` and `rom` spaces, `DATA`,
`HWSTACK`, and `ram` spaces, memory-mapped SFRs, 12/14/16/24-bit encodings,
and 2-word `PIC18`/`PIC24`/`dsPIC` instructions). The live comparison sweeps
all 4,096 12-bit words exhaustively for `pic12c5xx` and `pic16c5x`, 7,680 words
each for `pic16`, `pic16f`, and `pic17c7xx`, all 65,536 initial halfwords for
`pic18`, and 65,536 24-bit words for each of the seven `PIC24` and `dsPIC`
variants. Across all 13 PIC languages, **556,008 inputs** matched Ghidra 12.3
DEV.

### 6502 and 65C02

Both 6502 languages in `6502.ldefs` are covered across both compiled SLA tables
(`6502.sla` for `6502:LE:16:default` and `65c02.sla` for `65C02:LE:16:default`).

`6502.hex` and `65c02.hex` (45 distinct mnemonics each at base `0x1000`) cover
arithmetic, logic, shifts, branches, stack, zero-page and indexed addressing,
and 65C02 extensions. The live comparison sweeps 3,840 inputs per variant
covering every 1-byte opcode 15 times with seeded operands. Across both
languages, **7,770 inputs** matched Ghidra 12.3 DEV (3,885 each).

### Motorola 68000 (68040, 68030, 68020, ColdFire, CPU32)

All five 68000 languages in `68000.ldefs` are covered across all five compiled
SLA tables (`68040.sla` for `68000:BE:32:default`, `68030.sla` for
`68000:BE:32:MC68030`, `68020.sla` for `68000:BE:32:MC68020`, `coldfire.sla`
for `68000:BE:32:Coldfire`, and `CPU32.sla` for `68000:BE:32:CPU32`).

Each variant has 45 checked-in examples covering data movement, arithmetic,
bitfields, control transfers, FPU/coprocessor operations, and full extension
word addressing modes. The live comparison sweeps all 65,536 initial 16-bit
opwords with seeded extension bytes for each variant. Across all five 68000
languages, **327,905 inputs** matched Ghidra 12.3 DEV (65,581 each).

### Intel 8048

The 8048 language in `8048.ldefs` (`8048:LE:16:default`, `8048.sla`) is covered
across its `CODE`, `INTMEM`, `EXTMEM`, and `PORT` spaces and both memory banks
(`DBF=0` and `DBF=1` for `0x800..=0xfff`).

`8048.hex` (45 distinct mnemonics at base `0x0400`) covers arithmetic, logic,
register banks, port I/O, internal/external memory transfers, and jumps/calls.
The live comparison sweeps 3,840 inputs starting at `0x0400` (crossing the
`0x0800` bank boundary and visiting every 1-byte opcode 15 times with seeded
operands), matching **3,885 inputs** against Ghidra 12.3 DEV.

### Intel 8051 (8051, 80251, 80390, MX51, CIP-51)

All five 8051-family languages in `8051.ldefs` are covered across all five
compiled SLA tables (`8051.sla` for `8051:BE:16:default`, `80251.sla` for
`80251:BE:24:default`, `80390.sla` for `80390:BE:24:default`, `mx51.sla` for
`8051:BE:24:mx51`, and `cip-51.sla` for `8051:BE:24:cip-51`), including `CODE`,
`RAM`, `INTMEM`, `EXTMEM`, `SFR`, `ESFR`, `BITS`, `EBITS`, `IFLASH`, and `XRAM`
spaces and `0xA5`-prefixed 80251/MX51 extensions.

Each variant has 44 to 45 checked-in examples. The live comparison sweeps 3,840
inputs for `8051`, `80390`, and `cip51`, and 7,680 inputs (base and `0xA5`
prefix) for `80251` and `mx51`. Across all five languages, **27,102 inputs**
matched Ghidra 12.3 DEV.

### Intel 8085

The 8085 language in `8085.ldefs` (`8085:LE:16:default`, `8085.sla`) is covered
across its `ram` and `io` spaces.

`8085.hex` (45 distinct mnemonics at base `0x1000`) covers data movement,
arithmetic, logic, stack, I/O (`IN`/`OUT`), and jumps/calls. The live
comparison sweeps 3,840 inputs visiting every 1-byte opcode 15 times with
seeded operands, matching **3,885 inputs** against Ghidra 12.3 DEV.

### Classic BPF

The classic BPF language in `BPF.ldefs` (`BPF:LE:32:default`, `BPF_le.sla`) is
covered across its `ram`, `packet`, and `mem` spaces.

`bpf.hex` (36 distinct mnemonics at base `0x401000`) covers packet and scratch
loads/stores, ALU, jumps, and returns. The live comparison sweeps 3,840 64-bit
instructions visiting every 1-byte opcode 15 times with seeded operands,
matching **3,876 inputs** against Ghidra 12.3 DEV.

### General Instrument CP1600

The CP1600 language in `CP1600.ldefs` (`CP1600:BE:16:default`, `CP1600.sla`) is
covered on its word-addressed (`wordsize=2`) 16-bit big-endian `ram` space.

`cp1600.hex` (45 distinct mnemonics at word base `0x1000` / byte base `0x2000`)
covers register, direct, indirect, immediate, shift/rotate, branch, and jump
instructions. The live comparison sweeps 4,096 inputs covering all 1,024 10-bit
opwords four times with seeded extension words, matching **4,141 inputs**
against Ghidra 12.3 DEV.

### National Semiconductor CR16C

The CR16C language in `CR16.ldefs` (`CR16C:LE:16:default`, `CR16C.sla`) is
covered across 16-, 32-, and 48-bit little-endian instructions on its 32-bit
`ram` space.

`cr16c.hex` (45 distinct mnemonics at base `0x401000`) covers integer
arithmetic, shifts, bit operations, loads/stores, push/pop, branches, and
jumps/calls. The live comparison sweeps all 65,536 initial 16-bit halfwords
with seeded extension bytes, matching **65,581 inputs** against Ghidra 12.3 DEV.

### DATA (data-only LE and BE)

Both DATA languages in `data.ldefs` (`DATA:LE:64:default` from `data-le-64.sla`
and `DATA:BE:64:default` from `data-be-64.sla`) are covered. Their sole
constructor requires context `test=1`, which `data.pspec` never sets, so both
Ghidra and Ferrodora reject every input.

`data.hex` (10 sample inputs at base `0x401000`) and a live sweep of 4,096
seeded inputs per byte order match **8,212 inputs** against Ghidra 12.3 DEV
(4,106 each).

### Dalvik (DEX and ODEX across Android releases)

All 13 Dalvik languages in `Dalvik.ldefs` (`default`, `DEX_Base`, `DEX_KitKat`,
`ODEX_KitKat`, `DEX_Lollipop`, `Marshmallow`, `DEX_Nougat`, `DEX_Oreo`,
`DEX_Pie`, `DEX_Android10`, `DEX_Android11`, `DEX_Android12`, and
`DEX_Android13`) are covered across all eight distinct compiled SLA tables.

Eight checked-in `.hex`/`.facts` fixture pairs (45 to 51 instructions per
table at base `0x401000`) exercise base bytecode (moves, 4–64-bit constants,
cpool/newobject operations, switches, branches, field/array accesses, invokes,
and arithmetic) plus release-specific opcodes (`0x73`, `0xe3`–`0xff`). The
live comparison sweeps 3,840 inputs per variant visiting every 1-byte opcode
15 times with seeded operands, matching **50,562 inputs** against Ghidra 12.3
DEV.

### Freescale HCS08 (HC05, HC08, HCS08)

All six HCS08-family languages across `HC05.ldefs`, `HC08.ldefs`, and
`HCS08.ldefs` (`HC05:BE:16:default`, `HC05:BE:16:M68HC05TB`,
`HC08:BE:16:default`, `HC08:BE:16:MC68HC908QY4`, `HCS08:BE:16:default`, and
`HCS08:BE:16:MC9S08GB60`) are covered across all three compiled SLA tables
(`HC05.sla`, `HC08.sla`, and `HCS08.sla`).

`hc05.hex`, `hc08.hex`, and `hcs08.hex` (45 distinct mnemonics each at base
`0x2000`) cover direct/extended/indexed addressing, branches, bit manipulation,
stack operations, `0x9e` SP-indexed prebyte forms (`HC08`/`HCS08`), and `BGND`
(`HCS08`). The live comparison sweeps 2,560 1-byte opcodes per variant plus
2,560 `0x9e`-prefixed opcodes for each `HC08` and `HCS08` variant, matching
**25,870 inputs** against Ghidra 12.3 DEV.

### Freescale HCS12 (HC-12, HCS-12, HCS-12X)

All four HCS12-family languages in `HCS12.ldefs` (`HC-12:BE:16:default`,
`HCS-12:BE:24:default`, `HCS-12X:BE:24:default`, and deprecated
`HCS12:BE:24:default`) are covered across all three compiled SLA tables
(`HC12.sla`, `HCS12.sla`, and `HCS12X.sla`).

`hc12.hex` (at 16-bit base `0x1000`), `hcs12.hex`, and `hcs12x.hex` (at 24-bit
base `0x401000`, 45 distinct mnemonics each) cover direct/extended/indexed
addressing, `0x18`-prefixed page-2 instructions, branches, stack operations,
and paged `segment` address calculations. The live comparison sweeps 2,560
1-byte opcodes and 2,560 `0x18`-prefixed opcodes per variant, matching
**20,660 inputs** against Ghidra 12.3 DEV.

### Qualcomm Hexagon (QDSP6)

`Hexagon:LE:32:default` (`hexagon.sla`) is covered with 96-bit context register
support, named-section `crossbuild` p-code emission, unique-space address
tagging, and the 54 guest/supervisor register renames extracted from
`hexagon.pspec` into `src/analysis/hexagon.aliases`.

`hexagon.hex` (45 instructions) exercises duplex (`PP=00`), mid-packet
(`PP=01`/`10`), and end-of-packet (`PP=11`) forms across instruction classes,
including renamed registers (`GPCYCLEHI`) and `nop` packets. The live
comparison adds a 4,096-input sweep across all 16 iclasses and 4 `PP` parse
modes, matching **4,141 inputs** against Ghidra 12.3 DEV.

### Java Virtual Machine (JVM)

`JVM:BE:32:default` (`JVM.sla`) is covered with its additional address spaces
(`constantPool`, `localVariableArray`, and `parameterSpace`).

`jvm.hex` (45 instructions) covers constants, local variable loads/stores,
array and stack operations, arithmetic, type conversions, comparisons,
branches, returns, invokes, field/object instructions, and `wide`-prefixed
forms. The live comparison sweeps 4,096 1-byte opcodes and all 256 `0xc4`
`wide`-prefixed opcodes, matching **4,397 inputs** against Ghidra 12.3 DEV.

### LoongArch (32-bit and 64-bit)

All four LoongArch languages in `loongarch.ldefs` (`Loongarch:LE:32:ilp32f`,
`Loongarch:LE:32:ilp32d`, `Loongarch:LE:64:lp64f`, and `Loongarch:LE:64:lp64d`)
are covered across their four compiled SLA tables (`loongarch32_f32.sla`,
`loongarch32_f64.sla`, `loongarch64_f32.sla`, and `loongarch64_f64.sla`),
including the `iocsr` address space.

Each variant has a 45-instruction `.hex` fixture plus a 4,096-input sweep over
all 1,024 top-10-bit opcode prefixes, matching **16,564 inputs** against Ghidra
12.3 DEV.

### Renesas M16C (M16C/60 and M16C/80)

Both M16C languages (`M16C/60:LE:16:default` and `M16C/80:LE:16:default`,
24-bit `RAM` address space) are covered across their two compiled SLA tables
(`M16C_60.sla` and `M16C_80.sla`).

`m16c60.hex` and `m16c80.hex` (45 distinct mnemonics each) cover variable-length
little-endian M16C instructions, addressing modes, bit/string/arithmetic ops,
and branches. The live comparison sweeps 4,096 1-byte opcodes per variant,
matching **8,282 inputs** against Ghidra 12.3 DEV.

### Cypress M8C

The M8C language (`M8C:BE:16:default`, 16-bit `CODE` space plus `RAM`, `BANK0`,
and `BANK1` spaces) is covered via `m8c.sla`.

`m8c.hex` (37 distinct mnemonics at base `0x1000`) covers arithmetic, logic,
bit/flag, stack, index, and branch/call instructions. The live comparison
sweeps 2,560 1-byte opcodes, matching **2,597 inputs** against Ghidra 12.3 DEV.

### Motorola 6805, 6809, and Hitachi 6309 (MC6800)

All three MC6800-module languages (`6805:BE:16:default`, `6809:BE:16:default`,
and `H6309:BE:16:default`) are covered across `6805.sla`, `6809.sla`, and
`H6309.sla`.

`6805.hex`, `6809.hex`, and `h6309.hex` (45 distinct mnemonics each at base
`0x1000`) cover direct, extended, indexed, branch, stack, and transfer/exchange
instructions. The live comparison sweeps 2,560 primary opcodes for `6805`, and
2,560 primary plus 2,560 `0x10`-prefixed and 2,560 `0x11`-prefixed opcodes for
both `6809` and `H6309`, matching **18,055 inputs** against Ghidra 12.3 DEV.

### Intel MCS-96

The MCS-96 language (`MCS96:LE:16:default`, 16-bit little-endian `RAM` with
memory-mapped register file) is covered via `MCS96.sla`.

`mcs96.hex` (45 distinct mnemonics at base `0x1000`) covers two- and
three-operand register-file arithmetic, signed `0xFE`-prefixed multiply/divide,
indexed/indirect addressing, bit tests, and branches. The live comparison
sweeps 2,560 primary opcodes plus 2,560 `0xFE`-prefixed opcodes, matching
**5,165 inputs** against Ghidra 12.3 DEV.

### Andes NDS32 (BE and LE)

Both NDS32 languages (`NDS32:BE:32:default` and `NDS32:LE:32:default`, 32-bit
`ram` and `csreg` spaces with big-endian 16- and 32-bit instruction encodings)
are covered across `nds32be.sla` and `nds32le.sla`.

`nds32-be.hex` and `nds32-le.hex` (45 distinct mnemonics each at base
`0x401000`) cover 32-bit and 16-bit compressed ALU, load/store, load/store
multiple, floating-point, system, and branch instructions. The live comparison
sweeps all 128 top-7-bit opcode prefixes (4,096 inputs per variant), matching
**8,282 inputs** against Ghidra 12.3 DEV.

### HP PA-RISC (32-bit BE)

PA-RISC (`pa-risc:BE:32:default`, 32-bit big-endian fixed-width instructions
with 96-bit `contextreg` nullify/branch tracking) is covered via
`pa-risc32be.sla`.

`pa-risc.hex` (45 distinct mnemonics at base `0x401000`) covers ALU, immediate
arithmetic, load/store, floating-point multiply-add, branch/nullify, and
coprocessor instructions. The live comparison sweeps all 64 primary 6-bit
opcodes (4,096 inputs), matching **4,141 inputs** against Ghidra 12.3 DEV.

### SPARC V9 (32-bit and 64-bit BE)

Both SPARC V9 languages (`sparc:BE:32:default` and `sparc:BE:64:default`,
32-bit and 64-bit big-endian instructions with single delay slots) are covered
across `SparcV9_32.sla` and `SparcV9_64.sla`.

`sparc32.hex` and `sparc64.hex` (45 distinct mnemonics each at base `0x401000`,
with `nop` delay slots on control-flow instructions) cover ALU, ASI load/store,
floating-point, trap, call, and conditional/annulled branch instructions. The
live comparison sweeps all 4 `op` × 64 `op2`/`op3` combinations with `nop`
delay slots (4,096 inputs per variant), matching **8,282 inputs** against
Ghidra 12.3 DEV.

### Hitachi/Renesas SuperH (SH-1, SH-2, SH-2A)

All three SuperH languages (`SuperH:BE:32:SH-1`, `SuperH:BE:32:SH-2`, and
`SuperH:BE:32:SH-2A`, 32-bit big-endian 16-bit and SH-2A 32-bit instructions
with delay slots) are covered across `sh-1.sla`, `sh-2.sla`, and `sh-2a.sla`.

`sh-1.hex`, `sh-2.hex`, and `sh-2a.hex` (45 distinct mnemonics each at base
`0x401000`, with `nop` delay slots on delayed branches) cover PC-relative
loads, ALU/multiply, shifts, bit/compare operations, and branches. The live
comparison sweeps all 16 top-4-bit opcodes with `nop` delay slots (4,096
inputs per variant), matching **12,423 inputs** against Ghidra 12.3 DEV.

### Hitachi/Renesas SuperH4 (BE and LE)

Both SuperH4 languages (`SuperH4:BE:32:default` and `SuperH4:LE:32:default`,
32-bit big-endian and little-endian 16-bit instructions with delay slots) are
covered across `SuperH4_be.sla` and `SuperH4_le.sla`.

`superh4-be.hex` and `superh4-le.hex` (45 distinct mnemonics each at base
`0x401000`, with `nop` delay slots on delayed branches) cover PC-relative
loads, ALU, floating-point (`fmov.s`), compare, and branch instructions. The
live comparison sweeps all 16 top-4-bit opcodes with `nop` delay slots (4,096
inputs per variant), matching **8,282 inputs** against Ghidra 12.3 DEV.

### eBPF (BE and LE)

Both eBPF languages (`eBPF:BE:64:default` and `eBPF:LE:64:default`, 64-bit
big-endian and little-endian 8- and 16-byte instructions with `syscall` space)
are covered across `eBPF_be.sla` and `eBPF_le.sla`.

`ebpf-be.hex` and `ebpf-le.hex` (48 distinct mnemonics each at base `0x401000`)
cover ALU64, ALU32, load/store/LDDW, atomic, jump, call, and exit instructions.
The live comparison sweeps all 256 first-byte opcodes (4,096 inputs per
variant), matching **8,288 inputs** against Ghidra 12.3 DEV.

### V850 (default and v850e3v5)

Both V850 languages (`V850:LE:32:default` and `V850:LE:32:v850e3v5`, 32-bit
little-endian 16/32/48/64-bit instructions with `sysreg` space) are covered
across `V850.sla` and `V850e3.sla`.

`v850.hex` and `v850e3v5.hex` (48 distinct mnemonics each at base `0x401000`)
cover ALU, load/store, bit manipulation, branch, system register, and V850E3v5
extended instructions. The live comparison sweeps all 64 primary opcodes (4,096
inputs per variant), matching **8,288 inputs** against Ghidra 12.3 DEV.

### Xtensa (BE and LE)

Both Xtensa languages (`Xtensa:BE:32:default` and `Xtensa:LE:32:default`,
32-bit big-endian and little-endian 16- and 24-bit instructions) are covered
across `xtensa_be.sla` and `xtensa_le.sla`.

`xtensa-be.hex` and `xtensa-le.hex` (48 distinct mnemonics each at base
`0x401000`) cover ALU, narrow 16-bit, load/store, shift, floating-point,
branch, and call instructions. The live comparison sweeps all 256 first-byte
opcodes (4,096 inputs per variant), matching **8,288 inputs** against Ghidra
12.3 DEV.

### Z80 (`z80`, `z8401x`, `z180`, `z182`)

All four Z80-family languages (`z80:LE:16:default`, `z8401x:LE:16:default`,
`z180:LE:16:default`, and `z182:LE:16:default`, 16-bit little-endian variable
1–4-byte instructions with `io` space and Z182 `assume8bitIOSpace=1` context)
are covered across `z80.sla` and `z180.sla`.

`z80.hex`, `z8401x.hex`, `z180.hex`, and `z182.hex` (48 distinct mnemonics each
at base `0x1000`) cover base, `CB`, `DD`, `ED`, `FD`, `DDCB`, and `FDCB`
instructions. The live comparison sweeps all 1,792 single-byte and prefixed
opcodes per variant, matching **7,360 inputs** against Ghidra 12.3 DEV.

### TriCore (`default`, `tc172x`, `tc176x`, `tc29x`)

All four TriCore languages (`tricore:LE:32:default`, `tricore:LE:32:tc172x`,
`tricore:LE:32:tc176x`, and `tricore:LE:32:tc29x`, 32-bit little-endian 16- and
32-bit instructions) are covered across `tricore.sla`.

`tricore.hex`, `tricore-tc172x.hex`, `tricore-tc176x.hex`, and
`tricore-tc29x.hex` (48 distinct mnemonics each at base `0x401000`) cover ALU,
bit-field, multiply-accumulate, load/store, floating-point, loop, and branch
instructions. The live comparison sweeps all 256 primary opcodes (4,096 inputs
per variant), matching **16,576 inputs** against Ghidra 12.3 DEV.

### Toy (all 13 variants)

All 13 Toy languages (`Toy:BE:32:default`, `posStack`, `wordSize2`, `builder`,
`builder.align2`, `Toy:LE:32:default`, `wordSize2`, `builder`, `builder.align2`,
`Toy:BE:64:default`, `harvard`, `harvard_rev`, and `Toy:LE:64:default`) are
covered across all 13 compiled Toy `.sla` tables, including 2-byte word-addressed
memory (`wordSize2`), Harvard `data` spaces (`harvard`, `harvard_rev`), delay
slots (`brds`, `callds`), and builder-variant encodings. Because Ghidra's
release archive omits the test-only `Toy` language directory, copy
`ref/ghidra/Ghidra/Processors/Toy/Module.manifest` and
`ref/ghidra/Ghidra/Processors/Toy/data/languages` into the unpacked Ghidra
distribution before running live comparisons for `toy-*`.

The 13 `.hex` fixtures and 4,096-input opcode sweeps per variant match all
**53,871 inputs** against Ghidra 12.3 DEV.

## Analysis comparisons

The runner enables Ghidra automatic analysis for the cases in `ANALYSIS`.
It compares the root at `0x401000` or, on MSP430 and MSP430X, `0x4000`.
It requires byte-identical output from repeated Ferrodora runs and compares
facts by key, ignoring line order and rejecting duplicate keys. Function
body ranges and basic block endpoints are inclusive. Jump and call references,
local block successors, instruction text and ordered p-code operations must
match exactly. For conditional blocks,
`FlowFacts.java` uses Ghidra's edge types to distinguish the taken target
from fallthrough, independently of iteration order. The exporter records
call references by instruction address and excludes call edges from the
local graph. In `calls.elf`, the first call is inside the entry block and
the second returns to a branch target. The CFG checks cover the caller.
Operand offsets are hexadecimal and sizes are bytes. LOAD and STORE space
identifiers are normalized to zero only after checking that Ghidra selected
default RAM.

### Decompiled C

The runner compares normalized C signatures and complete bodies across
835 analysis cases. Counting repeated builds, targets and aliases gives
1,639 function comparisons. For each
function it runs `decompile` and `analyze --storage` twice. Explicit checks
of default models also require byte-identical output with automatic selection.
The independent `analyze` constant-return checks still run for the
six programs with a single constant result.

#### System V AMD64 storage

The runner pins `x86:LE:64:default` and the `gcc` compiler specification.
`FlowFacts.java` explicitly selects its System V model, `__stdcall`, for every
function before decompilation. These ELF roots are ordinary functions.
Leaving them as `processEntry` would treat arguments as implicit process
inputs. The script supplies no parameter or return types.

The original assembly cases check 197 ABI facts.

- Match the actual Ghidra language, compiler and high-function prototype name
  together against Ferrodora's recovered convention. The name `__stdcall`
  alone does not identify this ABI.
- Compare each parameter in order and each return value using address space,
  hexadecimal byte offset and decimal byte width. Ghidra exports these from
  the decompiled prototype. The fixtures include 32-bit register views,
  pointers, one-byte Boolean results in AL, full RAX results and void.
- Compare RSP, the return-address slot, the stack adjustment on return and the
  six preserved general-purpose registers. Ghidra supplies the model's
  preservation requirements. Ferrodora checks preservation across returns.
- In `sysv.elf`, check RDI, RSI, RDX, RCX, R8, R9 and the slots at entry RSP
  plus 8 and 16 bytes. The C emitter represents exact incoming stack reads
  through the corresponding arguments. The p-code comparison retains both
  loads.

#### System V AMD64 compiler matrix

[sysv.c](fixtures/sysv.c) contains eight freestanding LP64 leaf functions.
They test a 64-bit XOR across six register and two stack arguments, signed
widening, an unsigned comparison returning a Boolean, a 64-bit load, a
32-bit store with and without a pointer result, addition and subtraction.
GCC 16.2.1 and Clang 23.1.4 each build the source at `-O0`, `-O1`, `-O2`,
`-O3` and `-Os`. Each linked ELF has a symbolized and a fully stripped
copy. Some optimization levels produce identical bytes.

The pinned Ghidra 12.3 DEV run matched **6,936 facts in 20 cases**, including
2,160 ABI facts and 160 complete C comparisons. These represent eight
distinct source functions. Both compilers use the System V `gcc` specification
above. The runner supplies the entry addresses for both symbol modes and
compares every function's range, instructions, p-code, blocks, storage and C.
It also checks each contiguous range against the symbol size recorded before
stripping. This measures analysis at known entries. Automatic discovery of
stripped functions is a separate call graph check.

#### x86-32 cdecl compiler matrix

[cdecl.c](fixtures/cdecl.c) contains eight freestanding ILP32 leaf functions.
The same GCC and Clang versions, optimization levels and symbol modes as
AMD64 produce 20 ELF32 builds with `-m32`. The runner selects
`x86:LE:32:default` / `gcc` / `__cdecl` and checks Ferrodora's automatic
ABI selection against explicit `x86-cdecl` at each pinned entry.

The pinned Ghidra 12.3 DEV run matched **7,526 facts in 20 cases**, including
1,840 ABI facts and 160 complete C comparisons. The XOR reads eight 32-bit
stack arguments at entry ESP +4 through +32. The other functions exercise
16-to-32-bit sign extension, an unsigned comparison returning a Boolean in AL,
a 32-bit load, two stores, addition and subtraction.

Both tools recover the pointer return of `store_and_return` at `-O0`, where
a separate load writes EAX after the store. In the optimized builds, EAX
already holds the store address. Both tools infer `void` for that function
and for `write_word`. GCC emits identical instructions for the pair at
`-O2`. These comparisons measure agreement with Ghidra at known entries.
Only the unoptimized cases distinguish the two source return types.

#### Cross-compiled matrices

[The shared C source](fixtures/cross.c) uses pointer-sized words. Each target
has 20 builds and 160 complete C comparisons with the same optimization levels
and symbol modes as AMD64. GCC 12 and Clang 23.1.4 compile freestanding
objects. The target's GNU binutils link them at a fixed address, record
function ranges and strip a second copy. The manifests pin the exact tools,
flags, hashes and ranges. As on x86, the runner supplies the entries and
checks flow, storage, C and deterministic output for every function.

| Target and manifest | Ghidra facts matched | ABI facts included |
| --- | ---: | ---: |
| [AArch64 AAPCS64](fixtures/matrix-aapcs64.json) | 7,606 | 4,280 |
| [ARMv7-A AAPCS](fixtures/matrix-arm.json) | 10,732 | 3,944 |
| [Thumb-2 AAPCS](fixtures/matrix-thumb.json) | 9,778 | 3,944 |
| [RISC-V RV32IM](fixtures/matrix-rv32.json) | 9,116 | 5,384 |
| [RISC-V RV64IM](fixtures/matrix-rv64.json) | 9,132 | 5,384 |
| [Win64](fixtures/matrix-win64.json) | 9,836 | 4,440 |
| [Windows x86-32 cdecl](fixtures/matrix-win32.json) | 8,416 | 2,200 |
| [MIPS O32](fixtures/matrix-o32.json) | 8,822 | 4,600 |
| [MIPS N64](fixtures/matrix-mips64.json) | 8,012 | 3,960 |
| [PowerPC 32-bit](fixtures/matrix-ppc32.json) | 10,818 | 7,624 |
| [PowerPC 64-bit ELFv1](fixtures/matrix-ppc64.json) | 10,596 | 7,624 |

The ten-way XOR on AArch64 reads x0–x7 and two stack arguments at entry
SP and SP + 8. GCC masks the comparison with 0xff at `-O0`. Both tools
recover a Boolean. Optimized stores that leave the address in x0 have
no separate write to the return register. Both tools infer a void result.

The ARM and Thumb builds target ARMv7-A and use the ARM v8 language
with the default AAPCS specification. The XOR spans r0–r3 and six stack
arguments. Stripping removes the mapping symbols. For these all-Thumb
images the runner sets TMode over .text before Ghidra analysis. Ferrodora
uses the ELF entry's low bit. Optimized builds can reduce `extend_signed`
to a bare return when the caller already extended the argument. Both tools
then report a void leaf with no inputs.

The RV32IM and RV64IM builds use ILP32 and LP64 respectively. Debian's
`riscv64-linux-gnu` tools support both widths. The XOR reads a0–a7 and
two stack arguments. As on ARM, a bare return can hide the source-level
extension in optimized builds. RV64 Clang can sign-extend a 32-bit spill
into a0 solely to store the low word, leaving no return value.

The Windows matrices use MinGW-w64 GCC 12 POSIX and Clang, with the
`windows` and `clangwindows` specifications respectively. Install Debian's
`gcc-mingw-w64-i686-posix`, `gcc-mingw-w64-x86-64-posix` and corresponding
binutils to rebuild them. Both PE widths use a fixed image base and no
link timestamp. COFF lacks ELF-style symbol sizes, so the builder measures
each straight-line leaf through its one-byte RET using target objdump.
Win64 uses four register arguments, four home slots and six stack arguments
for the XOR. Windows x86-32 uses ten stack arguments. The latter pins
`__cdecl` explicitly because Windows automatic selection can choose
`__stdcall` for the same body.

Both MIPS targets use little-endian, non-PIC code without ABI calls.
O32 reserves four argument home slots and passes six XOR operands on the
stack. N64 passes eight in registers and two on the stack. At `-O0` both
decompilers trim a bare sign-extending reload of a spilled N64 word to a
32-bit result. The matrices omit frame pointers on MIPS and PowerPC.

The POWER9 builds use big-endian PPC32 and little-endian PPC64. The
64-bit matrix selects ELFv1 to match the pinned compiler specification's
stack arguments at SP + 112 and SP + 120. ELFv2 places them at SP + 96
and SP + 104. For ELFv1, target objdump supplies the code labels and
the builder measures through `blr`, excluding descriptors and traceback
data. The comparison exercises both condition-register moves and
subtract-with-carry sequences.

#### Running the compiler matrices

With the [headless setup](#run-against-ghidra-123-dev) above, use the committed
binaries directly. Both `--matrix` and the full corpus include all 260 builds.

```sh
cargo build --release --offline
python3 tests/parity/run.py --matrix --keep-going --ferrodora target/release/ferrodora
python3 tests/parity/run.py --case matrix-gcc-O0 --case matrix-cdecl-clang-O2-stripped
```

The [AMD64](fixtures/matrix.json) and [x86-32](fixtures/matrix-cdecl.json)
manifests pin compiler and binutils versions, common flags, SHA-256 hashes
of the source and both outputs of each build,
and each function's entry and size in bytes. The build names supply the
compiler and optimization flag. To verify reproducibility on x86-64 Linux
with the pinned tools on PATH, run `python3 tests/parity/compiler_matrix.py`.
Install the corresponding Debian 12 cross GCC and binutils for each target
(e.g. `gcc-12-aarch64-linux-gnu` and `binutils-aarch64-linux-gnu`).
Use `--suite matrix-aapcs64` to rebuild only one target. It rebuilds in a temporary
directory and fails on any difference. Use
`--write` only to regenerate the committed fixtures and manifests together.
Run `python3 -m unittest discover -s tests/parity` for the offline runner,
manifest and normalization tests.

#### Win64 storage

Both cases import the same PE32+ image as `x86:LE:64:default`. The `win64`
case pins `windows` and `win64-clang` pins `clangwindows`. Each selects
`__fastcall` without supplying parameter or return types. The exporter
disables pre-instruction comments so the PE loader's export annotations
stay out of the C bodies.

Each case compares 267 facts, including 190 ABI facts.

- At `0x401000`, the six-argument XOR reads RCX, RDX, R8 and R9, then two
  eight-byte slots at entry RSP plus 40 and 48 bytes. The return address
  occupies bytes 0–7 and the four home slots occupy bytes 8–39. Rust tests
  also check that each home slot is local and that calls invalidate outgoing
  shadow space.
- The other six exports repeat the typed ELF operations with Windows argument
  registers. Check sign extension at `0x401017`, Boolean results in AL at
  `0x40101b` and `0x401024`, a load at `0x40102d`, a void store at `0x401031`
  and a store returning its pointer in RAX at `0x401034`.
- Compare RSP separately and check every other register in the model's
  unaffected list, including RSI, RDI, DF, GS_OFFSET and XMM6 through XMM15.
  The list's RAM range at address zero is outside the register comparison.

Floating-point, variadic and aggregate arguments and returns remain outside
this initial suite for both ABIs.

#### x86-32 cdecl storage

The `cdecl` case imports `cdecl.elf` as `x86:LE:32:default` with the `gcc`
compiler specification and selects `__cdecl` without supplying parameter or
return types. It compares 137 facts, including 76 ABI facts across seven
functions.

- At `0x401000`, the four-argument XOR reads 32-bit stack slots at entry ESP
  plus 4, 8, 12 and 16 bytes, past the four-byte return address at `stack:0:4`,
  with `extrapop=4`, `sp=register:10:4` and preserved `EBX`, `EBP`, `ESI` and
  `EDI`.
- The other six functions check 16-to-32-bit sign extension (`stack:4:2`) at
  `0x401011`, Boolean results in AL (`register:0:1`) at `0x401017` and
  `0x401026`, a 32-bit load at `0x401033`, a void store at `0x40103a` and a
  store returning its 32-bit pointer in EAX at `0x401045`.

#### Windows x86-32 storage

The four PE32 fixtures use `x86:LE:32:default` under both `windows` and
`clangwindows`. Each exports four functions at offsets 0, 32, 48 and 64
from the entry point. The cases compare the return address, ESP, EAX,
six preserved registers and each function's actual stack cleanup.
`stdcall.pe` and `cdecl.pe` pass all arguments on the stack. `fastcall.pe` starts in
ECX and EDX. `thiscall.pe` uses ECX for the receiver, then the stack.
The eight explicit cases pin the convention on both sides.
The comparison checks the convention in the prototype facts
and removes the matching C keyword from the function declaration.
It recognizes a 32-bit dereference of Ghidra's untyped receiver, a member
XOR and a read before a write that returns the original member.

Six more cases append `-auto` to the stdcall, fastcall and thiscall case
IDs for both compiler IDs. These leave Ghidra's analyzed conventions
intact and omit Ferrodora's `--abi`. Each export must recover the expected
model, storage, cleanup and C. The PE32 resolver scores live ECX, EDX
and stack inputs in the order declared in `x86win.cspec`. The gap costs
are 16, 10, 7, 5 and then 3 per missing slot. An unmatched or overlapping
slot costs 20. Cdecl is selectable only by explicit override on PE32.

The `win32-cdecl` and `win32-cdecl-clang` cases each compare 108 facts,
including 53 ABI facts. All four exports use a plain `RET` that pops only
the return address (`extrapop=4`). The caller removes the arguments.
Both Windows specifications preserve DF and FS_OFFSET along with EBX,
EBP, ESI and EDI. The separate `cdecl` case checks the GCC model on ELF.

Rebuild from the fixtures directory with LLVM MC 23.1.4 and LLD 23.1.1.

```sh
i=0
for cc in stdcall fastcall thiscall cdecl; do
  llvm-mc -triple=i686-pc-windows-msvc -defsym=FLAG=$i -filetype=obj win32.s -o /tmp/$cc.obj
  lld-link /machine:x86 /safeseh:no /entry:mix /subsystem:console /nodefaultlib /timestamp:0 \
    /export:mix /export:read_word /export:write_word /export:store_and_return \
    /implib:/tmp/$cc.lib /out:$cc.pe /tmp/$cc.obj
  i=$((i+1))
done
```

#### AArch64 AAPCS64 storage

The `aapcs64` case imports `aapcs64.elf` as `AARCH64:LE:64:v8A` with the
`default` compiler specification and selects `__cdecl` without supplying
parameter or return types. It compares 231 facts, including 187 ABI facts
across seven functions.

- At `0x401000`, the ten-argument XOR reads `x0` through `x7` and two 64-bit
  stack slots at entry `sp` plus 0 and 8 bytes, with `extrapop=0`,
  `sp=register:8:8`, no stack return-address slot, and all 20 preserved
  registers (`x19`–`x30` and `d8`–`d15`).
- The other six functions check 32-to-64-bit sign extension at `0x401030`,
  Boolean results in byte 0 of `x0` (`register:4000:1`) at `0x401038` and
  `0x401044`, a 64-bit load at `0x401050`, a void 32-bit store at `0x401058`
  and a store returning its 64-bit pointer in `x0` at `0x401060`.

#### ARM32 AAPCS storage

The `aapcs` case imports `aapcs.elf` as `ARM:LE:32:v8` with the `default`
compiler specification and selects `__stdcall` without supplying parameter or
return types. It compares 233 facts, including 169 ABI facts across seven
functions.

- At `0x401000`, the six-argument XOR reads `r0` through `r3` and two 32-bit
  stack slots at entry `sp` plus 0 and 4 bytes, with `extrapop=0`,
  `sp=register:54:4`, no stack return-address slot, and all 18 preserved
  registers (`r4`–`r11`, `lr`, `pc` and `d8`–`d15`).
- The other six functions check 16-to-32-bit sign extension (`register:20:2`)
  at `0x401020`, Boolean results in byte 0 of `r0` (`register:20:1`) at
  `0x401028` and `0x401038`, a 32-bit load at `0x401048`, a void 32-bit store
  at `0x401050` and a store returning its 32-bit pointer in `r0` at `0x401058`.

#### RISC-V storage (RV32 and RV64)

The `rv32` and `rv64` cases import `rv32.elf` as `RISCV:LE:32:default`
and `rv64.elf` as `RISCV:LE:64:default` with the `gcc` compiler specification
and select `__stdcall` without supplying parameter or return types. Each case
compares 283 facts, including 236 ABI facts across seven functions.

- On RV32 (`0x401000`), the ten-argument XOR reads `a0`–`a7` and two 32-bit
  stack slots at entry `sp` plus 0 and 4 bytes, with `extrapop=0`,
  `sp=register:2008:4`, `return_address=register:2004:4` (`ra`), and all 26
  preserved registers (`gp`, `tp`, `s0`–`s11` and `fs0`–`fs11`). The other six
  functions check 16-to-32-bit sign extension (`register:2028:2`) at `0x401030`,
  Boolean results in byte 0 of `a0` (`register:2028:1`) at `0x40103c` and
  `0x401044`, a 32-bit load at `0x40104c`, a void 32-bit store at `0x401054`
  and a store returning its 32-bit pointer in `a0` at `0x40105c`.
- On RV64 (`0x401000`), the ten-argument XOR reads `a0`–`a7` and two 64-bit
  stack slots at entry `sp` plus 0 and 8 bytes, with `extrapop=0`,
  `sp=register:2010:8`, `return_address=register:2008:8` (`ra`), and all 26
  preserved registers (`gp`, `tp`, `s0`–`s11` and `fs0`–`fs11`). The other six
  functions check 32-to-64-bit sign extension (`register:2050:4`) at `0x401030`,
  Boolean results in byte 0 of `a0` (`register:2050:1`) at `0x401038` and
  `0x401040`, a 64-bit load at `0x401048`, a void 32-bit store at `0x401050`
  and a store returning its 64-bit pointer in `a0` at `0x401058`.

The ten additional cases `andestar-v5`, `rv32i`, `rv32ic`, `rv32imc`,
`rv32g`, `rv32gc`, `rv64i`, `rv64ic`, `rv64g` and `rv64gc` reuse the ELF
of the corresponding width. The runner selects the exact language with
`-processor` and `--language`. The five soft-float profiles omit fs0–fs11
from the preservation checks, leaving 199 facts per case.

#### MIPS storage (O32 and MIPS64)

The `o32` and `mips64` cases import `o32.elf` as `MIPS:LE:32:default` and
`mips64.elf` as `MIPS:LE:64:default` with the `default` compiler specification
and select `__stdcall` without supplying parameter or return types.

- On MIPS32 O32 (`o32.elf`, 242 facts including 197 ABI facts), the six-argument
  XOR at `0x401000` reads `a0`–`a3` and two 32-bit stack slots at entry `sp`
  plus 16 and 20 bytes (past the 16-byte O32 argument home area), with
  `extrapop=0`, `sp=register:74:4`, `return_address=register:7c:4` (`ra`), and
  all 21 preserved registers (`s0`–`s8`, `gp` and `f20`–`f30`). The other six
  functions check 16-to-32-bit sign extension (`register:10:2`) at `0x401024`,
  Boolean results in byte 0 of `v0` (`register:8:1`) at `0x401034` and
  `0x401040`, a 32-bit load at `0x40104c`, a void 32-bit store at `0x401058`
  and a store returning its 32-bit pointer in `v0` at `0x401064`.
- On MIPS64 N64 (`mips64.elf`, 226 facts including 173 ABI facts), the
  ten-argument XOR at `0x401000` reads `a0`–`a3`/`t0`–`t3` and two 64-bit stack
  slots at entry `sp` plus 0 and 8 bytes, with `extrapop=0`, `sp=register:e8:8`,
  no fixed return-address location, and all 18 preserved registers (`s0`–`s8`,
  `gp` and `f24`–`f31`). The other six functions check 32-to-64-bit sign
  extension (`register:20:4`, plus 1 to prevent `<aggressivetrim signext="true"/>`
  from trimming the bare extension) at `0x401034`, Boolean results in byte 0 of
  `v0` (`register:10:1`) at `0x401044` and `0x401050`, a 64-bit load at
  `0x40105c`, a void 32-bit store at `0x401068` and a store returning its 64-bit
  pointer in `v0` at `0x401074`.

#### PowerPC storage (PPC32 and PPC64)

The `ppc32` and `ppc64` cases import `ppc32.elf` as `PowerPC:LE:32:default`
and `ppc64.elf` as `PowerPC:LE:64:default` with the `default` compiler
specification and select `__stdcall` without supplying parameter or return
types. Each case compares 377 facts, including 334 ABI facts across seven
functions.

- On PowerPC 32-bit (`ppc32.elf`), the ten-argument XOR at `0x401000` reads
  `r3`–`r10` and two 32-bit stack slots at entry `r1` plus 8 and 12 bytes, with
  `extrapop=0`, `sp=register:4:4`, no fixed return-address location, and all 41
  preserved registers (`r2`, `r13`–`r31`, `f14`–`f31` and `cr2`–`cr4`). The
  other six functions check 16-to-32-bit sign extension (`register:c:2`) at
  `0x401030`, Boolean results in byte 0 of `r3` (`register:c:1`) at `0x401038`
  and `0x40104c`, a 32-bit load at `0x401060`, a void 32-bit store at
  `0x401068` and a store returning its 32-bit pointer in `r3` at `0x401070`.
- On PowerPC 64-bit (`ppc64.elf`), the ten-argument XOR at `0x401000` reads
  `r3`–`r10` and two 64-bit stack slots at entry `r1` plus 112 and 120 bytes,
  with `extrapop=0`, `sp=register:8:8`, no fixed return-address location, and
  all 41 preserved registers (`r2`, `r2Save`, `r14`–`r31`, `f14`–`f31` and
  `cr2`–`cr4`). The other six functions check 32-to-64-bit sign extension
  (`register:18:4`) at `0x401030`, Boolean results in byte 0 of `r3`
  (`register:18:1`) at `0x401038` and `0x40104c`, a 64-bit load at `0x401060`,
  a void 32-bit store at `0x401068` and a store returning its 64-bit pointer in
  `r3` at `0x401070`.

#### Big-endian comparisons

The `aapcs-be`, `aapcs64-be`, `o32-be`, `mips64-be`, `ppc32-be` and
`ppc64-be` cases reuse the assembly, function offsets and C checks of their
little-endian counterparts. They select the corresponding `:BE:` language
and compare all 42 functions, including sign extension, Boolean returns,
stack parameters and saved registers. AArch64 retains little-endian
instruction encoding. No register offsets are normalized.

Rebuild from the fixtures directory with LLVM MC 23.1.4 and LLD 23.1.1.

```bash
for row in aapcs:armebv7-none-eabi:mix_six aapcs64:aarch64_be:mix_ten \
           o32:mips:mix_six mips64:mips64:mix_ten \
           ppc32:powerpc:mix_ten ppc64:powerpc64:mix_ten; do
  IFS=: read -r name triple entry <<<"$row"
  llvm-mc -triple=$triple -filetype=obj "$name.s" -o "/tmp/$name-be.o"
  ld.lld --image-base=0x400000 --build-id=none -z max-page-size=4096 \
    -Ttext=0x401000 -e "$entry" "/tmp/$name-be.o" -o "$name-be.elf"
done
```

#### MSP430, SPARC and LoongArch storage

The eight base cases use the default compiler and `__stdcall`. Run
`bash build-abi.sh` in [fixtures](fixtures/) with LLVM MC and llvm-objcopy
23.1.4, LLD 23.1.1 and Python 3 to reproduce the files. The script records
ELF flag selection and the conversion of the relocation-free SPARC32
image from the SPARC V9 linker output.

| Fixtures | Functions | Facts | Checks |
| --- | ---: | ---: | --- |
| `msp-abi.elf` | 4 | 211 | R12–R15, two stack words, saved SR, masked word load and stores, two-byte PC pop |
| `msp430x.elf` | 3 | 71 | Mixed 16- and 32-bit register inputs, ordered stores, MOVA and four-byte RETA |
| `sparc32.elf` | 4 | 162 | o0–o5, stack arguments at 0x5c and 0x60, loads, stores and delay slots |
| `sparc64.elf` | 5 | 195 | Stack arguments at 0x8af and 0x8b7, delay slots and a SAVE/RESTORE register window |
| `la32f.elf`, `la32d.elf`, `la64f.elf`, `la64d.elf` | 7 each | 223 each | a0–a7, two stack slots, ra, preserved integer and floating-point widths, sign extension, predicates and memory |

TI's compiler specifications give a stack shift without an explicit
return-address location. For these RET and RETA functions the exporter
uses that width at entry SP. The MSP430 comparisons keep the word-access
mask, argument order and access width when translating load/store helpers
to C dereferences. Both TI models use 16-bit `int` and 32-bit `long`.
The SPARC64 comparison removes only the two unreachable-block diagnostics
at the SLEIGH register-window guards. It checks the XOR of both original
arguments through the rotated registers. The separate [SPARC inventory](targets/sparc.md)
records the open SPARC32 joined-return case.

#### Shared thiscall aliases

The 33 alias cases select Ghidra's `__thiscall` and Ferrodora's
`--abi thiscall` for two methods in each pinned image. Append `-thiscall`
to the base case ID, including any `-be` suffix. For example,
`ppc64-be-thiscall` uses `ppc64-be.elf` and the same entries as
`ppc64-thiscall`. The first entry is the flow root. Both methods must
export complete C and ABI storage. The base cases still cover the free
functions in these images.

The AArch64 cases inherit `__cdecl`. The other shared aliases inherit
`__stdcall`. The ARM comparisons check PC preservation. Rust tests also
exercise AArch64's hidden result pointer in x8, SPARC window rotation
and the range of saved register slots.

| Image | Entries | Receiver and effects |
| --- | --- | --- |
| `typed.elf` (System V AMD64) | 0x401016, 0x40101a | RDI, 64-bit read and 32-bit write |
| `aapcs.elf`, `aapcs-be.elf` | 0x401048, 0x401050 | r0, 32-bit read and write |
| `aapcs64.elf`, `aapcs64-be.elf` | 0x401050, 0x401058 | x0, 64-bit read and 32-bit write |
| `o32.elf`, `o32-be.elf` | 0x40104c, 0x401058 | a0, 32-bit read and write |
| `mips64.elf`, `mips64-be.elf` | 0x40105c, 0x401068 | a0, 64-bit read and 32-bit write |
| `ppc32.elf`, `ppc64.elf` and their `-be` builds | 0x401060, 0x401068 | r3, native-width read and 32-bit write |
| `sparc32.elf`, `sparc64.elf` | 0x401028, 0x401030 | o0, native-width read and 32-bit write in delay slots |
| `msp-abi.elf` | 0x4014, 0x4018 | R12, masked 16-bit read and write |
| `msp430x.elf` | 0x4000, 0x400e | 32-bit R12, masked 16-bit write and two ordered writes |
| `rv32.elf` | 0x40104c, 0x401054 | a0, 32-bit read and write |
| `rv64.elf`, all four LoongArch images | 0x401048, 0x401050 | a0, native-width read and 32-bit write |

#### C normalization

`decompiler.py` compares tokens after normalizing whitespace, decimal and
hexadecimal integers, type spellings, function names by address and argument
names by position. Ghidra's `undefined2`, `undefined4` and `undefined8` match
raw unsigned storage of the same width. The remaining tolerances are
fixture-specific.

- Ghidra's `long` and `ulong` occupy 64 bits on System V AMD64, AArch64,
  RV64, MIPS64, PPC64 and LoongArch64. They occupy 32 bits on all other
  tested models, including SPARC64. The XOR checks use the exact width
  and arity in `XOR_ROOTS` and accept only the matching unsigned cast chain
  with every operand and operator in order.
- On symbolized GCC Win32 builds only, ignore a leading COFF name comment
  when its identifier exactly matches the following `__cdecl` function.
  Windows long is 32 bits in both modes. Win64 pointer-sized words are 64 bits.
- For symbolized RV32 and RV64 compiler fixtures only, remove one leading
  `gp = &__global_pointer_;` initialization. Ghidra inserts it for the
  linker symbol `__global_pointer$`. None of the leaf instructions uses gp.
  Keep all other assignments and the full bodies on stripped inputs.
- For the compiler matrix, apply the typed load, store and sign-extension
  rules and allow parentheses around the exact unsigned comparison. Flatten
  nested XORs of eight or ten unsigned words in their emitted order. For addition
  and subtraction, require two signed words and a signed word result.
  Compare explicit unsigned casts as wrapping machine arithmetic. In both
  rules the left operand widens to 64 bits and each result is cast back to
  the target word width. Preserve the
  operator and operand order. Both decompilers infer signed arithmetic
  even though the sources declare unsigned words. The comparison checks
  recovered types against Ghidra.
- For the shared aliases, strip the matching `__thiscall` keyword after
  checking the model separately. A cast of a `void *` receiver to a typed
  pointer matches a typed parameter only for the exact single load or store
  of that width. On MSP430, compare the pointer converted to its native
  unsigned width before masking. Keep the address mask, access size,
  argument positions and store order.
- In `diamond`, the single unused 32-bit argument can disappear with the
  redundant branch. When Ghidra drops it, the exporter queries the compiler
  model separately for its storage. The `unused_param:0` fact checks the
  retained Ferrodora input against that location.
- In `loop`, the counter can be signed or unsigned. The check equates a
  decrement followed by a zero test with a test of the old counter against
  one and a decrement on the back edge. The latter must save and reuse the
  same condition. The comparison retains the step, exit value and return.
- In `calls`, the 32-bit temporary is tested only for zero. Its signedness
  and name can differ, and a negated equality can spell inequality. Both
  call targets, order, conditional execution and return must agree.
- In both switches, the selector, ordered labels, grouped cases, default
  and all returned values must agree.
- In `typed` and the six typed Win64 exports, recognize casts for a sign
  extension or widened predicate and the equivalent direct C expressions.
  Match a single `load64` through a temporary and a `store32` to
  dereferences of matching pointer widths.

Run `python3 tests/parity/test_decompiler.py` for offline tests that change
these expressions, effects and signatures and check that mismatches survive
normalization. To run only the C comparisons and their associated analysis
checks with the headless setup above, use

```sh
python3 - <<'PY'
import subprocess, sys
sys.path.insert(0, 'tests/parity')
import run
args = [flag for case in run.ANALYSIS for flag in ('--case', case)]
subprocess.run([sys.executable, 'tests/parity/run.py', '--keep-going', *args], check=True)
PY
```

### Jump tables and call graphs

For `switch.elf` and `relative.elf`, `FlowFacts.java` records the decompiler's
jump table base, entry width, count, case labels and destinations. The
unlabeled default must agree with the guard's other edge. The exporter
walks backward from the dispatch through blocks with one predecessor.
The fixtures place the guard at different addresses. The basic block
model independently supplies the sorted set of distinct switch successors.
Both switches have four slots and three destinations. These checks
run alongside the local CFG, p-code and reconstructed C comparisons.

The `calls-graph`, `recursive` and `indirect` cases run `callgraph` twice
using the ELF entry point. After automatic analysis, `CallGraphFacts.java` enumerates
Ghidra's function table and the call references in each body. These fixtures
contain only functions reachable from `0x401000`. The root, complete set of
function entries, inclusive body ranges and every caller, site and target
must match exactly. Stripping `recursive.elf` removes function symbols so
that case exercises discovery through calls alone.

The register jump over a padding byte in `tests/indirect.rs` is a separate
Rust regression. In an ELF experiment with this sequence after the indirect
call, Ghidra ended the caller at the jump. Ferrodora followed the constant
LEA destination into the final MOV and RET. The `indirect` parity case
isolates the call and does not claim parity for this jump.

Run these commands in `fixtures/` and review hashes before changing the pins.
The PE build used Clang 23.1.4 and GNU ld 2.47 with the `i386pep` emulation.
The ELF builds use GNU binutils.

```sh
clang --target=x86_64-pc-windows-msvc -c win64.s -o /tmp/ferrowin64.obj
ld -mi386pep --no-insert-timestamp --image-base 0x400000 --subsystem console \
    --export-all-symbols -s -e mix_six -o win64.pe /tmp/ferrowin64.obj
as --32 -o /tmp/ferrocdecl.o cdecl.s
ld -melf_i386 --build-id=none -Ttext=0x401000 -e mix_four -o cdecl.elf /tmp/ferrocdecl.o
as --64 -o /tmp/ferrosysv.o sysv.s
ld --build-id=none -e mix_eight -o sysv.elf /tmp/ferrosysv.o
as --64 -o /tmp/ferrotyped.o typed.s
ld --build-id=none -e extend_signed -o typed.elf /tmp/ferrotyped.o
as --64 -o /tmp/ferroflow.o flow.s
ld --build-id=none -e answer -o flow.elf /tmp/ferroflow.o
as --64 -o /tmp/ferrowidth.o width.s
ld --build-id=none -e narrow -o width.elf /tmp/ferrowidth.o
as --64 -o /tmp/ferrodiamond.o diamond.s
ld --build-id=none -e diamond -o diamond.elf /tmp/ferrodiamond.o
as --64 -o /tmp/ferroloop.o loop.s
ld --build-id=none -e countdown -o loop.elf /tmp/ferroloop.o
as --64 -o /tmp/ferroarithmetic.o arithmetic.s
ld --build-id=none -e root -o arithmetic.elf /tmp/ferroarithmetic.o
as --64 -o /tmp/ferrocalls.o calls.s
ld --build-id=none -e caller -o calls.elf /tmp/ferrocalls.o
as --64 -o /tmp/ferroswitch.o switch.s
ld --build-id=none -e root -o switch.elf /tmp/ferroswitch.o
as --64 -o /tmp/ferrorelative.o relative.s
ld --build-id=none -e root -o relative.elf /tmp/ferrorelative.o
as --64 -o /tmp/ferroindirect.o indirect.s
ld --build-id=none -e root -o indirect.elf /tmp/ferroindirect.o
as --64 -o /tmp/ferrorecursive.o recursive.s
ld --build-id=none -s -e root -o recursive.elf /tmp/ferrorecursive.o
```

`python3 tests/parity/inventory.py` enumerates every `Module.manifest` and
language ID under the mirror, including build templates. It lists the scoped
tests associated with each item. A listed comparison establishes only the
specific facts described above.

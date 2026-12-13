"""Report scoped parity checks and uncovered modules/languages in the mirror."""
import argparse
from pathlib import Path
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2] / 'ref' / 'ghidra'
# Only name comparisons actually exercised by run.py or lifting.py. Loading a binary for a
# processor does not imply that its instructions have been lifted.
CHECKS = {
    'Ghidra/Features/Base': 'ExportFacts.java (loaders), FlowFacts.java (function analysis)',
    'Ghidra/Framework/SoftwareModeling': 'ExportFacts.java (memory), LiftFacts.java (p-code)',
    'Ghidra/Features/Decompiler': 'FlowFacts.java (constant returns)',
    'Ghidra/Processors/Atmel': 'avr.o (ELF code and data placement), LiftFacts.java (all 5 variants)',
    'Ghidra/Processors/PIC': 'pic30.o (ELF placement and RAM padding), LiftFacts.java (all 13 variants)',
    'Ghidra/Processors/6502': 'LiftFacts.java (both variants)',
    'Ghidra/Processors/68000': 'LiftFacts.java (all 5 variants)',
    'Ghidra/Processors/8048': 'LiftFacts.java (default)',
    'Ghidra/Processors/8051': 'LiftFacts.java (all 5 variants)',
    'Ghidra/Processors/8085': 'LiftFacts.java (default)',
    'Ghidra/Processors/BPF': 'LiftFacts.java (default)',
    'Ghidra/Processors/TI_MSP430': 'msp430.o (ELF image base and placement), LiftFacts.java (all 2 variants)',
    'Ghidra/Processors/MIPS': 'LiftFacts.java (all 22 variants)',
    'Ghidra/Processors/RISCV': 'LiftFacts.java (all 12 variants)',
    'Ghidra/Processors/PowerPC': 'ppc.o (ELF placement), LiftFacts.java (all 23 variants)',
    'Ghidra/Processors/ARM': 'LiftFacts.java (all 22 variants)',
    'Ghidra/Processors/AARCH64': 'LiftFacts.java (all 5 variants)',
    'Ghidra/Processors/x86': 'LiftFacts.java (all 6 modes), FlowFacts.java (analysis)',
}
LIFTING = {
    'MIPS:BE:32:default': 'mips32-be.hex, lifting.py',
    'MIPS:LE:32:default': 'mips32-le.hex, lifting.py',
    'MIPS:BE:32:16e': 'mips32-be-16e.hex, lifting.py',
    'MIPS:LE:32:16e': 'mips32-le-16e.hex, lifting.py',
    'MIPS:BE:32:R6': 'mips32-be-r6.hex, lifting.py',
    'MIPS:LE:32:R6': 'mips32-le-r6.hex, lifting.py',
    'MIPS:BE:32:micro': 'mips32-be-micro.hex, lifting.py',
    'MIPS:LE:32:micro': 'mips32-le-micro.hex, lifting.py',
    'MIPS:BE:64:default': 'mips64-be.hex, lifting.py',
    'MIPS:LE:64:default': 'mips64-le.hex, lifting.py',
    'MIPS:BE:64:16e': 'mips64-be-16e.hex, lifting.py',
    'MIPS:LE:64:16e': 'mips64-le-16e.hex, lifting.py',
    'MIPS:BE:64:micro': 'mips64-be-micro.hex, lifting.py',
    'MIPS:LE:64:micro': 'mips64-le-micro.hex, lifting.py',
    'MIPS:BE:64:R6': 'mips64-be-r6.hex, lifting.py',
    'MIPS:LE:64:R6': 'mips64-le-r6.hex, lifting.py',
    'MIPS:BE:64:64-32addr': 'mips64-be-32addr.hex, lifting.py',
    'MIPS:LE:64:64-32addr': 'mips64-le-32addr.hex, lifting.py',
    'MIPS:BE:64:micro64-32addr': 'mips64-be-micro-32addr.hex, lifting.py',
    'MIPS:LE:64:micro64-32addr': 'mips64-le-micro-32addr.hex, lifting.py',
    'MIPS:BE:64:64-32R6addr': 'mips64-be-r6-32addr.hex, lifting.py',
    'MIPS:LE:64:64-32R6addr': 'mips64-le-r6-32addr.hex, lifting.py',
    'RISCV:LE:32:default': 'riscv32.hex, lifting.py',
    'RISCV:LE:32:AndeStar_v5': 'riscv32-andestar-v5.hex, lifting.py',
    'RISCV:LE:32:RV32I': 'riscv32-i.hex, lifting.py',
    'RISCV:LE:32:RV32IC': 'riscv32-ic.hex, lifting.py',
    'RISCV:LE:32:RV32IMC': 'riscv32-imc.hex, lifting.py',
    'RISCV:LE:32:RV32G': 'riscv32-g.hex, lifting.py',
    'RISCV:LE:32:RV32GC': 'riscv32-gc.hex, lifting.py',
    'RISCV:LE:64:default': 'riscv64.hex, lifting.py',
    'RISCV:LE:64:RV64I': 'riscv64-i.hex, lifting.py',
    'RISCV:LE:64:RV64IC': 'riscv64-ic.hex, lifting.py',
    'RISCV:LE:64:RV64G': 'riscv64-g.hex, lifting.py',
    'RISCV:LE:64:RV64GC': 'riscv64-gc.hex, lifting.py',
    'ARM:LE:32:v8': 'arm32.hex, lifting.py',
    'ARM:LE:32:v8T': 'thumb.hex, lifting.py',
    'ARM:BE:32:v8': 'arm-v8-be.hex, lifting.py',
    'ARM:BE:32:v8T': 'arm-v8t-be.hex, lifting.py',
    'ARM:LEBE:32:v8LEInstruction': 'arm-v8-lebe.hex, lifting.py',
    'ARM:LE:32:v8-m': 'arm-v8m-le.hex, lifting.py',
    'ARM:BE:32:v8-m': 'arm-v8m-be.hex, lifting.py',
    'ARM:LE:32:v7': 'arm-v7-le.hex, lifting.py',
    'ARM:BE:32:v7': 'arm-v7-be.hex, lifting.py',
    'ARM:LEBE:32:v7LEInstruction': 'arm-v7-lebe.hex, lifting.py',
    'ARM:LE:32:Cortex': 'arm-cortex-le.hex, lifting.py',
    'ARM:BE:32:Cortex': 'arm-cortex-be.hex, lifting.py',
    'ARM:LE:32:v6': 'arm-v6-le.hex, lifting.py',
    'ARM:BE:32:v6': 'arm-v6-be.hex, lifting.py',
    'ARM:LE:32:v5t': 'arm-v5t-le.hex, lifting.py',
    'ARM:BE:32:v5t': 'arm-v5t-be.hex, lifting.py',
    'ARM:LE:32:v5': 'arm-v5-le.hex, lifting.py',
    'ARM:BE:32:v5': 'arm-v5-be.hex, lifting.py',
    'ARM:LE:32:v4t': 'arm-v4t-le.hex, lifting.py',
    'ARM:BE:32:v4t': 'arm-v4t-be.hex, lifting.py',
    'ARM:LE:32:v4': 'arm-v4-le.hex, lifting.py',
    'ARM:BE:32:v4': 'arm-v4-be.hex, lifting.py',
    'x86:LE:64:default': 'lift.hex, lifting.py, flow.elf, width.elf',
    'x86:LE:64:compat32': 'x86-64-compat32.hex, lifting.py',
    'x86:LE:32:default': 'x86-32.hex, lifting.py',
    'x86:LE:32:System Management Mode': 'x86-32-smm.hex, lifting.py',
    'x86:LE:16:Protected Mode': 'x86-16-protected.hex, lifting.py',
    'x86:LE:16:Real Mode': 'x86-16-real.hex, lifting.py',
    'AARCH64:LE:64:v8A': 'aarch64.hex, lifting.py',
    'AARCH64:BE:64:v8A': 'aarch64-be.hex, lifting.py',
    'AARCH64:LE:32:ilp32': 'aarch64-le-ilp32.hex, lifting.py',
    'AARCH64:BE:32:ilp32': 'aarch64-be-ilp32.hex, lifting.py',
    'AARCH64:LE:64:AppleSilicon': 'aarch64-apple.hex, lifting.py',
    'PowerPC:BE:32:default': 'powerpc32.hex, lifting.py',
    'PowerPC:LE:32:default': 'powerpc32-le.hex, lifting.py',
    'PowerPC:BE:32:4xx': 'powerpc32-be-4xx.hex, lifting.py',
    'PowerPC:LE:32:4xx': 'powerpc32-le-4xx.hex, lifting.py',
    'PowerPC:BE:32:MPC8270': 'powerpc32-be-mpc8270.hex, lifting.py',
    'PowerPC:BE:32:QUICC': 'powerpc32-be-quicc.hex, lifting.py',
    'PowerPC:LE:32:QUICC': 'powerpc32-le-quicc.hex, lifting.py',
    'PowerPC:BE:32:e500': 'powerpc32-be-e500.hex, lifting.py',
    'PowerPC:LE:32:e500': 'powerpc32-le-e500.hex, lifting.py',
    'PowerPC:BE:32:e500mc': 'powerpc32-be-e500mc.hex, lifting.py',
    'PowerPC:LE:32:e500mc': 'powerpc32-le-e500mc.hex, lifting.py',
    'PowerPC:BE:64:default': 'powerpc64.hex, lifting.py',
    'PowerPC:LE:64:default': 'powerpc64-le.hex, lifting.py',
    'PowerPC:BE:64:64-32addr': 'powerpc64-be-32addr.hex, lifting.py',
    'PowerPC:LE:64:64-32addr': 'powerpc64-le-32addr.hex, lifting.py',
    'PowerPC:BE:64:A2-32addr': 'powerpc64-be-a2-32addr.hex, lifting.py',
    'PowerPC:LE:64:A2-32addr': 'powerpc64-le-a2-32addr.hex, lifting.py',
    'PowerPC:BE:64:A2ALT': 'powerpc64-be-a2alt.hex, lifting.py',
    'PowerPC:LE:64:A2ALT': 'powerpc64-le-a2alt.hex, lifting.py',
    'PowerPC:BE:64:A2ALT-32addr': 'powerpc64-be-a2alt-32addr.hex, lifting.py',
    'PowerPC:LE:64:A2ALT-32addr': 'powerpc64-le-a2alt-32addr.hex, lifting.py',
    'PowerPC:BE:64:VLE-32addr': 'powerpc64-be-vle-32addr.hex, lifting.py',
    'PowerPC:BE:64:VLEALT-32addr': 'powerpc64-be-vlealt-32addr.hex, lifting.py',
    'TI_MSP430:LE:16:default': 'ti-msp430.hex, lifting.py',
    'TI_MSP430X:LE:32:default': 'ti-msp430x.hex, lifting.py',
    'avr32:BE:32:default': 'avr32.hex, lifting.py',
    'avr8:LE:16:default': 'avr8.hex, lifting.py',
    'avr8:LE:16:extended': 'avr8-extended.hex, lifting.py',
    'avr8:LE:16:atmega256': 'avr8-atmega256.hex, lifting.py',
    'avr8:LE:24:xmega': 'avr8-xmega.hex, lifting.py',
    'PIC-12:LE:16:PIC-12C5xx': 'pic12c5xx.hex, lifting.py',
    'PIC-16:LE:16:PIC-16': 'pic16.hex, lifting.py',
    'PIC-16:LE:16:PIC-16C5x': 'pic16c5x.hex, lifting.py',
    'PIC-16:LE:16:PIC-16F': 'pic16f.hex, lifting.py',
    'PIC-17:LE:16:PIC-17C7xx': 'pic17c7xx.hex, lifting.py',
    'PIC-18:LE:24:PIC-18': 'pic18.hex, lifting.py',
    'PIC-24E:LE:24:default': 'pic24e.hex, lifting.py',
    'PIC-24F:LE:24:default': 'pic24f.hex, lifting.py',
    'PIC-24H:LE:24:default': 'pic24h.hex, lifting.py',
    'dsPIC30F:LE:24:default': 'dspic30f.hex, lifting.py',
    'dsPIC33F:LE:24:default': 'dspic33f.hex, lifting.py',
    'dsPIC33E:LE:24:default': 'dspic33e.hex, lifting.py',
    'dsPIC33C:LE:24:default': 'dspic33c.hex, lifting.py',
    '6502:LE:16:default': '6502.hex, lifting.py',
    '65C02:LE:16:default': '65c02.hex, lifting.py',
    '68000:BE:32:default': '68000.hex, lifting.py',
    '68000:BE:32:MC68030': '68030.hex, lifting.py',
    '68000:BE:32:MC68020': '68020.hex, lifting.py',
    '68000:BE:32:Coldfire': 'coldfire.hex, lifting.py',
    '68000:BE:32:CPU32': 'cpu32.hex, lifting.py',
    '8048:LE:16:default': '8048.hex, lifting.py',
    '8051:BE:16:default': '8051.hex, lifting.py',
    '80251:BE:24:default': '80251.hex, lifting.py',
    '80390:BE:24:default': '80390.hex, lifting.py',
    '8051:BE:24:mx51': 'mx51.hex, lifting.py',
    '8051:BE:24:cip-51': 'cip51.hex, lifting.py',
    '8085:LE:16:default': '8085.hex, lifting.py',
    'BPF:LE:32:default': 'bpf.hex, lifting.py',
}


def inventory(root):
    modules = {str(p.parent.relative_to(root)) for p in root.rglob('Module.manifest')}
    languages = set()
    for path in root.rglob('*.ldefs'):
        if path.stat().st_size:  # Emulation has an empty mock.ldefs test resource.
            for language in ET.parse(path).findall('language'):
                languages.add(language.attrib['id'])
    if not CHECKS.keys() <= modules or not LIFTING.keys() <= languages:
        raise ValueError('Missing mirror or stale parity inventory')
    return modules, languages


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mirror', type=Path, default=ROOT)
    args = parser.parse_args()
    modules, languages = inventory(args.mirror)
    for kind, items, checks in [('module', modules, CHECKS), ('language', languages, LIFTING)]:
        print(f'{len(checks)} of {len(items)} {kind}s have scoped comparisons')
        for name in sorted(items):
            print(name, checks.get(name, 'open'), sep='\t')

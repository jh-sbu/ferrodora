#!/usr/bin/env bash
# Run in this directory with LLVM 23 and LLD 23 on PATH.
set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
assemble() {
    llvm-mc -filetype=obj -triple="$1" -defsym=WIDE="$2" "$3.s" -o "$work/input.o"
    ld.lld --image-base="$4" -z max-page-size=4096 -Ttext="$5" -e "$6" "$work/input.o" -o "$7.elf"
}
# ELF flags select the Ghidra processor language. LLD does not preserve
# MSP430X flags and LLVM MC defaults to one floating-point ABI per width.
flags() {
    python3 - "$1.elf" "$2" <<'PY'
import sys
with open(sys.argv[1], 'r+b') as elf:
    elf.seek(36 if elf.read(5)[4] == 1 else 48)
    elf.write(int(sys.argv[2], 0).to_bytes(4, 'little'))
PY
}
assemble msp430 0 msp-abi 0x3000 0x4000 mix_six msp-abi
assemble msp430 0 msp430x 0x3000 0x4000 write_word msp430x
flags msp430x 0x2d
# LLD only links SPARC V9 ELF64. Convert the relocation-free 32-bit subset.
assemble sparcv9 0 sparc 0x400000 0x401000 mix_eight "$work/sparc"
llvm-objcopy -O elf32-sparc "$work/sparc.elf" sparc32.elf
assemble sparcv9 1 sparc 0x400000 0x401000 mix_eight sparc64
for width in 32 64; do
    assemble "loongarch$width" "$((width == 64))" loongarch 0x400000 0x401000 mix_ten "la${width}d"
    cp "la${width}d.elf" "la${width}f.elf"
    flags "la${width}d" 0x43
    flags "la${width}f" 0x42
done

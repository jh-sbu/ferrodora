"""Rebuild the pinned compiler fixtures in isolation."""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import NamedTuple

FIXTURES = Path(__file__).resolve().parent / 'fixtures'
COMPILERS = ('gcc', 'clang')
LEVELS = ('O0', 'O1', 'O2', 'O3', 'Os')


class Suite(NamedTuple):
    prefix: str
    source: str
    mode: str
    functions: tuple
    triple: str = ''
    options: tuple = ()
    linker_options: tuple = ()

    @property
    def pe(self):
        return self.triple.endswith('-mingw32')

    @property
    def extension(self):
        return '.pe' if self.pe else '.elf'

    @property
    def manifest(self):
        return FIXTURES / (self.prefix + '.json')


AMD64 = Suite('matrix', 'sysv.c', '-m64',
              ('mix_eight', 'extend_signed', 'is_below', 'read_quad', 'write_word',
               'store_and_return', 'add_words', 'difference'))
I386 = Suite('matrix-cdecl', 'cdecl.c', '-m32',
             ('mix_eight', 'extend_signed', 'is_below', 'read_word', 'write_word',
              'store_and_return', 'add_words', 'difference'))
CROSS_FUNCTIONS = ('mix_ten', 'extend_signed', 'is_below', 'read_word', 'write_word',
                   'store_and_return', 'add_words', 'difference')


def cross(name, triple, options=(), linker_options=()):
    return Suite('matrix-' + name, 'cross.c', '', CROSS_FUNCTIONS, triple, options, linker_options)


AAPCS64 = cross('aapcs64', 'aarch64-linux-gnu')
ARM_FLAGS = ('-march=armv7-a', '-mfpu=vfpv3-d16')
ARM = cross('arm', 'arm-linux-gnueabihf', (*ARM_FLAGS, '-marm'))
THUMB = cross('thumb', 'arm-linux-gnueabihf', (*ARM_FLAGS, '-mthumb'))
RV32 = cross('rv32', 'riscv64-linux-gnu', ('-march=rv32im', '-mabi=ilp32'), ('-m', 'elf32lriscv'))
RV64 = cross('rv64', 'riscv64-linux-gnu', ('-march=rv64im', '-mabi=lp64'))
WIN32 = cross('win32', 'i686-w64-mingw32')
WIN64 = cross('win64', 'x86_64-w64-mingw32')
MIPS_FLAGS = ('-mno-abicalls', '-fno-pic', '-fomit-frame-pointer')
O32 = cross('o32', 'mipsel-linux-gnu', MIPS_FLAGS)
MIPS64 = cross('mips64', 'mips64el-linux-gnuabi64', MIPS_FLAGS)
PPC_FLAGS = ('-mcpu=power9', '-fomit-frame-pointer')
PPC32 = cross('ppc32', 'powerpc-linux-gnu', PPC_FLAGS)
PPC64 = cross('ppc64', 'powerpc64le-linux-gnu', (*PPC_FLAGS, '-mabi=elfv1'))
ARITH_FUNCTIONS = (
    'sdiv_word', 'srem_word', 'udiv_word', 'urem_word',
    'div_const_s', 'div_const_u',
    'sar_var', 'shl_var', 'shr_var', 'sar_const',
    'mul_neg_not', 'bit_ops',
    'widen_i8', 'widen_u16', 'narrow_sext_i16',
    'scmp_le', 'scmp_gt', 'ucmp_le',
)
ARITH64 = Suite('matrix-arith', 'arith.c', '-m64', ARITH_FUNCTIONS)
ARITH32 = Suite('matrix-arith32', 'arith.c', '-m32', ARITH_FUNCTIONS)
CONTROL_FUNCTIONS = (
    'classify_nested', 'clamp_cmov', 'short_circuit',
    'sum_while', 'loop_break_continue', 'do_while_bits', 'nested_loops',
    'switch_dense', 'switch_offset', 'irreducible_loop',
)
CONTROL64 = Suite('matrix-control', 'control.c', '-m64', CONTROL_FUNCTIONS)
CONTROL32 = Suite('matrix-control32', 'control.c', '-m32', CONTROL_FUNCTIONS)
MEMORY_FUNCTIONS = (
    'ptr_arith_index', 'array_accumulate', 'alias_update',
    'struct_nested_rw', 'struct_array_stride', 'union_overlap',
    'bitfield_read', 'bitfield_update', 'local_array_stack', 'byte_copy_alias',
)
MEMORY64 = Suite('matrix-memory', 'memory.c', '-m64', MEMORY_FUNCTIONS)
MEMORY32 = Suite('matrix-memory32', 'memory.c', '-m32', MEMORY_FUNCTIONS)
FEATURE_SUITES = (ARITH64, ARITH32, CONTROL64, CONTROL32, MEMORY64, MEMORY32)
SUITES = (AMD64, I386, AAPCS64, ARM, THUMB, RV32, RV64, WIN32, WIN64, O32, MIPS64, PPC32, PPC64,
          *FEATURE_SUITES)

COMMON_NATIVE_FLAGS = ['-ffreestanding', '-fno-pie', '-no-pie', '-fno-stack-protector',
                       '-fno-asynchronous-unwind-tables', '-fcf-protection=none', '-nostdlib',
                       '-fuse-ld=bfd']
FLAGS = [*COMMON_NATIVE_FLAGS, '-Wl,--build-id=none,-e,mix_eight,-Ttext=0x401000']


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def leaf_entries(disassembly, suite):
    # COFF lacks ELF symbol sizes. PPC64 ELFv1 symbols describe function
    # descriptors and include traceback data in their sizes. Measure these
    # straight-line leaves through the final return before padding or data.
    functions = suite.functions
    prefix = r'\.' if suite == PPC64 else '_?'
    ret = r'20 00 80 4e\s+blr' if suite == PPC64 else r'c3\s+ret'
    width = 4 if suite == PPC64 else 1
    entries = {}
    symbol = None
    for line in disassembly.splitlines():
        label = re.fullmatch(rf'([0-9a-f]+) <{prefix}(\w+)>:', line)
        if label:
            if symbol:
                raise ValueError('missing return for ' + symbol)
            name = label[2]
            if name in functions:
                start = int(label[1], 16)
                symbol = name
        end = re.fullmatch(rf'\s*([0-9a-f]+):\s+{ret}\s*', line)
        if symbol and end:
            entries[symbol] = [hex(start), int(end[1], 16) + width - start]
            symbol = None
    if symbol:
        raise ValueError('missing return for ' + symbol)
    return entries


def build(directory, suite):
    prefix = suite.triple + '-' if suite.triple else ''
    gcc = prefix + 'gcc-12' if prefix else 'gcc'
    ld, nm, strip = (prefix + tool for tool in ('ld.bfd', 'nm', 'strip'))
    if suite.pe:
        gcc = prefix + 'gcc-posix'
    if prefix:
        common = ['-std=c11', '-ffreestanding', '-fno-pie', '-fno-stack-protector',
                  '-fno-asynchronous-unwind-tables', *suite.options, '-c']
        flags = {'gcc': common, 'clang': ['--target=' + suite.triple, *common],
                 'ld': ['--build-id=none', '-e', 'mix_ten', '-Ttext=0x401000', *suite.linker_options]}
        if suite.pe:
            flags['ld'] = ['--no-insert-timestamp', '--image-base=0x400000',
                           '-e', '_mix_ten' if suite == WIN32 else 'mix_ten']
    else:
        entry = suite.functions[0]
        flags = ['-std=c11', suite.mode, *COMMON_NATIVE_FLAGS,
                 f'-Wl,--build-id=none,-e,{entry},-Ttext=0x401000']

    def run(*args):
        return subprocess.check_output(args, cwd=directory, text=True,
                                       env={**os.environ, 'LC_ALL': 'C', 'SOURCE_DATE_EPOCH': '0'})

    shutil.copyfile(FIXTURES / suite.source, directory / suite.source)
    versions = {tool: run(tool, '--version').splitlines()[0]
                for tool in (gcc, 'clang', ld, nm, strip)}
    if suite.pe or suite == PPC64:
        objdump = prefix + 'objdump'
        versions[objdump] = run(objdump, '--version').splitlines()[0]
    builds = {}
    for compiler in COMPILERS:
        for level in LEVELS:
            name = f'{suite.prefix}-{compiler}-{level}'
            binary = name + suite.extension
            stripped = name + '-stripped' + suite.extension
            if prefix:
                cc = gcc if compiler == 'gcc' else compiler
                run(cc, '-' + level, *flags[compiler], suite.source, '-o', 'leaf.o')
                run(ld, *flags['ld'], 'leaf.o', '-o', binary)
            else:
                run(compiler, '-' + level, *flags, suite.source, '-o', binary)
            if suite.pe or suite == PPC64:
                entries = leaf_entries(run(objdump, '-d', binary), suite)
            else:
                # Extract entries and lengths before stripping. Ignore linker-defined
                # boundary symbols, which have no size and may also be marked T.
                entries = {}
                for line in run(nm, '-nS', '--defined-only', binary).splitlines():
                    fields = line.split()
                    if len(fields) == 4 and fields[2] in ('T', 't'):
                        address, size, _, symbol = fields
                        entries[symbol] = [hex(int(address, 16)), int(size, 16)]
            if set(entries) != set(suite.functions):
                raise ValueError(f'{binary}: unexpected functions {entries}')
            run(strip, '--strip-all', '-o', stripped, binary)
            builds[name] = {'entries': entries, 'sha256': digest(directory / binary),
                            'stripped_sha256': digest(directory / stripped)}
    return {'versions': versions, 'flags': flags, 'strip': ['--strip-all'],
            'source': suite.source, 'source_sha256': digest(directory / suite.source), 'builds': builds}


def cases(manifest, suite):
    if manifest['source'] != suite.source:
        raise ValueError(f'wrong source for {suite.prefix}')
    builds = manifest['builds']
    if set(builds) != {f'{suite.prefix}-{cc}-{opt}' for cc in COMPILERS for opt in LEVELS}:
        raise ValueError('incomplete compiler matrix')
    for name, build_info in builds.items():
        functions = build_info['entries']
        entries = {int(addr, 16): size for addr, size in functions.values()}
        if (set(functions) != set(suite.functions) or len(entries) != len(suite.functions)
                or any(size <= 0 for size in entries.values())):
            raise ValueError(f'{name}: invalid pinned functions')
        yield name, entries, build_info['sha256']
        yield name + '-stripped', entries, build_info['stripped_sha256']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true', help='replace the pinned binaries and manifest')
    parser.add_argument('--suite', action='append', choices=[s.prefix for s in SUITES],
                        help='limit rebuild to this matrix (repeatable)')
    args = parser.parse_args()
    for suite in SUITES:
        if args.suite and suite.prefix not in args.suite:
            continue
        rebuild(suite, args.write)


def rebuild(suite, write):
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        data = build(directory, suite)
        if not write and data != json.loads(suite.manifest.read_text()):
            raise SystemExit(f'Rebuild differs from {suite.manifest}. Check tool versions, flags and inputs.')
        for name, _, expected in cases(data, suite):
            filename = name + suite.extension
            if write:
                shutil.copyfile(directory / filename, FIXTURES / filename)
            elif digest(FIXTURES / filename) != expected:
                raise SystemExit('Fixture hash mismatch: ' + filename)
        if write:
            suite.manifest.write_text(json.dumps(data, indent=2) + '\n')
        print(f'{suite.prefix}: {len(data["builds"]) * 2} compiler fixtures {"written" if write else "verified"}.')


if __name__ == '__main__':
    main()

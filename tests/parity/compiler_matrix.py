"""Rebuild the pinned x86-64 System V compiler fixtures in isolation."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

FIXTURES = Path(__file__).resolve().parent / 'fixtures'
MANIFEST = FIXTURES / 'matrix.json'
SOURCE = 'sysv.c'
COMPILERS = ('gcc', 'clang')
LEVELS = ('O0', 'O1', 'O2', 'O3', 'Os')
FUNCTIONS = ('mix_eight', 'extend_signed', 'is_below', 'read_quad', 'write_word',
             'store_and_return', 'add_words', 'difference')
FLAGS = ['-std=c11', '-m64', '-ffreestanding', '-fno-pie', '-no-pie', '-fno-stack-protector',
         '-fno-asynchronous-unwind-tables', '-fcf-protection=none', '-nostdlib', '-fuse-ld=bfd',
         '-Wl,--build-id=none,-e,mix_eight,-Ttext=0x401000']


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(directory):
    def run(*args):
        return subprocess.check_output(args, cwd=directory, text=True,
                                       env={**os.environ, 'LC_ALL': 'C', 'SOURCE_DATE_EPOCH': '0'})

    shutil.copyfile(FIXTURES / SOURCE, directory / SOURCE)
    versions = {tool: run(tool, '--version').splitlines()[0]
                for tool in (*COMPILERS, 'ld.bfd', 'nm', 'strip')}
    builds = {}
    for compiler in COMPILERS:
        for level in LEVELS:
            name = f'matrix-{compiler}-{level}'
            binary = name + '.elf'
            stripped = name + '-stripped.elf'
            run(compiler, '-' + level, *FLAGS, SOURCE, '-o', binary)
            # Extract entries and lengths before stripping. Ignore linker-defined
            # boundary symbols, which have no size and may also be marked T.
            entries = {}
            for line in run('nm', '-nS', '--defined-only', binary).splitlines():
                fields = line.split()
                if len(fields) == 4 and fields[2] in ('T', 't'):
                    address, size, _, symbol = fields
                    entries[symbol] = [hex(int(address, 16)), int(size, 16)]
            if set(entries) != set(FUNCTIONS):
                raise ValueError(f'{binary}: unexpected functions {entries}')
            run('strip', '--strip-all', '-o', stripped, binary)
            builds[name] = {'entries': entries, 'sha256': digest(directory / binary),
                            'stripped_sha256': digest(directory / stripped)}
    return {'versions': versions, 'flags': FLAGS, 'strip': ['--strip-all'],
            'source': SOURCE, 'source_sha256': digest(directory / SOURCE), 'builds': builds}


def cases(manifest):
    builds = manifest['builds']
    if set(builds) != {f'matrix-{cc}-{opt}' for cc in COMPILERS for opt in LEVELS}:
        raise ValueError('incomplete compiler matrix')
    for name, build_info in builds.items():
        functions = build_info['entries']
        entries = {int(addr, 16): size for addr, size in functions.values()}
        if (set(functions) != set(FUNCTIONS) or len(entries) != len(FUNCTIONS)
                or any(size <= 0 for size in entries.values())):
            raise ValueError(f'{name}: invalid pinned functions')
        yield name, entries, build_info['sha256']
        yield name + '-stripped', entries, build_info['stripped_sha256']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true', help='replace the pinned binaries and manifest')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        data = build(directory)
        if not args.write and data != json.loads(MANIFEST.read_text()):
            raise SystemExit(f'Rebuild differs from {MANIFEST}. Check tool versions, flags and inputs.')
        for name, _, expected in cases(data):
            filename = name + '.elf'
            if args.write:
                shutil.copyfile(directory / filename, FIXTURES / filename)
            elif digest(FIXTURES / filename) != expected:
                raise SystemExit('Fixture hash mismatch: ' + filename)
        if args.write:
            MANIFEST.write_text(json.dumps(data, indent=2) + '\n')
        print(f'{len(data["builds"]) * 2} compiler fixtures {"written" if args.write else "verified"}.')


if __name__ == '__main__':
    main()

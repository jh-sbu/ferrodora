#!/usr/bin/env python3
"""Compare independent long-mode decodes with the pinned Ghidra distribution."""
import argparse
import hashlib
import os
from pathlib import Path
import random
import subprocess
import tempfile
import zlib

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
LANGUAGE = ROOT / 'src/analysis/x86-64.packed'
SLA_HASH = '302318e581190f1d5d01c0d10a68e790cbfc2c8429b3127bd3804a19438233cc'


def generated(seed, prefixes, modrm, count, random_prefixes):
    rng = random.Random(seed)
    for prefix in prefixes:
        for mod in modrm:
            for opcode in range(256):
                yield (bytes.fromhex(prefix) + bytes([opcode, mod]) + rng.randbytes(16))[:16]
    for _ in range(count):
        prefix = bytes.fromhex(rng.choice(random_prefixes)) if random_prefixes else b''
        yield (prefix + rng.randbytes(16))[:16]


def batches():
    examples = (HERE / 'fixtures/lift.hex').read_text().split()
    yield 'examples', '7ab9c553cc127a1a3c50cf63e5b37d5acfdbf383aa1663142dc79630208f7ad2', (
        bytes.fromhex(s).ljust(16, b'\0') for s in examples)
    yield 'opcodes', '7927eb3206f2b5e1bb59d3e6713399db0fd97909708c3a51b807fee5a82a0d47', generated(
        1234, ['', '48', '66', '67', 'f3', 'f2', '0f', '480f', '660f', 'f20f', 'f30f',
               '660f38', '660f3a', 'c5f8', 'c4e27d', '62f17c48', '62f27d48', '62f37d48'],
        [0xc1, 0x44], 12000, [])
    yield 'addressing', 'd4dd624c33dd6fb9e5d1e02cb60b79101a22a95a208d73feae12d187878b593c', generated(
        237, ['', '48', '66', '67', '64', 'f3', '0f', '480f', '660f', '660f38', '660f3a',
              'c5fd', 'c4e27d', '62f17c48', '62f27d48', '62f37d48'],
        [0x05, 0x04, 0x85, 0x24, 0xff, 0xe0, 0xb4, 0], 28000,
        ['', '62', 'c4', 'c5', '48', '0f', '660f'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--headless', default=os.environ.get('GHIDRA_HEADLESS', '/opt/ghidra/support/analyzeHeadless'))
    args = parser.parse_args()
    headless = Path(args.headless).resolve()
    sla = (headless.parent.parent / 'Ghidra/Processors/x86/data/languages/x86-64.sla').read_bytes()
    if hashlib.sha256(sla).hexdigest() != SLA_HASH or zlib.decompress(sla[4:]) != LANGUAGE.read_bytes():
        raise ValueError('expected the pinned Ghidra 12.3 DEV x86-64 language')
    with tempfile.TemporaryDirectory(prefix='ferrodora-lift-') as tmp:
        root = Path(tmp)
        env = dict(os.environ, XDG_CONFIG_HOME=str(root / 'config'), XDG_CACHE_HOME=str(root / 'cache'))
        for name, digest, slots in batches():
            data = b''.join(slots)
            if hashlib.sha256(data).hexdigest() != digest:
                raise ValueError(f'fixture hash mismatch for {name}')
            folder = root / name
            folder.mkdir()
            image = folder / 'lift.bin'
            image.write_bytes(data)
            facts = folder / 'lift.facts'
            command = [headless, folder, 'project', '-import', image, '-noanalysis', '-scriptPath', HERE,
                       '-postScript', 'LiftFacts.java', facts, '-deleteProject', '-loader', 'BinaryLoader',
                       '-processor', 'x86:LE:64:default', '-loader-baseAddr', '0x401000']
            result = subprocess.run(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            if result.returncode or not facts.exists() or not facts.read_text().endswith('END\n'):
                raise RuntimeError(result.stdout)
            if name == 'examples' and facts.read_text() != (HERE / 'fixtures/lift.facts').read_text():
                raise ValueError('checked-in facts differ from Ghidra')
            subprocess.run(['cargo', 'test', '--offline', '--test', 'lifting', '--', '--ignored',
                            '--exact', 'live_ghidra_comparison'], cwd=ROOT, check=True,
                           env=dict(os.environ, FERRODORA_LIFT_DIR=str(folder)))
            print(f'{name} matched {len(data) // 16} slots', flush=True)


if __name__ == '__main__':
    main()

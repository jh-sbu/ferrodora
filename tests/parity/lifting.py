#!/usr/bin/env python3
"""Compare independent instruction lifts with the pinned Ghidra distribution."""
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
ARM_SLA = 'ARM/data/languages/ARM8_le.sla'
ARM_SHA = '8b30b79d2b5029083d3923905879c5a7b155768cdeb2c6c31a39908ad5e86f9d'
LANGUAGES = {
    'arm32': ('ARM:LE:32:v8', ARM_SLA, 'arm32', ARM_SHA),
    'thumb': ('ARM:LE:32:v8T', ARM_SLA, 'thumb', ARM_SHA),
    'x86-64': ('x86:LE:64:default', 'x86/data/languages/x86-64.sla', 'lift',
               '302318e581190f1d5d01c0d10a68e790cbfc2c8429b3127bd3804a19438233cc'),
    'aarch64': ('AARCH64:LE:64:v8A', 'AARCH64/data/languages/AARCH64.sla', 'aarch64',
                '7cb361638886770685619f74488782a8afbdeb7fc8c8e89e974f13782c1e3c7f'),
}


def generated(seed, prefixes, modrm, count, random_prefixes):
    rng = random.Random(seed)
    for prefix in prefixes:
        for mod in modrm:
            for opcode in range(256):
                yield (bytes.fromhex(prefix) + bytes([opcode, mod]) + rng.randbytes(16))[:16]
    for _ in range(count):
        prefix = bytes.fromhex(rng.choice(random_prefixes)) if random_prefixes else b''
        yield (prefix + rng.randbytes(16))[:16]


def batches(arch, root):
    if arch in ('arm32', 'thumb'):
        examples = (HERE / f'fixtures/{arch}.hex').read_text().split()
        arm = arch == 'arm32'
        digest = ('9b457a5877bad75dc09d64359c6a1d99fcd94de2705e20033cbe99156e6c6a5a' if arm else
                  '6d7cdd9bbd0fbedecb9ead57579f01297509b3140976b8b0dc102ed22dce1072')
        yield 'examples', digest, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(320)
        if arm:
            yield 'encodings', '2dd0d1a65062339d0cd1ee77cff395043945bbfb919053daa1fe7b51669af25d', (
                (i << 16 | rng.randrange(65536)).to_bytes(4, 'little') + bytes(12) for i in range(65536))
        else:
            yield 'halfwords', 'cf8285615b37f19435d5152da2ffe8d1b519c5bbf4da36516c5f83aa70d8863e', (
                (rng.randrange(65536) << 16 | i).to_bytes(4, 'little') + bytes(12) for i in range(65536))
            rng = random.Random(321)
            yield 'wide', '46005271322b96da0b3244e8960da7e74fd6c908dcc1da9b01b784de7da30a97', (
                (i << 16 | rng.randrange(0xe800, 65536)).to_bytes(4, 'little') + bytes(12)
                for i in range(65536))
        return
    if arch == 'aarch64':
        examples = (HERE / 'fixtures/aarch64.hex').read_text().split()
        yield 'examples', '24b5ecdf14df4a49d2d02823d231ce3a0431d00b2945e748d597f0c35df316c0', (
            bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(640)
        yield 'encodings', 'f3d31e2f28b04039da8307c5a9a640332a6a63c278662f10ac91492a40a8ad62', (
            (i << 16 | rng.randrange(65536)).to_bytes(4, 'little') + bytes(12) for i in range(65536))
        patterns = root / 'patterns.bin'
        subprocess.run(['cargo', 'test', '--offline', '--lib', 'aarch64_patterns', '--', '--ignored'],
                       cwd=ROOT, check=True, env=dict(os.environ, FERRODORA_PATTERNS=str(patterns)))
        yield 'patterns', '933f379373a0b38ff469007eea5b2befb7fbf712d846057b0fd88b01c39eebaf', (
            patterns.read_bytes(),)
        return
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
    parser.add_argument('--arch', choices=LANGUAGES)
    args = parser.parse_args()
    for arch in [args.arch] if args.arch else LANGUAGES:
        compare(Path(args.headless).resolve(), arch)


def compare(headless, arch):
    processor, path, fixture, digest = LANGUAGES[arch]
    sla = (headless.parent.parent / 'Ghidra/Processors' / path).read_bytes()
    table = 'arm32' if arch == 'thumb' else arch
    language = ROOT / f'src/analysis/{table}.packed'
    if hashlib.sha256(sla).hexdigest() != digest or zlib.decompress(sla[4:]) != language.read_bytes():
        raise ValueError(f'expected the pinned Ghidra 12.3 DEV {arch} language')
    with tempfile.TemporaryDirectory(prefix='ferrodora-lift-') as tmp:
        root = Path(tmp)
        env = dict(os.environ, XDG_CONFIG_HOME=str(root / 'config'), XDG_CACHE_HOME=str(root / 'cache'))
        for name, digest, slots in batches(arch, root):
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
                       '-processor', processor, '-loader-baseAddr', '0x401000']
            result = subprocess.run(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            if result.returncode or not facts.exists() or not facts.read_text().endswith('END\n'):
                raise RuntimeError(result.stdout)
            if name == 'examples' and facts.read_text() != (HERE / f'fixtures/{fixture}.facts').read_text():
                raise ValueError('checked-in facts differ from Ghidra')
            subprocess.run(['cargo', 'test', '--offline', '--test', 'lifting', '--', '--ignored',
                            '--exact', 'live_ghidra_comparison'], cwd=ROOT, check=True,
                           env=dict(os.environ, FERRODORA_ARCH=arch, FERRODORA_LIFT_DIR=str(folder)))
            print(f'{arch} {name} matched {len(data) // 16} slots', flush=True)


if __name__ == '__main__':
    main()

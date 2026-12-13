#!/usr/bin/env python3
"""Compare independent instruction lifts with the pinned Ghidra distribution."""
import argparse
import hashlib
import os
from pathlib import Path
import random
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zlib

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
ARM_SLA = 'ARM/data/languages/ARM8_le.sla'
ARM_SHA = '8b30b79d2b5029083d3923905879c5a7b155768cdeb2c6c31a39908ad5e86f9d'
X86_64_SLA = 'x86/data/languages/x86-64.sla'
X86_64_SHA = '302318e581190f1d5d01c0d10a68e790cbfc2c8429b3127bd3804a19438233cc'
X86_SLA = 'x86/data/languages/x86.sla'
X86_SHA = '48c45845c7246d7396d7b8b3d0652ff8fc91d21da7a43dd60fc47c72b143c13f'
LANGUAGES = {
    'arm32': ('ARM:LE:32:v8', ARM_SLA, 'arm32', ARM_SHA),
    'thumb': ('ARM:LE:32:v8T', ARM_SLA, 'thumb', ARM_SHA),
    'x86-64': ('x86:LE:64:default', X86_64_SLA, 'lift', X86_64_SHA),
    'x86-64-compat32': ('x86:LE:64:compat32', X86_64_SLA, 'x86-64-compat32', X86_64_SHA),
    'x86-32': ('x86:LE:32:default', X86_SLA, 'x86-32', X86_SHA),
    'x86-32-smm': ('x86:LE:32:System Management Mode', X86_SLA, 'x86-32-smm', X86_SHA),
    'x86-16-protected': ('x86:LE:16:Protected Mode', X86_SLA, 'x86-16-protected', X86_SHA),
    'x86-16-real': ('x86:LE:16:Real Mode', X86_SLA, 'x86-16-real', X86_SHA),
    'aarch64': ('AARCH64:LE:64:v8A', 'AARCH64/data/languages/AARCH64.sla', 'aarch64',
                '7cb361638886770685619f74488782a8afbdeb7fc8c8e89e974f13782c1e3c7f'),
    'powerpc32': ('PowerPC:BE:32:default', 'PowerPC/data/languages/ppc_32_be.sla', 'powerpc32',
                  '5f31cc8db07e98fb3b10eec98842d7e5b2e266573729bcea1d2e171273757e39'),
    'powerpc64': ('PowerPC:BE:64:default', 'PowerPC/data/languages/ppc_64_be.sla', 'powerpc64',
                  '7a09a0b24dac467550551caf432a7c5bef2bb355d2055a647747fc3c67d9b248'),
    'riscv32': ('RISCV:LE:32:default', 'RISCV/data/languages/riscv.ilp32d.sla', 'riscv32',
                '1344c5d0875db3602a9d2a2752bf4d58d1fc6b495386465bb6a8bde29e5b4d6a'),
    'riscv64': ('RISCV:LE:64:default', 'RISCV/data/languages/riscv.lp64d.sla', 'riscv64',
                'f9b79778dac6ed67836795cdc783b19be624fd78bbe51b937f54ce3b9f7af207'),
    'mips32-be': ('MIPS:BE:32:default', 'MIPS/data/languages/mips32be.sla', 'mips32-be',
                  '35e2a6d8dc08c96460189e2e033811e22a3ee1a26f05927ee75c5bae34a731db'),
    'mips32-le': ('MIPS:LE:32:default', 'MIPS/data/languages/mips32le.sla', 'mips32-le',
                  '41292aab14b09adb46fa89382dac083ec90cba8603b5bf3309b404960e890f50'),
    'mips64-be': ('MIPS:BE:64:default', 'MIPS/data/languages/mips64be.sla', 'mips64-be',
                  '2072fa316d24313e23d52163118426b0c3cc1e7119ec2919c0a9bec756f7e099'),
    'mips64-le': ('MIPS:LE:64:default', 'MIPS/data/languages/mips64le.sla', 'mips64-le',
                  '8ba0d2aae851841093decf3ffc379291477b1ed52e046cbb19950635ea538b60'),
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


def mips_words(order):
    rng = random.Random(645342)
    for high in range(65536):
        word = high << 16 | rng.randrange(65536)
        # Give delayed transfers a valid nontrivial slot (li, lw, sw or addu).
        slot = rng.choice([0x24020001, 0x8c420004, 0xac820004, 0x00431021])
        yield word.to_bytes(4, order) + slot.to_bytes(4, order) + bytes(8)


def batches(arch, root):
    if arch in ('powerpc32', 'powerpc64'):
        examples = (HERE / f'fixtures/{arch}.hex').read_text().split()
        digest = ('adfc69076b85625f74909fcc2610e41c0a5c0327923a79cf48702fed973352d4'
                  if arch == 'powerpc32' else
                  '51fd63f4d648c6572e5234c1ae6646c5690f329326eb76bb836736bb36f2ca1a')
        yield 'examples', digest, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(3232 if arch == 'powerpc32' else 6464)
        digest = ('218dfdd2301d785b0af67b903dce8eea3c939b3272714f04db91a48b50417644'
                  if arch == 'powerpc32' else
                  '9839d80562b30c6eee9da0e5e8915aaab28502251c965bbeceb8f4bcd2bb7f3a')
        yield 'encodings', digest, (
            (((i & 0x3f) << 26) | rng.getrandbits(26)).to_bytes(4, 'big') + bytes(12)
            for i in range(65536))
        return
    if arch.startswith('mips'):
        examples = (HERE / f'fixtures/{arch}.hex').read_text().split()
        digest = {
            'mips32-be': 'dc1d032a39eef98bc2e47a87dc69d87ca53ca8d4a7184876593e3b5b6a0d09d1',
            'mips32-le': '0c194c86bb271e01ec80c9b0fdccbaabe0f9f7acad2bf78414319c7c6e0526c0',
            'mips64-be': '07a9fa4d896367c8d2c7d2b0e83afcc912d070eef12cfa3456652aee5250e7a4',
            'mips64-le': '111e514b10b00aa59efd14327b19a13ebce9782d035441ad14b60c7045aa0fe7',
        }[arch]
        yield 'examples', digest, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        big = arch.endswith('-be')
        digest = ('536bbe8496af68ac63301a37234ce9976734e41cbd5c105c88cb636879c3c056' if big else
                  'a0f6c850e32313e23b5c3bca78f60dc4001a514eafc9e03a9b3246668171b55d')
        yield 'encodings', digest, mips_words('big' if big else 'little')
        return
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
    if arch in ('riscv32', 'riscv64'):
        examples = (HERE / f'fixtures/{arch}.hex').read_text().split()
        digest = ('369b5b240dd38bc2e17436050ef17cf462a2ce00c755301448763401f5dd2276'
                  if arch == 'riscv32' else
                  'bc2e03c17337b46cc994fc06bcf38f7d54b18e4660d742c482a95fbf1cafe33c')
        yield 'examples', digest, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(320032 if arch == 'riscv32' else 640064)
        digest = ('54e56973ee2698349dfabbc47336e2d82a7db776ac8ef3df87c42c71c52f7bf1'
                  if arch == 'riscv32' else
                  '508b38189f6478b69e0b749b1535ae9e2866400ceb6da4165b288e00c122eff3')
        yield 'parcels', digest, (
            i.to_bytes(2, 'little') + rng.randbytes(14) for i in range(65536))
        # csrrw a0,csr,a1 exercises all CSR indices, including named aliases.
        yield 'csrs', '53ee855e5faabb3c66c4e1ac136948feb2475934a0567e3e519a4f24f4d130c1', (
            (i << 20 | 0x59573).to_bytes(4, 'little') + bytes(12) for i in range(4096))
        return
    fixture = LANGUAGES[arch][2]
    examples = (HERE / f'fixtures/{fixture}.hex').read_text().split()
    digest = {
        'x86-64': '7ab9c553cc127a1a3c50cf63e5b37d5acfdbf383aa1663142dc79630208f7ad2',
        'x86-64-compat32': '2810f8c74e9214688ce4b48636c98f644223399d5ee5a1adae98cb22d986b7dd',
        'x86-32': '2810f8c74e9214688ce4b48636c98f644223399d5ee5a1adae98cb22d986b7dd',
        'x86-32-smm': '88d65522a75d5d4ea9f3fd7cb6527bcbcda6f66ec8e3ffdd69cfbabd29cd9521',
        'x86-16-protected': '88d65522a75d5d4ea9f3fd7cb6527bcbcda6f66ec8e3ffdd69cfbabd29cd9521',
        'x86-16-real': '88d65522a75d5d4ea9f3fd7cb6527bcbcda6f66ec8e3ffdd69cfbabd29cd9521',
    }[arch]
    yield 'examples', digest, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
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
    table = {
        'thumb': 'arm32',
        'x86-64-compat32': 'x86-64',
        'x86-32': 'x86',
        'x86-32-smm': 'x86',
        'x86-16-protected': 'x86',
        'x86-16-real': 'x86',
        'mips32-be': 'mips32be',
        'mips32-le': 'mips32le',
        'mips64-be': 'mips64be',
        'mips64-le': 'mips64le',
    }.get(arch, arch)
    language = ROOT / f'src/analysis/{table}.packed'
    if hashlib.sha256(sla).hexdigest() != digest or zlib.decompress(sla[4:]) != language.read_bytes():
        raise ValueError(f'expected the pinned Ghidra 12.3 DEV {arch} language')
    if arch in ('powerpc32', 'powerpc64'):
        bits = '32' if arch == 'powerpc32' else '64'
        spec_path = headless.parent.parent / 'Ghidra/Processors/PowerPC/data/languages' / f'ppc_{bits}.pspec'
        spec = spec_path.read_bytes()
        digest = ('53d7f488dcb6788b9ccc4090b51547c0fc3cd45c33e6c16e7703254e67ce69cd'
                  if bits == '32' else
                  '3b29e2aa98abf1de15417575ab985b6f737dcde66a0b0d21962a908bb51669fa')
        if hashlib.sha256(spec).hexdigest() != digest:
            raise ValueError(f'expected the pinned Ghidra 12.3 DEV PowerPC {bits}-bit processor spec')
        aliases = sorted((r.attrib['name'], r.attrib['rename'])
                         for r in ET.fromstring(spec).iter('register') if 'rename' in r.attrib)
        embedded = ROOT / f'src/analysis/powerpc{bits}.aliases'
        if embedded.read_text() != ''.join(f'{name}={alias}\n' for name, alias in aliases):
            raise ValueError(f'embedded PowerPC {bits}-bit register aliases differ from Ghidra')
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
            loader_base = '1000:0000' if arch == 'x86-16-real' else '0x401000'
            script_base = '0x10000' if arch == 'x86-16-real' else '0x401000'
            command = [headless, folder, 'project', '-import', image, '-noanalysis', '-scriptPath', HERE,
                       '-postScript', 'LiftFacts.java', facts, script_base, '-deleteProject',
                       '-loader', 'BinaryLoader', '-processor', processor, '-loader-baseAddr', loader_base]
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

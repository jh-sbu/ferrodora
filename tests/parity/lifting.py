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
ARM8_LE_SLA = 'ARM/data/languages/ARM8_le.sla'
ARM8_LE_SHA = '8b30b79d2b5029083d3923905879c5a7b155768cdeb2c6c31a39908ad5e86f9d'
ARM8_BE_SLA = 'ARM/data/languages/ARM8_be.sla'
ARM8_BE_SHA = '0aeaad7eb079dca9fe3538bad75663cba62bd078a9ac44d2e240fbf541424fff'
ARM8M_LE_SLA = 'ARM/data/languages/ARM8m_le.sla'
ARM8M_LE_SHA = 'd780c2fc8414567b568b475686ea39e6171a3c72c8b25c082b2cca1964d3d155'
ARM8M_BE_SLA = 'ARM/data/languages/ARM8m_be.sla'
ARM8M_BE_SHA = 'e2f07f9f80f2ed414bbcc6d94d42b5f3b5e7458e579edc1c63f820f1772e3e4f'
ARM7_LE_SLA = 'ARM/data/languages/ARM7_le.sla'
ARM7_LE_SHA = '551e1ed52b523b31c03b2ca7265f2cf55edb5bef03164bc6822b3f4686763b8f'
ARM7_BE_SLA = 'ARM/data/languages/ARM7_be.sla'
ARM7_BE_SHA = 'ad035760cb9ec6d6d40a501f1f2b1e0b4e9822718d7648fcf03c49300da6d3db'
ARM6_LE_SLA = 'ARM/data/languages/ARM6_le.sla'
ARM6_LE_SHA = '89c2b688d876bdffadf85d795a361dc8609c63795608185ed25e7fe039e8012e'
ARM6_BE_SLA = 'ARM/data/languages/ARM6_be.sla'
ARM6_BE_SHA = '5426bb4a33def1a674416f8c827b6f7e479517fb568ad9f482f6ed6f28b14a43'
ARM5T_LE_SLA = 'ARM/data/languages/ARM5t_le.sla'
ARM5T_LE_SHA = '6308ea007b09049e920ebbc403cec5038179068f82500d388abdb43243b5a347'
ARM5T_BE_SLA = 'ARM/data/languages/ARM5t_be.sla'
ARM5T_BE_SHA = 'c9bb8e7945c488664db96f17c1b903d3268cb7c35919cc163118f5a43dbb96a5'
ARM5_LE_SLA = 'ARM/data/languages/ARM5_le.sla'
ARM5_LE_SHA = '4256b7e688a03f8aeb909693959688109988044893298c8073d8e93f33fb21bf'
ARM5_BE_SLA = 'ARM/data/languages/ARM5_be.sla'
ARM5_BE_SHA = 'e216577e115eef20d85891dfcb7effc6b6f3d1996246f30ce5b34221a6256628'
ARM4T_LE_SLA = 'ARM/data/languages/ARM4t_le.sla'
ARM4T_LE_SHA = '5c70dc35402f4b750166fc3978a40aca3873c7cdbcc12b53eada21be00c4c56e'
ARM4T_BE_SLA = 'ARM/data/languages/ARM4t_be.sla'
ARM4T_BE_SHA = '2fc02666292442fd1ed767f598131e03ce13c11884ed7627778169bc57007314'
ARM4_LE_SLA = 'ARM/data/languages/ARM4_le.sla'
ARM4_LE_SHA = '0f65d40102d4ccf39f5983946477a21d61e67b382f1e62b2e335760e1ef4efc3'
ARM4_BE_SLA = 'ARM/data/languages/ARM4_be.sla'
ARM4_BE_SHA = 'c23ab9926e3fcc151dcc86c9f0a1cd7a46d7a46488e10a25a52a8b02755d99c0'
X86_64_SLA = 'x86/data/languages/x86-64.sla'
X86_64_SHA = '302318e581190f1d5d01c0d10a68e790cbfc2c8429b3127bd3804a19438233cc'
X86_SLA = 'x86/data/languages/x86.sla'
X86_SHA = '48c45845c7246d7396d7b8b3d0652ff8fc91d21da7a43dd60fc47c72b143c13f'
MIPS32BE_SLA = 'MIPS/data/languages/mips32be.sla'
MIPS32BE_SHA = '35e2a6d8dc08c96460189e2e033811e22a3ee1a26f05927ee75c5bae34a731db'
MIPS32LE_SLA = 'MIPS/data/languages/mips32le.sla'
MIPS32LE_SHA = '41292aab14b09adb46fa89382dac083ec90cba8603b5bf3309b404960e890f50'
MIPS32R6BE_SLA = 'MIPS/data/languages/mips32R6be.sla'
MIPS32R6BE_SHA = '1a820a1ee1b4acfa94a3dcea0358a421515fc0628c3aa305eb2800a5bce33548'
MIPS32R6LE_SLA = 'MIPS/data/languages/mips32R6le.sla'
MIPS32R6LE_SHA = '9c5f0c8a5b92cde6a1ad6ce695a9a7b30b9a3bfb8102185e073cfd896d640706'
MIPS64BE_SLA = 'MIPS/data/languages/mips64be.sla'
MIPS64BE_SHA = '2072fa316d24313e23d52163118426b0c3cc1e7119ec2919c0a9bec756f7e099'
MIPS64LE_SLA = 'MIPS/data/languages/mips64le.sla'
MIPS64LE_SHA = '8ba0d2aae851841093decf3ffc379291477b1ed52e046cbb19950635ea538b60'
LANGUAGES = {
    'arm32': ('ARM:LE:32:v8', ARM8_LE_SLA, 'arm32', ARM8_LE_SHA),
    'thumb': ('ARM:LE:32:v8T', ARM8_LE_SLA, 'thumb', ARM8_LE_SHA),
    'arm-v8-be': ('ARM:BE:32:v8', ARM8_BE_SLA, 'arm-v8-be', ARM8_BE_SHA),
    'arm-v8t-be': ('ARM:BE:32:v8T', ARM8_BE_SLA, 'arm-v8t-be', ARM8_BE_SHA),
    'arm-v8-lebe': ('ARM:LEBE:32:v8LEInstruction', ARM8_LE_SLA, 'arm-v8-lebe', ARM8_LE_SHA),
    'arm-v8m-le': ('ARM:LE:32:v8-m', ARM8M_LE_SLA, 'arm-v8m-le', ARM8M_LE_SHA),
    'arm-v8m-be': ('ARM:BE:32:v8-m', ARM8M_BE_SLA, 'arm-v8m-be', ARM8M_BE_SHA),
    'arm-v7-le': ('ARM:LE:32:v7', ARM7_LE_SLA, 'arm-v7-le', ARM7_LE_SHA),
    'arm-v7-be': ('ARM:BE:32:v7', ARM7_BE_SLA, 'arm-v7-be', ARM7_BE_SHA),
    'arm-v7-lebe': ('ARM:LEBE:32:v7LEInstruction', ARM7_LE_SLA, 'arm-v7-lebe', ARM7_LE_SHA),
    'arm-cortex-le': ('ARM:LE:32:Cortex', ARM7_LE_SLA, 'arm-cortex-le', ARM7_LE_SHA),
    'arm-cortex-be': ('ARM:BE:32:Cortex', ARM7_BE_SLA, 'arm-cortex-be', ARM7_BE_SHA),
    'arm-v6-le': ('ARM:LE:32:v6', ARM6_LE_SLA, 'arm-v6-le', ARM6_LE_SHA),
    'arm-v6-be': ('ARM:BE:32:v6', ARM6_BE_SLA, 'arm-v6-be', ARM6_BE_SHA),
    'arm-v5t-le': ('ARM:LE:32:v5t', ARM5T_LE_SLA, 'arm-v5t-le', ARM5T_LE_SHA),
    'arm-v5t-be': ('ARM:BE:32:v5t', ARM5T_BE_SLA, 'arm-v5t-be', ARM5T_BE_SHA),
    'arm-v5-le': ('ARM:LE:32:v5', ARM5_LE_SLA, 'arm-v5-le', ARM5_LE_SHA),
    'arm-v5-be': ('ARM:BE:32:v5', ARM5_BE_SLA, 'arm-v5-be', ARM5_BE_SHA),
    'arm-v4t-le': ('ARM:LE:32:v4t', ARM4T_LE_SLA, 'arm-v4t-le', ARM4T_LE_SHA),
    'arm-v4t-be': ('ARM:BE:32:v4t', ARM4T_BE_SLA, 'arm-v4t-be', ARM4T_BE_SHA),
    'arm-v4-le': ('ARM:LE:32:v4', ARM4_LE_SLA, 'arm-v4-le', ARM4_LE_SHA),
    'arm-v4-be': ('ARM:BE:32:v4', ARM4_BE_SLA, 'arm-v4-be', ARM4_BE_SHA),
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
    'mips32-be': ('MIPS:BE:32:default', MIPS32BE_SLA, 'mips32-be', MIPS32BE_SHA),
    'mips32-le': ('MIPS:LE:32:default', MIPS32LE_SLA, 'mips32-le', MIPS32LE_SHA),
    'mips32-be-16e': ('MIPS:BE:32:16e', MIPS32BE_SLA, 'mips32-be-16e', MIPS32BE_SHA),
    'mips32-le-16e': ('MIPS:LE:32:16e', MIPS32LE_SLA, 'mips32-le-16e', MIPS32LE_SHA),
    'mips32-be-r6': ('MIPS:BE:32:R6', MIPS32R6BE_SLA, 'mips32-be-r6', MIPS32R6BE_SHA),
    'mips32-le-r6': ('MIPS:LE:32:R6', MIPS32R6LE_SLA, 'mips32-le-r6', MIPS32R6LE_SHA),
    'mips32-be-micro': ('MIPS:BE:32:micro', MIPS32BE_SLA, 'mips32-be-micro', MIPS32BE_SHA),
    'mips32-le-micro': ('MIPS:LE:32:micro', MIPS32LE_SLA, 'mips32-le-micro', MIPS32LE_SHA),
    'mips64-be': ('MIPS:BE:64:default', MIPS64BE_SLA, 'mips64-be', MIPS64BE_SHA),
    'mips64-le': ('MIPS:LE:64:default', MIPS64LE_SLA, 'mips64-le', MIPS64LE_SHA),
    'mips64-be-16e': ('MIPS:BE:64:16e', MIPS64BE_SLA, 'mips64-be-16e', MIPS64BE_SHA),
    'mips64-le-16e': ('MIPS:LE:64:16e', MIPS64LE_SLA, 'mips64-le-16e', MIPS64LE_SHA),
    'mips64-be-micro': ('MIPS:BE:64:micro', MIPS64BE_SLA, 'mips64-be-micro', MIPS64BE_SHA),
    'mips64-le-micro': ('MIPS:LE:64:micro', MIPS64LE_SLA, 'mips64-le-micro', MIPS64LE_SHA),
    'mips64-be-r6': ('MIPS:BE:64:R6', MIPS64BE_SLA, 'mips64-be-r6', MIPS64BE_SHA),
    'mips64-le-r6': ('MIPS:LE:64:R6', MIPS64LE_SLA, 'mips64-le-r6', MIPS64LE_SHA),
    'mips64-be-32addr': ('MIPS:BE:64:64-32addr', MIPS64BE_SLA, 'mips64-be-32addr', MIPS64BE_SHA),
    'mips64-le-32addr': ('MIPS:LE:64:64-32addr', MIPS64LE_SLA, 'mips64-le-32addr', MIPS64LE_SHA),
    'mips64-be-micro-32addr': ('MIPS:BE:64:micro64-32addr', MIPS64BE_SLA, 'mips64-be-micro-32addr', MIPS64BE_SHA),
    'mips64-le-micro-32addr': ('MIPS:LE:64:micro64-32addr', MIPS64LE_SLA, 'mips64-le-micro-32addr', MIPS64LE_SHA),
    'mips64-be-r6-32addr': ('MIPS:BE:64:64-32R6addr', MIPS64BE_SLA, 'mips64-be-r6-32addr', MIPS64BE_SHA),
    'mips64-le-r6-32addr': ('MIPS:LE:64:64-32R6addr', MIPS64LE_SLA, 'mips64-le-r6-32addr', MIPS64LE_SHA),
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


def mips16e_halfwords(order):
    rng = random.Random(161616)
    for first in range(65536):
        # Provide a valid MIPS16e delay slot (nop, li, or PC-relative addiu for ext_delay).
        slot = rng.choice([0x6500, 0x6c2a, 0x0801])
        # 2-byte delayed transfers (jr, jalr) place the slot in the second halfword.
        second = slot if (first & 0xf89f) == 0xe800 else rng.randrange(65536)
        yield first.to_bytes(2, order) + second.to_bytes(2, order) + slot.to_bytes(2, order) + bytes(10)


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
            'mips32-be-16e': '0b58de381943c22c108d3bf70a18147a6a0f35639bb544cb748c32866ebab635',
            'mips32-le-16e': 'ef91759c951364cd961788745d109746c6b246a2983546256ef6204ec5ee0e91',
            'mips32-be-r6': '395f48f12d077b2978a7ddc36e760eff5cd28705e2368129f95aefb97b9c5905',
            'mips32-le-r6': '1325bbefd8d20fc92c1ffddb1b57a48e358eb6808dc284ae65f274e1aa70f3c4',
            'mips32-be-micro': '3b2e549a32b3bb30b17943bc1275e91aec4c5ae89f71a6fddc921e9afcdfd633',
            'mips32-le-micro': '31e2f718d23209e2ac9ac71106434fe01b147e0cc960d1ca2af3a13e188dd706',
            'mips64-be': '07a9fa4d896367c8d2c7d2b0e83afcc912d070eef12cfa3456652aee5250e7a4',
            'mips64-le': '111e514b10b00aa59efd14327b19a13ebce9782d035441ad14b60c7045aa0fe7',
            'mips64-be-16e': '0b58de381943c22c108d3bf70a18147a6a0f35639bb544cb748c32866ebab635',
            'mips64-le-16e': 'ef91759c951364cd961788745d109746c6b246a2983546256ef6204ec5ee0e91',
            'mips64-be-micro': '551377c5c4670a49668a00ecc3f6299f3bc641c573c97d9f005bbbb3c002834e',
            'mips64-le-micro': '401bec2b3ef1a28ba3d4e47ca0d405e95b8a265d7def90592edb09141c38ed41',
            'mips64-be-r6': '08ca05a89303a5361b7d775a61b7a0e044fe75d7b1d64b365b613540dea9af45',
            'mips64-le-r6': 'd017bec41aeb4521b3a630a7495897abead1936e1821e0de4b74104070075143',
            'mips64-be-32addr': '07a9fa4d896367c8d2c7d2b0e83afcc912d070eef12cfa3456652aee5250e7a4',
            'mips64-le-32addr': '111e514b10b00aa59efd14327b19a13ebce9782d035441ad14b60c7045aa0fe7',
            'mips64-be-micro-32addr': '551377c5c4670a49668a00ecc3f6299f3bc641c573c97d9f005bbbb3c002834e',
            'mips64-le-micro-32addr': '401bec2b3ef1a28ba3d4e47ca0d405e95b8a265d7def90592edb09141c38ed41',
            'mips64-be-r6-32addr': '08ca05a89303a5361b7d775a61b7a0e044fe75d7b1d64b365b613540dea9af45',
            'mips64-le-r6-32addr': 'd017bec41aeb4521b3a630a7495897abead1936e1821e0de4b74104070075143',
        }[arch]
        yield 'examples', digest, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        big = '-be' in arch
        order = 'big' if big else 'little'
        if arch.endswith('-16e'):
            digest = ('a5e61c732360463b6338bd1959ac43c338dd38882dffc03998c253665980e2b5' if big else
                      'e190472b1daef4b387d0e5a2a87b0717515ef48eaf082b1822c1e36196044e81')
            yield 'halfwords', digest, mips16e_halfwords(order)
        else:
            digest = ('536bbe8496af68ac63301a37234ce9976734e41cbd5c105c88cb636879c3c056' if big else
                      'a0f6c850e32313e23b5c3bca78f60dc4001a514eafc9e03a9b3246668171b55d')
            yield 'encodings', digest, mips_words(order)
        return
    if arch in ('arm32', 'thumb') or arch.startswith('arm-'):
        examples = (HERE / f'fixtures/{arch}.hex').read_text().split()
        digest = {
            'arm32': '9b457a5877bad75dc09d64359c6a1d99fcd94de2705e20033cbe99156e6c6a5a',
            'thumb': '6d7cdd9bbd0fbedecb9ead57579f01297509b3140976b8b0dc102ed22dce1072',
            'arm-v8-be': 'e0ca3cab79dbc769bc64766efcce56b193b4ff352312d90a25339b856b49e31d',
            'arm-v8t-be': 'f1bc842a9448c16ccc9df220ceacc4d9e9330e1e28253d0126c74536f9abd2d5',
            'arm-v8-lebe': '9b457a5877bad75dc09d64359c6a1d99fcd94de2705e20033cbe99156e6c6a5a',
            'arm-v8m-le': 'e0ecc445b19e1192282a77b23facec134aeff15db90c18e351224a503b57c079',
            'arm-v8m-be': 'ce38c251a99b4df84800fc392a402099ac58fc86ba14131b3aea7b31ec51b4c8',
            'arm-v7-le': '9b457a5877bad75dc09d64359c6a1d99fcd94de2705e20033cbe99156e6c6a5a',
            'arm-v7-be': 'e0ca3cab79dbc769bc64766efcce56b193b4ff352312d90a25339b856b49e31d',
            'arm-v7-lebe': '9b457a5877bad75dc09d64359c6a1d99fcd94de2705e20033cbe99156e6c6a5a',
            'arm-cortex-le': '6d7cdd9bbd0fbedecb9ead57579f01297509b3140976b8b0dc102ed22dce1072',
            'arm-cortex-be': 'f1bc842a9448c16ccc9df220ceacc4d9e9330e1e28253d0126c74536f9abd2d5',
            'arm-v6-le': 'e72c8ef3e449fcf7f8000fbe552656408729c4b9d354ef1d24b93d298f190ae4',
            'arm-v6-be': '862d7aaa0dd74081bf2a9657b8a4926e227233fa0d138726a9a4d5e6c0af9940',
            'arm-v5t-le': '4068889c8dcaa73e05a4682a50242076742b311f6e7be6cbffcfff29ecffd4d1',
            'arm-v5t-be': '25fd1f3fc5b2220e74c7911d4dd3d4cbe9be3356016d09f6e0d01117b98d429a',
            'arm-v5-le': '9a7de759926475edbe02b0dd564f2c7479763aa3cadd32be916f67d47e81b65a',
            'arm-v5-be': '252a34e47d4f002910693ed8f6e0577eb9d6dfcb6c439da6121b59560339609f',
            'arm-v4t-le': 'aee657d68bff438a9f8c0923ffbcf216a6e563d4607d68a40fa0e7c0b79a2c9d',
            'arm-v4t-be': '221eb0b391ae0bea7eb3cf6973c96bc39d2e56930c1defc4bf1e217e9670c3fb',
            'arm-v4-le': 'ff7762a1ca5ff6e90294aac1769a5efb8bd4396808c97d51136b21a87afed328',
            'arm-v4-be': '4a05fd7a25f863dc6546c640889eb8e1fd91fd6a8a76df3df6e5a45270c54238',
        }[arch]
        yield 'examples', digest, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        big = arch.endswith('-be')
        thumb = arch in ('thumb', 'arm-v8t-be', 'arm-cortex-le', 'arm-cortex-be', 'arm-v8m-le', 'arm-v8m-be')
        order = 'big' if big else 'little'
        rng = random.Random(320)
        if not thumb:
            digest = ('1f331c2fcd18b86d6c8c77d6c889ae356908ecc1078850a3ac9c55d821125ed4' if big else
                      '2dd0d1a65062339d0cd1ee77cff395043945bbfb919053daa1fe7b51669af25d')
            yield 'encodings', digest, (
                (i << 16 | rng.randrange(65536)).to_bytes(4, order) + bytes(12) for i in range(65536))
        else:
            digest = ('1f331c2fcd18b86d6c8c77d6c889ae356908ecc1078850a3ac9c55d821125ed4' if big else
                      'cf8285615b37f19435d5152da2ffe8d1b519c5bbf4da36516c5f83aa70d8863e')
            yield 'halfwords', digest, (
                i.to_bytes(2, order) + rng.randrange(65536).to_bytes(2, order) + bytes(12)
                for i in range(65536))
            rng = random.Random(321)
            digest = ('99f223e271f2891ac39e1c90a8546ca8a0ef59cfae2f1cc387afa8efbac9f37c' if big else
                      '46005271322b96da0b3244e8960da7e74fd6c908dcc1da9b01b784de7da30a97')
            yield 'wide', digest, (
                rng.randrange(0xe800, 65536).to_bytes(2, order) + i.to_bytes(2, order) + bytes(12)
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
        'arm-v8-be': 'arm8_be',
        'arm-v8t-be': 'arm8_be',
        'arm-v8-lebe': 'arm32',
        'arm-v8m-le': 'arm8m_le',
        'arm-v8m-be': 'arm8m_be',
        'arm-v7-le': 'arm7_le',
        'arm-v7-be': 'arm7_be',
        'arm-v7-lebe': 'arm7_le',
        'arm-cortex-le': 'arm7_le',
        'arm-cortex-be': 'arm7_be',
        'arm-v6-le': 'arm6_le',
        'arm-v6-be': 'arm6_be',
        'arm-v5t-le': 'arm5t_le',
        'arm-v5t-be': 'arm5t_be',
        'arm-v5-le': 'arm5_le',
        'arm-v5-be': 'arm5_be',
        'arm-v4t-le': 'arm4t_le',
        'arm-v4t-be': 'arm4t_be',
        'arm-v4-le': 'arm4_le',
        'arm-v4-be': 'arm4_be',
        'x86-64-compat32': 'x86-64',
        'x86-32': 'x86',
        'x86-32-smm': 'x86',
        'x86-16-protected': 'x86',
        'x86-16-real': 'x86',
        'mips32-be': 'mips32be',
        'mips32-le': 'mips32le',
        'mips32-be-16e': 'mips32be',
        'mips32-le-16e': 'mips32le',
        'mips32-be-r6': 'mips32r6be',
        'mips32-le-r6': 'mips32r6le',
        'mips32-be-micro': 'mips32be',
        'mips32-le-micro': 'mips32le',
        'mips64-be': 'mips64be',
        'mips64-le': 'mips64le',
        'mips64-be-16e': 'mips64be',
        'mips64-le-16e': 'mips64le',
        'mips64-be-micro': 'mips64be',
        'mips64-le-micro': 'mips64le',
        'mips64-be-r6': 'mips64be',
        'mips64-le-r6': 'mips64le',
        'mips64-be-32addr': 'mips64be',
        'mips64-le-32addr': 'mips64le',
        'mips64-be-micro-32addr': 'mips64be',
        'mips64-le-micro-32addr': 'mips64le',
        'mips64-be-r6-32addr': 'mips64be',
        'mips64-le-r6-32addr': 'mips64le',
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

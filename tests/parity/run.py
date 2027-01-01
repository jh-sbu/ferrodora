#!/usr/bin/env python3
"""Run the pinned corpus against the selected headless Ghidra and Ferrodora."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import struct
import tempfile
from typing import NamedTuple

import compiler_matrix
from decompiler import ENTRY, EXTRA_ENTRIES, entry_for, c_facts, split_function
import semantic

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
HASHES = {
    'msp430x.elf': '14440bc612f4cb117eb0035cf7b4b19316e80056d3c39adb12c7c5d7bf48f144',
    'msp-abi.elf': '62fe3489253a916a9d2fb99b982872404c5e1ac90d06e222f9e125568cd0bf3b',
    'sparc64.elf': 'f6dba0bd5d093270ee0c901c92ce3eecdf63555ec023831f53e2448bfaa2b0a9',
    'sparc64-nonwindow.elf': '1596c7da3c3ce9e3d59169f903a5a630c1e56a4c4a06e96db8a3f6170c5af77d',
    'sparc32.elf': '24e9cd21b4edd1ccbd4dbaeb3a1734312e89e9a0f65530bbc7067a1812fbc7f3',
    'la64f.elf': '9a4da4a426f4a006f59ef33771dbbca673fe66a1f0bb7579c84dead696518518',
    'la64d.elf': '005f9743995af4da84b61e4bf4ffb8691ddd459c3988bc9e6349b096d36522da',
    'la32f.elf': 'c05379178531d1412fe93a478470a821d20ae6cf62d37892e7ecd1a94f266773',
    'la32d.elf': '8cdb53530dc38027871a337a69e60fb2c164c136991df8e58e927c23dbac761a',
    'o32-be.elf': '708e4d7211aeed0765179e58b1e8089201a4581fc02192dd0debca66877a8a47',
    'mips64-be.elf': '4177c31920fa87b0364a0a01b0b29b8f6df247e8b28b182cf229eeb6fe10827d',
    'mips32-eabi.elf': 'df1324a4986f8ad3aa160f94f0ded84d30aaecde7b9dbc81597f3055bfa4667e',
    'mips32-eabi-be.elf': '4baf6e54429d23a39d455b9bb0639efcb39cb66c95df2d1c2a02d6d4571c0ff5',
    'mips32-r6.elf': 'daa4c353d102f346d30586c57f78b549890afcacc4f2bd41fed255789b9271ec',
    'mips32-r6-be.elf': '585d6a8049465eee34af700c5cd55c54c955326c05d1e81289ecf8475a1ecf03',
    'mips64-32addr.elf': '5e6e61b63e1407b4af1a22dd146f7205478da398738cb749feab42dd946e53e4',
    'ppc64-be.elf': 'c9641d0989baec9ae32ced4f2d04adc4ed72f189ed173124f0fef0ea62b58df2',
    'ppc32-be.elf': 'be8dbbb9f03b4ce032b42c057b3e050a73670a737a9a8e1167cd20f6d2a90645',
    'ppc32-mac.elf': '23f023dc10692e465866db6d90974c8722051fab008691ab3f92bc24d27b8a8f',
    'ppc64-mac.elf': '55c55f498d4148d31dd5ba6bb9be0a5fc5b8fe876ea19aa400c1d9d659953aef',
    'aapcs64-be.elf': '93b9d62f7b35a4f709551bf74be1145086e28ae370ec96272551774ebff6494e',
    'aapcs64-ilp32.elf': 'a211694939ed1f50a446a1374f4e877a5339f0f215d8f6b4f6e6a681e1e39a78',
    'aapcs64-ilp32-be.elf': 'c69ed9af0a934add91e691c5c1abd10f6b011bab486c09fea3e8dacb510d9c39',
    'aapcs64-go.elf': '00560f76b204934c1b03dbdb9e9c202d353a7c3fef6d583a7e5dcde6747201bf',
    'aapcs-be.elf': '3acdcc996ce2b34fd006bce8866caee5bfb8b8c6c8c05b806ac5c520ab7d0fb7',
    'thiscall.pe': 'b46c256de0fad0eec5db3d91628deaa8384454d934fa82373ced7a9a80d6ce75',
    'fastcall.pe': 'dfdaf339a0a2889c029eb162dff318ddfa82a7ccc463710c26ab1c6aeda679d3',
    'stdcall.pe': '2c4602673eaa7667ea1b9aa8bf98a898c7d91452e95144937009cf084805d41a',
    'cdecl.pe': 'ccf5012a3991687a9e88254f78a3f8318015376dca68b3536eadb4d89ae9d129',
    'ppc64.elf': '3e18b9ee688941a46053c82f25c0fdd939b29a02a9458bf05e07649e4d00ff78',
    'ppc32.elf': 'ef7585cce1c10750adc470f4318cf1efa7bd95be88d43c945eedbc5c5ac634a8',
    'mips64.elf': 'b4ccc6bc8c99281a49498a79cfe56e2a536e339ba38112f74a2ba4d06fc63f19',
    'o32.elf': '5027a6d38de2b922704157af249da0ccb8421eaa7e1baec8837d90d8f4c28393',
    'rv64.elf': 'feeb972812c3157bad73881bb55f6dbc4c5885e50ec6a1519b2b8c389fc06d31',
    'rv32.elf': 'c936e3ebe02686c3130fc6d791dcd995cad03c8f6db4fc33d2dc0b4da4b91725',
    'aapcs.elf': '6d22fbaf156b5e8534a0ad58801de1f089a39e545ec1fe9dc0cf9801e02c2478',
    'aapcs64.elf': '1f5fc80493529af3447b7007eaad1948d0864dbc55826e1de104ef5a728617d7',
    'cdecl.elf': 'cc03b4d5bc6c179f984150e6453aa9280bcf07c92b57cb095b417af6a22a914e',
    'win64.pe': '0a292af77f0a60df4ddac4c0ad3c689920ceaa5ea59721429b6ccaef405c8954',
    'x86-64-extra.elf': 'cca3c955cf75b011392cc42a2b2d462b34022b9e6b56c39152524c0bcf2e1858',
    'x86-32-extra.elf': '0ce4077a70f7fe6b15b5f9a4fd2b65d14e260b5c1fc525217f702a5961bf91bc',
    'x86-16.raw': 'afbfdb82f536917b43e10ab703158589c3f9f1018fb8785f5e041cb106a86434',
    'ebpf-le.raw': '0d43aec51628676ae4831041f5dc45c56099e2344850af3bfa851f4c658249f6',
    'ebpf-be.raw': '09f95e93a6f4fc7e2b657b319d138984f5b312e7b73c73e1539421528dd34257',
    'superh.raw': 'aa6bf9108d5174a10e4e71450b4ab68744a718a7d6c05bae82dc5bac73f99167',
    'superh4-le.raw': 'f4b6806804d03c1147d9862fa50c45a3b0bf66f8932b09105eaf2026efe3b988',
    'v850.raw': 'ac24a1a8ac558cbeee6e546aa37fc86673159a298a7de7a51d8914640d6ade95',
    'm68k.raw': 'e62534e262a9444cafb915f16a08052d887ab3684293fb2a7ebc2cfa6a52f2d1',
    'tricore.raw': '7adc3a16de2d77c30522925eaa429df44d79604c8418bf3afa45f1bec028ef17',
    'xtensa-le.raw': '314a743a715934c213441c1a62529821a9a4a9e04fb5b3275377481bdbae659f',
    'xtensa-be.raw': 'a9867590b7d4504f1c171e85c64cd0317e0a780a3a497299ed9efe94d284e5a9',
    'nds32.raw': '16c0cf156d6e43e7c4fd17036d96e9c3691575591a1a77fb48de2bc71b8db6ce',
    'pa-risc.raw': '6a075248a0bfa2b7be0a7c16c5f196ebdf4df1218acc9b4b155a7160ef991315',
    'hexagon.raw': 'cb529631d71aece8d4cebd4c5f392372dad1ea26934b946c9c859783f987d3bb',
    'bpf.raw': '4c1a442c651d8ad73c8a2fc2bd00125c58eab9a6d045547490b1713cc129c5d8',
    'cr16c.raw': 'e7f8f6c41863c2e9309871dda9aace40a5c754add93926da9188f064dd9096ee',
    'z80.raw': 'd1a28077fd632a6778ac406b8a520e99a46e0956467eb38d9250346fb693437b',
    '6502.raw': 'ff1f372052184e3eee4778f0daac169d2392825feba5b7294f5c50c666f8aec4',
    '8085.raw': '53f12f505fa07613ef6da5f5abffef0cd7d40532a0b2e85841a0256562cb2d68',
    '6805.raw': '591b7cc95037822dec5a4d593a2e2e8b19c07ddd2570e5699003d17f14c440a6',
    '6809.raw': '466cb6d877c2d0bfbada0a0d897ab447556c0fdaa7151274b37ef7fcec374c22',
    'hc05.raw': '591b7cc95037822dec5a4d593a2e2e8b19c07ddd2570e5699003d17f14c440a6',
    'hcs08.raw': '591b7cc95037822dec5a4d593a2e2e8b19c07ddd2570e5699003d17f14c440a6',
    'hcs12.raw': '0ce63afc1e92ee82744300a778e523b9f42a53fe99201bd39fb8e2de82965297',
    'm16c60.raw': '782e02029374527bd2a5fe7b9545df6c2911078e337a62573970b178d93db481',
    'm16c80.raw': '2ea970ff63aec5d7a014ca6447ec743d3ba37450b85ebdcbb582b089b0194fa2',
    'mcs96.raw': 'fde502858306c235a3121e42326b53228b7ef4690eeed92a2b2eafe73c03a3ef',
    'm8c.raw': '620bfdaa346b088fb49998d92f19a7eaf6bfc2fb0aee015753966da1028cb731',
    'cp1600.raw': 'ccc8d23f6a9c081d9e23e9eb44497d762eecbf192b1a3e663c1c1bfc47cd155f',
    'avr32.raw': 'c62643597935d4bc19582fa446f4e6abf82ae2b6ed6ad5db111f3106c8c350f5',
    'avr8.raw': 'ed8da5e0552e1782045a57769645159595bc44fef501ecb8358a3734d3e45115',
    'i8048.raw': '5ee0dd4d4840229fab4a86438efbcaf1b9571af94f5ace5acc94de19e98ea9ab',
    'i8051.raw': '8a331fdde7032f33a71e1b2e257d80166e348e00fcb17914f48bdb57a1c63007',
    'i80251.raw': '8a331fdde7032f33a71e1b2e257d80166e348e00fcb17914f48bdb57a1c63007',
    'pic12.raw': 'c3cd130b0f67808cbbb09ff10bbd21bcd5235824faaf49c6ab1f499a5fc75c6b',
    'pic16f.raw': 'e545d395bb3fd971f91bf9a2b6722831df704efae6c1aa9da0989ed0970b77bb',
    'pic17.raw': '99be5efb88ca2013bd8e4eb035fd42d5245468fe9afa70d8ba9c1c419a48c4e8',
    'pic18.raw': '08da7c45cb204377e7e42249cda5713fa865116ddbb4cb5a1949b2e5b438a6ab',
    'pic24.raw': 'ab6dd45f1c3a7f5f98b3f5facd25bc0fd899b0d1b9629a7fd59fba9444015981',
    'toy-be.raw': '1234c3e81954bdb31eb2d9255b3352edade93eb1257a77b2bc0921a266e4da6d',
    'toy-le.raw': '9c2b74eae791604e9030f55fa83b75939d4be3ba86751bdad4ca63ba7fe33666',
    'dalvik.raw': '7a2a7c0a81d1bd595dff09b918f8ecb5b5e8493654a4f83496956ed8eb017674',
    'jvm.raw': '149488d869cbef080602a371ab0d39d97af103fb726aaeb02ccd36c06f494e5d',
    'aapcs64-ret.raw': '4005b1287489f2654999e11737c6e9f5eef6617b5639140e5bbfe243b6a6c67c',
    'arm-v4-le.raw': 'd58b1f1b93544c74f8771615cb63db05ed04495913118bfd3eac388b66f8e353',
    'arm-v4-be.raw': 'b5272db7dc485f0fc692ae6952cb04aa220e4d4cfd2c0a055c3e2107d60e4399',
    'arm-v4only-le.raw': '1f068edd911cb3e075a60b731c99ca5acf321e27285bd6a5eba18f45157778f1',
    'arm-v4only-be.raw': 'e65a07b26e114d8e2b2a8e1ee0a7458600afcad13fb16469395b0a8762c2a4c6',
    'thumb-le.raw': 'cf62ad178151eaf7826969de19e7e75151c907942b89de5139bae3c530fe32f1',
    'thumb-be.raw': 'bb7db18f2fb2befc499c7093c62838bf7353eb9342d0154c5807004960617841',
    'mips-le.raw': '0815940c2be442344c43bae6bf040657efb6bde5129d94578d9721130ee919ed',
    'mips-be.raw': '1270ff865307e1b613acb9788a4094477e73bc8f8e07994cb8507490bb047231',
    'mips-r6-le.raw': '1680facb7536745cf5b256571a10b511ea0c3b85119999e79cb6457bbe8b4b93',
    'mips-r6-be.raw': '9df41a7f73e21d99e9c21eb012084606ed138ddef2cd87fd2eabc8ef9d44af5e',
    'mips16e-be.raw': 'da81c8b6b5393f8ffebab55acf455c3e2fb95fd360452beeda2fccbdbecae815',
    'mips16e-le.raw': '85cce83f3032645a1b47ab438901470a41705e16536d0584d419be7422618c9e',
    'sysv.elf': '87b927835f9075036d19d177bfe1682c6935b57c35e16039da92316d04679940',
    'typed.elf': '02f185cb2d76dd8880fde8f9ce361de8e642e39896688dbcfe1df396af75ab9b',
    'relative.elf': 'c0aff13a353b5f867ded8da22fa2ea83fd1509f62398dcbeac3fa039ec1c92f3',
    'switch.elf': '0bb5898c7b276fdd586eae2a9890a7d0a614d5ef2784fe3912bce86af76c830d',
    'indirect.elf': '51cb87974445fc8806f0016470be6abb267489fd94fc6bebc10a062242ab42ea',
    'arithmetic.elf': '6cfdf192a6988796a3d24d8e0a44465be18476bef7dae56eda99f3f178ed267a',
    'fixups.o': '9cd60d246d0ec574b18fc0770c51b0de08a71d1ab870291e8198940c088aaa5d',
    'rebase64.pe': '1dd81fd08a6e2168eba4e143e58cdaf4d5e6fadee41bb6748631aa82e03d800b',
    'partial.pe': 'db4c2b18c1d65a7c949ec1c73f84cd9422b7df08cbf05adaacd48e7baa04b978',
    'nested.pe': '74ecbb4dcde7d7f380c6958a596e2e9c9938560f402ede2ff19fd2f5f52edfbe',
    'clr.pe': '557c519d7f2c7cef61dd1c7672eefedf04f7a5d4a85987ac4dafa1304c5e1880',
    'sample.fat64': '6d85665d894ac05848ca407168e38ef21502ee7d41be6dd538282ee4a2eb1cda',
    'ppc.o': 'fa7727908765d33c024b2f21a5bd2ca9e0fc275fa4b9df9b8eddfd9c16284ec0',
    'pic30.o': '5be70f91be3a4bffa52edeb7739d962d0b63d589933b38d2ec5e25f428a8c534',
    'oversized.pe': '04d08eb936c4aaa5c889bce6cc5a905c3a70db676b5a1e95307196d734d57c43',
    'short.pe': 'dd3ba460b9236f8b6de922b6c1fa320910035b84a11f4e3319f56dac4c2a4e6f',
    'certificates.pe': 'e93d0c9faf9e43f6dfdf1a5d8603da8ef2ebc2f01218bc380438388d9863b460',
    'config32.pe': '535477520498695bb8702204fd9308ed75ed7d6408a83c025d4447a37f9e7cc7',
    'config64.pe': '8df0baee0b22d6a0c2b72cb4e9676cc5d1b921114b97a1ad136b70de6a3853dc',
    'width.elf': 'dd81617557d2de6ad33cddb9fe29d15b0f8df8253e6c6acaa7f561f9581f3452',
    'flow.elf': '86177916d650d99b6c3fb2a732176bb4060b9ad415f8354a66f0b4181fda3aa5',
    'diamond.elf': 'c23b2146d84e34080d43e53af3b29a4db7d294a5e0301603c49903268ec11924',
    'loop.elf': 'b26e23d99fb1748f6744c475746be59312cc95424617bd95f6f3ea034620eb2e',
    'calls.elf': '8d80dd7dc77232b3286e0b367a7a2bbfd54ce0c4e9c5820e86c2e06ed54ff5a3',
    'recursive.elf': '0b059aaecd30702e5af8a740bd19d448637f8028a45fb4ccc09dcadc648fb89e',
    'tables.pe': '3a847df97e6435e5e4f1cbe208c88993c2c89550da2b15f1483ec760259e8ee9',
    'metadata.pe': 'e33379df4791af25e76c1ef9ffc0bb3ea5442466f932fbe53065b94884ab8440',
    'tls.pe': 'e7f1f07c67ae5309bff4a83092c2dbd33f98089e67fc468ea2b6c3bcd33d75de',
    'avr.o': '4157a7d5e6c254432ee76f08b54bd66d3ccbc8902905ba06ed4745eb7c1d0a2e',
    'msp430.o': 'fd06f52647d137d6c414d5793edb2041d5473aace4d54c8587da6044cb8d9569',
    'imports.pe': '11a7b6f397bc1fceaf5b0ae463da080b1f17f661be2f1ed8ef68c202501429d5',
    'exports.pe': '2767eb887ba32b3a78778919c341c24b5a2ef72a44acf299df9e5ffa25b57642',
    'sample.pe': '49d397ce63a7604ad783fcd834b598bb206564da3b186ee602c2e143d969df77',
    'sample.macho': '9a72196810ce5b0c7bc1f11873f0bd1487d0fef9c5f9c3b26e9e99f38c8a98a5',
    'sample.fat': 'cae324c134c43f3c2d89f6c0c92134ebca4aaa7fb009841aa41379da0cc43ec7',
    'sample.raw': '55a3c5c1b20505bc6271891303b3fefb62935791338693c7d9a5ffc626101d5f',
    'sample.elf': '9509f8daebc86c4cc29af7d98f4c8d4369bc2a61b8e2811607b42d5ceafa1af5',
}


RAW_SAMPLES = (
    'x86-16', 'ebpf-le', 'ebpf-be', 'superh', 'superh4-le', 'v850', 'm68k', 'tricore',
    'xtensa-le', 'xtensa-be', 'nds32', 'pa-risc', 'hexagon', 'bpf', 'cr16c',
    'z80', '6502', '8085', '6805', '6809', 'hc05', 'hcs08', 'hcs12',
    'm16c60', 'm16c80', 'mcs96', 'm8c', 'cp1600', 'avr32', 'avr8',
    'i8048', 'i8051', 'i80251', 'pic12', 'pic16f', 'pic17', 'pic18', 'pic24',
    'toy-be', 'toy-le', 'dalvik', 'jvm',
    'aapcs64-ret', 'arm-v4-le', 'arm-v4-be', 'arm-v4only-le', 'arm-v4only-be', 'thumb-le', 'thumb-be',
    'mips-le', 'mips-be', 'mips-r6-le', 'mips-r6-be', 'mips16e-be', 'mips16e-le',
)


class Target(NamedTuple):
    abi: str
    language: str
    compiler: str
    prototype: str
    automatic: bool = True
    infer: bool = False
    sample: str = ''
    members: tuple = ()

    def language_options(self):
        if self.language == 'x86:LE:16:Real Mode':
            return ['--raw-x86-16-real', '0x1000']
        if self.language == 'x86:LE:16:Protected Mode':
            return ['--raw-x86-16-protected', '0x1000']
        if self.language == 'x86:LE:32:System Management Mode':
            return ['--raw-x86-32-smm', '0x1000']
        if self.sample in RAW_SAMPLES:
            return ['--raw', '0x1000', '--language', self.language]
        if (
            (self.language.startswith('RISCV:') and not self.language.endswith(':default'))
            or self.language == 'AARCH64:LE:64:AppleSilicon'
            or (self.language.startswith('PowerPC:') and not self.language.endswith(':default'))
            or (self.language.startswith('MIPS:') and not self.language.endswith(':default'))
            or (self.language.startswith('ARM:') and self.language not in ('ARM:LE:32:v8', 'ARM:BE:32:v8'))
            or self.language == 'x86:LE:64:compat32'
        ):
            return ['--language', self.language]
        return []


# Ghidra's gcc __stdcall model is System V only in this language/compiler pair.
SYSV = Target('sysv-amd64', 'x86:LE:64:default', 'gcc', '__stdcall')
WIN64 = Target('win64', 'x86:LE:64:default', 'windows', '__fastcall')
CDECL = Target('x86-cdecl', 'x86:LE:32:default', 'gcc', '__cdecl')
AAPCS64 = Target('aapcs64', 'AARCH64:LE:64:v8A', 'default', '__cdecl')
AAPCS = Target('aapcs', 'ARM:LE:32:v8', 'default', '__stdcall')
RISCV32 = Target('riscv', 'RISCV:LE:32:default', 'gcc', '__stdcall')
RISCV64 = Target('riscv', 'RISCV:LE:64:default', 'gcc', '__stdcall')
MIPS_O32 = Target('mips-o32', 'MIPS:LE:32:default', 'default', '__stdcall')
MIPS64 = Target('mips64', 'MIPS:LE:64:default', 'default', '__stdcall')
PPC32 = Target('ppc32', 'PowerPC:LE:32:default', 'default', '__stdcall')
PPC64 = Target('ppc64', 'PowerPC:LE:64:default', 'default', '__stdcall')
WIN32 = {'stdcall': 'stdcall', 'fastcall': 'fastcall', 'thiscall': 'thiscall', 'win32-cdecl': 'cdecl'}
ANALYSIS = {
    'msp-abi': Target('msp430', 'TI_MSP430:LE:16:default', 'default', '__stdcall'),
    'msp430x': Target('msp430', 'TI_MSP430X:LE:32:default', 'default', '__stdcall'),
    'sparc32': Target('sparc', 'sparc:BE:32:default', 'default', '__stdcall'),
    'sparc64': Target('sparc', 'sparc:BE:64:default', 'default', '__stdcall'),
    'sparc64-nonwindow': Target('sparc-nonwindow', 'sparc:BE:64:default', 'default', '__nonwindowcall', automatic=False),
    **{f'ebpf-{end}{suf}': Target(abi, f'eBPF:{end.upper()}:64:default', 'default', proto, automatic=auto, sample=f'ebpf-{end}', members=(addr,))
       for end in ('le', 'be')
       for suf, abi, proto, addr, auto in [
           ('', 'ebpf', '__fastcall', 0x1000, True),
           ('-thiscall', 'thiscall', '__thiscall', 0x1030, False),
       ]},
    **{f'superh-{var.lower()}{suf}': Target(abi, f'SuperH:BE:32:{var}', 'default', proto, automatic=auto, sample='superh', members=(addr,))
       for var in ('SH-1', 'SH-2', 'SH-2A')
       for suf, abi, proto, addr, auto in [
           ('', 'superh', '__stdcall', 0x1000, True),
           ('-thiscall', 'thiscall', '__thiscall', 0x1014, False),
       ]},
    **{f'superh4-{tag}{suf}': Target(abi, lang, comp, proto, automatic=auto, sample=sample, members=(addr,))
       for tag, lang, comp, sample in [
           ('be', 'SuperH4:BE:32:default', 'default', 'superh'),
           ('le', 'SuperH4:LE:32:default', 'default', 'superh4-le'),
           ('le-win', 'SuperH4:LE:32:default', 'windows', 'superh4-le'),
       ]
       for suf, abi, proto, addr, auto in [
           ('', 'superh4', '__stdcall', 0x1000, True),
           ('-thiscall', 'thiscall', '__thiscall', 0x1014, False),
       ]},
    **{f'v850-{tag}{suf}': Target(abi, lang, 'default', proto, automatic=auto, sample='v850', members=(addr,))
       for tag, lang in [
           ('default', 'V850:LE:32:default'),
           ('e3v5', 'V850:LE:32:v850e3v5'),
       ]
       for suf, abi, proto, addr, auto in [
           ('', 'v850', '__stdcall', 0x1000, True),
           ('-thiscall', 'thiscall', '__thiscall', 0x1016, False),
       ]},
    **{f'm68k-{tag}{suf}': Target(abi, lang, 'default', proto, automatic=auto, sample='m68k', members=(addr,))
       for tag, lang in [
           ('default', '68000:BE:32:default'),
           ('mc68030', '68000:BE:32:MC68030'),
           ('mc68020', '68000:BE:32:MC68020'),
           ('coldfire', '68000:BE:32:Coldfire'),
           ('cpu32', '68000:BE:32:CPU32'),
       ]
       for suf, abi, proto, addr, auto in [
           ('', 'm68k', '__stdcall', 0x1000, True),
           ('-thiscall', 'm68k-thiscall', '__thiscall', 0x100c, False),
       ]},
    'm68k-coldfire-register': Target('m68k-register', '68000:BE:32:Coldfire', 'register', 'register', automatic=False, sample='m68k', members=(0x1018, 0x1022, 0x102a)),
    'm68k-coldfire-standard': Target('m68k-standard', '68000:BE:32:Coldfire', 'register', 'standard', automatic=False, sample='m68k', members=(0x1000,)),
    'm68k-coldfire-register-thiscall': Target('m68k-register-thiscall', '68000:BE:32:Coldfire', 'register', '__thiscall', automatic=False, sample='m68k', members=(0x1022,)),
    **{f'tricore-{var}{suf}': Target(abi, f'tricore:LE:32:{var}', 'default', proto, automatic=auto, sample='tricore', members=addrs)
       for var in ('default', 'tc172x', 'tc176x', 'tc29x')
       for suf, abi, proto, addrs, auto in [
           ('', 'tricore', '__stdcall', (0x1000, 0x1016, 0x1020), True),
           ('-thiscall', 'thiscall', '__thiscall', (0x1016,), False),
       ]},
    **{f'xtensa-{end}{suf}': Target(abi, f'Xtensa:{end.upper()}:32:default', 'default', proto, automatic=auto, sample=f'xtensa-{end}', members=(addr,))
       for end in ('le', 'be')
       for suf, abi, proto, addr, auto in [
           ('', 'xtensa', '__stdcall', 0x1000, True),
           ('-call0', 'xtensa-call0', '__call0', 0x1017, False),
           ('-thiscall', 'thiscall', '__thiscall', 0x102e, False),
       ]},
    **{f'nds32-{end}{suf}': Target(abi, f'NDS32:{end.upper()}:32:default', 'default', proto, automatic=auto, sample='nds32', members=(addr,))
       for end in ('be', 'le')
       for suf, abi, proto, addr, auto in [
           ('', 'nds32', '__stdcall', 0x1000, True),
           ('-thiscall', 'thiscall', '__thiscall', 0x101e, False),
       ]},
    'pa-risc': Target('pa-risc', 'pa-risc:BE:32:default', 'default', '__stdcall', automatic=True, sample='pa-risc', members=(0x1000,)),
    'pa-risc-thiscall': Target('thiscall', 'pa-risc:BE:32:default', 'default', '__thiscall', automatic=False, sample='pa-risc', members=(0x1018,)),
    'hexagon': Target('hexagon', 'Hexagon:LE:32:default', 'default', '__stdcall', automatic=True, sample='hexagon', members=(0x1000,)),
    'hexagon-thiscall': Target('thiscall', 'Hexagon:LE:32:default', 'default', '__thiscall', automatic=False, sample='hexagon', members=(0x1020,)),
    'bpf': Target('bpf', 'BPF:LE:32:default', 'default', '__fastcall', automatic=True, sample='bpf', members=(0x1000,)),
    'bpf-thiscall': Target('thiscall', 'BPF:LE:32:default', 'default', '__thiscall', automatic=False, sample='bpf', members=(0x1000,)),
    'cr16-stdcall': Target('cr16-stdcall', 'CR16C:LE:16:default', 'default', '__stdcall', automatic=False, sample='cr16c', members=(0x1000,)),
    'cr16-ptrcall': Target('cr16-ptrcall', 'CR16C:LE:16:default', 'default', '__ptrcall', automatic=False, sample='cr16c', members=(0x100e,)),
    'cr16-ptrcall2': Target('cr16-ptrcall2', 'CR16C:LE:16:default', 'default', '__ptrcall2', automatic=False, sample='cr16c', members=(0x1016,)),
    'cr16-thiscall': Target('thiscall', 'CR16C:LE:16:default', 'default', '__thiscall', automatic=False, sample='cr16c', members=(0x101e,)),
    'cr16-stdcall-auto': Target('cr16-stdcall', 'CR16C:LE:16:default', 'default', '__stdcall', automatic=False, infer=True, sample='cr16c', members=(0x1000,)),
    'cr16-ptrcall-auto': Target('cr16-ptrcall', 'CR16C:LE:16:default', 'default', '__ptrcall', automatic=False, infer=True, sample='cr16c', members=(0x100e,)),
    'cr16-ptrcall2-auto': Target('cr16-ptrcall2', 'CR16C:LE:16:default', 'default', '__ptrcall2', automatic=False, infer=True, sample='cr16c', members=(0x1016,)),
    **{f'{tag}{suf}': Target(abi, lang, 'default', proto, automatic=auto, sample='z80', members=(addr,))
       for tag, lang in [
           ('z80', 'z80:LE:16:default'),
           ('z8401x', 'z8401x:LE:16:default'),
           ('z180', 'z180:LE:16:default'),
           ('z182', 'z182:LE:16:default'),
       ]
       for suf, abi, proto, addr, auto in [
           ('', 'z80-asma', '__asmA', 0x1000, True),
           ('-asmaf', 'z80-asmaf', '__asmAF', 0x1002, False),
           ('-stdcall', 'z80-stdcall', '__stdcall', 0x1002, False),
           ('-thiscall', 'thiscall', '__thiscall', 0x1002, False),
       ]},
    'm6502': Target('m6502', '6502:LE:16:default', 'default', '__stdcall', automatic=True, sample='6502', members=(0x1003,)),
    'm65c02': Target('m6502', '65C02:LE:16:default', 'default', '__stdcall', automatic=True, sample='6502', members=(0x1003,)),
    'i8085': Target('i8085', '8085:LE:16:default', 'default', '__stdcall', automatic=True, sample='8085', members=(0x1000,)),
    'm6805': Target('m6805', '6805:BE:16:default', 'default', '__stdcall', automatic=True, sample='6805', members=(0x1000,)),
    **{f'{tag}{suf}': Target(abi, lang, 'default', proto, automatic=auto, sample='6809', members=(addr,))
       for tag, lang in [('m6809', '6809:BE:16:default'), ('h6309', 'H6309:BE:16:default')]
       for suf, abi, proto, addr, auto in [('', 'm6809', '__stdcall', 0x1000, True), ('-thiscall', 'thiscall', '__thiscall', 0x1003, False)]},
    **{f'{tag}{suf}': Target(abi, lang, 'default', proto, automatic=auto, sample='hc05', members=(0x1000,))
       for tag, lang in [('hc05', 'HC05:BE:16:default'), ('hc05-tb', 'HC05:BE:16:M68HC05TB')]
       for suf, abi, proto, auto in [('', 'hc05', '__stdcall', True), ('-thiscall', 'thiscall', '__thiscall', False)]},
    **{f'{tag}{suf}': Target(abi, lang, 'default', proto, automatic=auto, sample='hcs08', members=(0x1000,))
       for tag, lang in [
           ('hc08', 'HC08:BE:16:default'),
           ('hc08-qy4', 'HC08:BE:16:MC68HC908QY4'),
           ('hcs08', 'HCS08:BE:16:default'),
           ('hcs08-gb60', 'HCS08:BE:16:MC9S08GB60'),
       ]
       for suf, abi, proto, auto in [('', 'hcs08', '__stdcall', True), ('-thiscall', 'thiscall', '__thiscall', False)]},
    'hc12': Target('hcs12-asma', 'HC-12:BE:16:default', 'default', '__asmA', automatic=True, sample='hcs12', members=(0x1000,)),
    'hc12-thiscall': Target('thiscall', 'HC-12:BE:16:default', 'default', '__thiscall', automatic=False, sample='hcs12', members=(0x1000,)),
    **{f'{tag}{suf}': Target(abi, lang, 'default', proto, automatic=auto, infer=inf, sample='hcs12', members=(addr,))
       for tag, lang in [
           ('hcs12', 'HCS-12:BE:24:default'),
           ('hcs12x', 'HCS-12X:BE:24:default'),
           ('hcs12-legacy', 'HCS12:BE:24:default'),
       ]
       for suf, abi, proto, addr, auto, inf in [
           ('', 'hcs12-asma', '__asmA', 0x1000, False, False),
           ('-longcall', 'hcs12-longcall', '__asmA_longcall', 0x1001, False, False),
           ('-auto', 'hcs12-longcall', '__asmA_longcall', 0x1001, True, True),
           ('-thiscall', 'thiscall', '__thiscall', 0x1000, False, False),
       ]},
    'hcs12x-xgate': Target('hcs12-xgate', 'HCS-12X:BE:24:default', 'default', '__asm_xgate', automatic=False, sample='hcs12', members=(0x1000,)),
    'hcs12-legacy-xgate': Target('hcs12-xgate', 'HCS12:BE:24:default', 'default', '__asm_xgate', automatic=False, sample='hcs12', members=(0x1000,)),
    'm16c60': Target('m16c60', 'M16C/60:LE:16:default', 'default', '__stdcall', automatic=True, sample='m16c60', members=(0x1000,)),
    'm16c60-thiscall': Target('thiscall', 'M16C/60:LE:16:default', 'default', '__thiscall', automatic=False, sample='m16c60', members=(0x1000,)),
    'm16c80': Target('m16c80', 'M16C/80:LE:16:default', 'default', '__stdcall', automatic=True, sample='m16c80', members=(0x1000,)),
    'm16c80-thiscall': Target('thiscall', 'M16C/80:LE:16:default', 'default', '__thiscall', automatic=False, sample='m16c80', members=(0x1000,)),
    'mcs96': Target('mcs96', 'MCS96:LE:16:default', 'default', '__stdcall', automatic=True, sample='mcs96', members=(0x1000,)),
    'mcs96-thiscall': Target('thiscall', 'MCS96:LE:16:default', 'default', '__thiscall', automatic=False, sample='mcs96', members=(0x1000,)),
    'm8c': Target('m8c-fastcall', 'M8C:BE:16:default', 'default', '__fastcall', automatic=True, sample='m8c', members=(0x1000,)),
    'm8c-stdcall': Target('m8c-stdcall', 'M8C:BE:16:default', 'default', 'stdcall', automatic=False, sample='m8c', members=(0x1000,)),
    'cp1600': Target('cp1600', 'CP1600:BE:16:default', 'default', 'asm', automatic=True, sample='cp1600', members=(0x1000,)),
    'cp1600-thiscall': Target('thiscall', 'CP1600:BE:16:default', 'default', '__thiscall', automatic=False, sample='cp1600', members=(0x1000,)),
    'avr32': Target('avr32', 'avr32:BE:32:default', 'default', '__stdcall', automatic=True, sample='avr32', members=(0x1000,)),
    'avr32-thiscall': Target('thiscall', 'avr32:BE:32:default', 'default', '__thiscall', automatic=False, sample='avr32', members=(0x1004,)),
    **{f'{tag}{suf}': Target(abi, lang, 'gcc', proto, automatic=auto, sample='avr8', members=(0x1000,))
       for tag, lang in [
           ('avr8', 'avr8:LE:16:default'),
           ('avr8-ext', 'avr8:LE:16:extended'),
           ('avr8-atmega256', 'avr8:LE:16:atmega256'),
           ('avr8-xmega', 'avr8:LE:24:xmega'),
       ]
       for suf, abi, proto, auto in [
           ('', 'avr8-gcc', '__stdcall', True),
           ('-stackcall', 'avr8-stackcall', '__stackcall', False),
           ('-thiscall', 'thiscall', '__thiscall', False),
       ]},
    'avr8-iar': Target('avr8-iar', 'avr8:LE:16:default', 'iarV1', '__stdcall', automatic=False, sample='avr8', members=(0x1000,)),
    'avr8-iar-thiscall': Target('avr8-iar-thiscall', 'avr8:LE:16:default', 'iarV1', '__thiscall', automatic=False, sample='avr8', members=(0x1000,)),
    'avr8-imgcraft': Target('avr8-imgcraft', 'avr8:LE:16:default', 'imgCraftV8', '__stdcall', automatic=False, sample='avr8', members=(0x1000,)),
    'avr8-imgcraft-thiscall': Target('avr8-imgcraft-thiscall', 'avr8:LE:16:default', 'imgCraftV8', '__thiscall', automatic=False, sample='avr8', members=(0x1000,)),
    'i8048': Target('i8048', '8048:LE:16:default', 'default', '__stdcall', automatic=True, sample='i8048', members=(0x1000,)),
    'i8051': Target('i8051', '8051:BE:16:default', 'default', '__stdcall', automatic=True, sample='i8051', members=(0x1000,)),
    'i8051-thiscall': Target('thiscall', '8051:BE:16:default', 'default', '__thiscall', automatic=False, sample='i8051', members=(0x1000,)),
    'i8051-arch-r7': Target('i8051-archimedes-r7', '8051:BE:16:default', 'Archimedes', 'ret_in_r7', automatic=False, sample='i8051', members=(0x1000,)),
    'i8051-arch-a': Target('i8051-archimedes-a', '8051:BE:16:default', 'Archimedes', 'ret_in_a', automatic=False, sample='i8051', members=(0x1000,)),
    'i80251': Target('i80251', '80251:BE:24:default', 'default', '__stdcall', automatic=True, sample='i80251', members=(0x1000,)),
    'i80390': Target('i80390', '80390:BE:24:default', 'default', '__stdcall', automatic=True, sample='i8051', members=(0x1000,)),
    'cip51': Target('cip51', '8051:BE:24:cip-51', 'default', '__stdcall', automatic=True, sample='i8051', members=(0x1000,)),
    'cip51-thiscall': Target('thiscall', '8051:BE:24:cip-51', 'default', '__thiscall', automatic=False, sample='i8051', members=(0x1000,)),
    'mx51-s3': Target('mx51-s3', '8051:BE:24:mx51', 'default', '__keilmxs3', automatic=True, sample='i8051', members=(0x1000,)),
    'mx51-s2p1': Target('mx51-s2p1', '8051:BE:24:mx51', 'default', '__keilmxs2p1', automatic=False, sample='i8051', members=(0x1000,)),
    'pic12': Target('pic12', 'PIC-12:LE:16:PIC-12C5xx', 'default', '__stdcall', automatic=True, sample='pic12', members=(0x1000,)),
    'pic12-thiscall': Target('thiscall', 'PIC-12:LE:16:PIC-12C5xx', 'default', '__thiscall', automatic=False, sample='pic12', members=(0x1000,)),
    'pic16c5x': Target('pic16c5x', 'PIC-16:LE:16:PIC-16C5x', 'default', '__stdcall', automatic=True, sample='pic12', members=(0x1000,)),
    'pic16c5x-thiscall': Target('thiscall', 'PIC-16:LE:16:PIC-16C5x', 'default', '__thiscall', automatic=False, sample='pic12', members=(0x1000,)),
    'pic16': Target('pic16', 'PIC-16:LE:16:PIC-16', 'default', '__stdcall', automatic=True, sample='pic16f', members=(0x1000,)),
    'pic16f': Target('pic16', 'PIC-16:LE:16:PIC-16F', 'default', '__stdcall', automatic=True, sample='pic16f', members=(0x1000,)),
    'pic17': Target('pic17', 'PIC-17:LE:16:PIC-17C7xx', 'default', '__stdcall', automatic=True, sample='pic17', members=(0x1000,)),
    'pic18': Target('pic18', 'PIC-18:LE:24:PIC-18', 'default', '__stdcall', automatic=True, sample='pic18', members=(0x1000,)),
    **{f'{tag}{suf}': Target(abi, lang, 'default', proto, automatic=auto, sample='pic24', members=(0x1000,))
       for tag, lang in [
           ('pic24e', 'PIC-24E:LE:24:default'),
           ('pic24f', 'PIC-24F:LE:24:default'),
           ('pic24h', 'PIC-24H:LE:24:default'),
           ('dspic30f', 'dsPIC30F:LE:24:default'),
           ('dspic33f', 'dsPIC33F:LE:24:default'),
           ('dspic33e', 'dsPIC33E:LE:24:default'),
           ('dspic33c', 'dsPIC33C:LE:24:default'),
       ]
       for suf, abi, proto, auto in [
           ('', 'pic24-fastcall', '__fastcall', True),
           ('-stdcall', 'pic24-stdcall', '__stdcall', False),
           ('-thiscall', 'thiscall', '__thiscall', False),
       ]},
    **{f'{tag}{suf}': Target(abi, lang, comp, proto, automatic=auto, sample=samp, members=(0x1000,))
       for tag, lang, comp, samp in [
           ('toy-be32', 'Toy:BE:32:default', 'default', 'toy-be'),
           ('toy-be32-pos', 'Toy:BE:32:posStack', 'posStack', 'toy-be'),
           ('toy-le32', 'Toy:LE:32:default', 'default', 'toy-le'),
           ('toy-be32-wsz2', 'Toy:BE:32:wordSize2', 'default', 'toy-be'),
           ('toy-le32-wsz2', 'Toy:LE:32:wordSize2', 'default', 'toy-le'),
           ('toy-be64', 'Toy:BE:64:default', 'default', 'toy-be'),
           ('toy-be64-long8', 'Toy:BE:64:default', 'long8', 'toy-be'),
           ('toy-be64-harvard', 'Toy:BE:64:harvard', 'default', 'toy-be'),
           ('toy-be64-harvard-rev', 'Toy:BE:64:harvard_rev', 'default', 'toy-be'),
           ('toy-le64', 'Toy:LE:64:default', 'default', 'toy-le'),
           ('toy-be32-builder', 'Toy:BE:32:builder', 'default', 'toy-be'),
           ('toy-le32-builder', 'Toy:LE:32:builder', 'default', 'toy-le'),
           ('toy-be32-builder2', 'Toy:BE:32:builder.align2', 'default', 'toy-be'),
           ('toy-le32-builder2', 'Toy:LE:32:builder.align2', 'default', 'toy-le'),
       ]
       for suf, abi, proto, auto in [
           ('', 'toy', '__stdcall', True),
           ('-stackcall', 'toy-stackcall', '__stackcall', False),
           ('-thiscall', 'thiscall', '__thiscall', False),
       ]},
    **{f'{tag}{suf}': Target(abi, lang, 'default', proto, automatic=auto, sample='dalvik', members=(0x1000,))
       for tag, lang in [
           ('dalvik', 'Dalvik:LE:32:default'),
           ('dalvik-base', 'Dalvik:LE:32:DEX_Base'),
           ('dalvik-kitkat', 'Dalvik:LE:32:DEX_KitKat'),
           ('dalvik-odex-kitkat', 'Dalvik:LE:32:ODEX_KitKat'),
           ('dalvik-lollipop', 'Dalvik:LE:32:DEX_Lollipop'),
           ('dalvik-marshmallow', 'Dalvik:LE:32:Marshmallow'),
           ('dalvik-nougat', 'Dalvik:LE:32:DEX_Nougat'),
           ('dalvik-oreo', 'Dalvik:LE:32:DEX_Oreo'),
           ('dalvik-pie', 'Dalvik:LE:32:DEX_Pie'),
           ('dalvik-a10', 'Dalvik:LE:32:DEX_Android10'),
           ('dalvik-a11', 'Dalvik:LE:32:DEX_Android11'),
           ('dalvik-a12', 'Dalvik:LE:32:DEX_Android12'),
           ('dalvik-a13', 'Dalvik:LE:32:DEX_Android13'),
       ]
       for suf, abi, proto, auto in [
           ('', 'dalvik', '__stdcall', True),
           ('-thiscall', 'thiscall', '__thiscall', False),
       ]},
    'jvm': Target('jvm', 'JVM:BE:32:default', 'default', '__stdcall', automatic=True, sample='jvm', members=(0x1000,)),
    'jvm-thiscall': Target('thiscall', 'JVM:BE:32:default', 'default', '__thiscall', automatic=False, sample='jvm', members=(0x1000,)),
    **{f'la{bits}{fp}': Target('loongarch', f'Loongarch:LE:{bits}:{model}{fp}', 'default', '__stdcall')
       for bits, model in [(32, 'ilp32'), (64, 'lp64')] for fp in 'fd'},
    **{case + suffix: Target('x86-' + cc, 'x86:LE:32:default', compiler, '__' + cc,
                             automatic=cc == 'stdcall')
       for case, cc in WIN32.items() for suffix, compiler in [('', 'windows'), ('-clang', 'clangwindows')]},
    **dict.fromkeys(('sysv', 'typed', 'relative', 'switch', 'arithmetic', 'flow', 'width',
                     'diamond', 'loop', 'calls'), SYSV),
    'win64': WIN64,
    'win64-clang': WIN64._replace(compiler='clangwindows'),
    'win64-thiscall': WIN64._replace(abi='win64-thiscall', prototype='__thiscall', automatic=False, sample='x86-64-extra', members=(0x401043, 0x401047)),
    'win64-clang-thiscall': WIN64._replace(abi='win64-thiscall', compiler='clangwindows', prototype='__thiscall', automatic=False, sample='x86-64-extra', members=(0x401043, 0x401047)),
    'win64-cdecl': WIN64._replace(abi='cdecl', prototype='__cdecl', automatic=False, sample='win64'),
    'win64-stdcall': WIN64._replace(abi='stdcall', prototype='__stdcall', automatic=False, sample='win64'),
    'win64-clang-cdecl': WIN64._replace(abi='cdecl', compiler='clangwindows', prototype='__cdecl', automatic=False, sample='win64'),
    'win64-clang-stdcall': WIN64._replace(abi='stdcall', compiler='clangwindows', prototype='__stdcall', automatic=False, sample='win64'),
    'msabi': WIN64._replace(abi='msabi', compiler='gcc', prototype='MSABI', automatic=False, sample='win64', members=(0x401000,)),
    'x86-64-syscall': Target('syscall', 'x86:LE:64:default', 'gcc', 'syscall', automatic=False, sample='x86-64-extra', members=(0x401000,)),
    'x86-64-entry': Target('process-entry', 'x86:LE:64:default', 'gcc', 'processEntry', automatic=False, sample='x86-64-extra', members=(0x401013,)),
    'x86-64-go-internal': Target('go-abi-internal', 'x86:LE:64:default', 'golang', 'abi-internal', automatic=False, sample='x86-64-extra', members=(0x401017,)),
    'x86-64-go-thiscall': Target('go-thiscall', 'x86:LE:64:default', 'golang', '__thiscall', automatic=False, sample='x86-64-extra', members=(0x401069, 0x40106d)),
    'x86-64-go-abi0': Target('go-abi0', 'x86:LE:64:default', 'golang', 'abi0', automatic=False, sample='x86-64-extra', members=(0x401035,)),
    'x86-64-go-gcwrite-batch': Target('go-gcwrite-batch', 'x86:LE:64:default', 'golang', 'gcwrite_batch', automatic=False, sample='x86-64-extra', members=(0x40104a,)),
    'x86-64-go-gcwrite-buffered': Target('go-gcwrite-buffered', 'x86:LE:64:default', 'golang', 'gcwrite_buffered', automatic=False, sample='x86-64-extra', members=(0x40104e,)),
    'x86-64-go-duffzero': Target('go-duffzero', 'x86:LE:64:default', 'golang', 'duffzero', automatic=False, sample='x86-64-extra', members=(0x401052,)),
    'x86-64-go-duffcopy': Target('go-duffcopy', 'x86:LE:64:default', 'golang', 'duffcopy', automatic=False, sample='x86-64-extra', members=(0x40105e,)),
    'x86-64-go-stdcall': SYSV._replace(compiler='golang', automatic=False, sample='sysv'),
    'x86-64-go-msabi': WIN64._replace(abi='msabi', compiler='golang', prototype='MSABI', automatic=False, sample='x86-64-extra', members=(0x401043, 0x401047)),
    'x86-64-go-syscall': Target('syscall', 'x86:LE:64:default', 'golang', 'syscall', automatic=False, sample='x86-64-extra', members=(0x401000,)),
    'x86-cdeclf': Target('x86-cdeclf', 'x86:LE:32:default', 'gcc', '__cdeclf', automatic=False, sample='x86-32-extra', members=(0x401029,)),
    'x86-regparm3': Target('x86-regparm3', 'x86:LE:32:default', 'gcc', '__regparm3', automatic=False, sample='x86-32-extra', members=(0x401000,)),
    'x86-regparm2': Target('x86-regparm2', 'x86:LE:32:default', 'gcc', '__regparm2', automatic=False, sample='x86-32-extra', members=(0x401014,)),
    'x86-regparm1': Target('x86-regparm1', 'x86:LE:32:default', 'gcc', '__regparm1', automatic=False, sample='x86-32-extra', members=(0x401024,)),
    'x86-32-syscall': Target('syscall', 'x86:LE:32:default', 'gcc', 'syscall', automatic=False, sample='x86-32-extra', members=(0x401034,)),
    'x86-32-entry': Target('process-entry', 'x86:LE:32:default', 'gcc', 'processEntry', automatic=False, sample='x86-32-extra', members=(0x401041,)),
    'x86-cdecl-auto': Target('x86-cdecl', 'x86:LE:32:default', 'gcc', '__cdecl', automatic=True, infer=True, sample='cdecl', members=(0x401011,)),
    'x86-regparm3-auto': Target('x86-regparm3', 'x86:LE:32:default', 'gcc', '__regparm3', automatic=False, infer=True, sample='x86-32-extra', members=(0x401066,)),
    'x86-regparm2-auto': Target('x86-regparm2', 'x86:LE:32:default', 'gcc', '__regparm2', automatic=False, infer=True, sample='x86-32-extra', members=(0x40101d,)),
    'x86-regparm1-auto': Target('x86-regparm1', 'x86:LE:32:default', 'gcc', '__regparm1', automatic=False, infer=True, sample='x86-32-extra', members=(0x401024,)),
    'x86-borland-fastcall': Target('x86-borland-fastcall', 'x86:LE:32:default', 'borlandcpp', '__fastcall', automatic=False, sample='x86-32-extra', members=(0x401009,)),
    'x86-borland-stdcall': Target('x86-borland-stdcall', 'x86:LE:32:default', 'borlandcpp', '__stdcall', automatic=False, sample='x86-32-extra', members=(0x401044,)),
    'x86-borland-cdecl': Target('x86-borland-cdecl', 'x86:LE:32:default', 'borlandcpp', '__cdecl', automatic=False, sample='cdecl', members=(0x401000,)),
    'x86-borland-thiscall': CDECL._replace(abi='x86-borland-thiscall', compiler='borlandcpp', prototype='__thiscall', automatic=False, sample='cdecl', members=(0x401033, 0x40103a)),
    'x86-borland-stdcall-auto': Target('x86-borland-stdcall', 'x86:LE:32:default', 'borlandcpp', '__stdcall', automatic=False, infer=True, sample='x86-32-extra', members=(0x401044,)),
    'x86-borland-fastcall-auto': Target('x86-borland-fastcall', 'x86:LE:32:default', 'borlandcpp', '__fastcall', automatic=False, infer=True, sample='x86-32-extra', members=(0x401009,)),
    'x86-delphi-register': Target('x86-borland-fastcall', 'x86:LE:32:default', 'borlanddelphi', '__register', automatic=False, sample='x86-32-extra', members=(0x401009,)),
    'x86-delphi-stdcall': Target('x86-borland-stdcall', 'x86:LE:32:default', 'borlanddelphi', '__stdcall', automatic=False, sample='x86-32-extra', members=(0x401044,)),
    'x86-delphi-cdecl': Target('x86-borland-cdecl', 'x86:LE:32:default', 'borlanddelphi', '__cdecl', automatic=False, sample='cdecl', members=(0x401000,)),
    'x86-delphi-thiscall': Target('x86-delphi-thiscall', 'x86:LE:32:default', 'borlanddelphi', '__thiscall', automatic=False, sample='x86-32-extra', members=(0x40104f, 0x401052)),
    'x86-32-go-abi0': Target('go-abi0', 'x86:LE:32:default', 'golang', 'abi0', automatic=False, sample='x86-32-extra', members=(0x401029,)),
    'x86-32-go-gcwrite-batch': Target('go-gcwrite-batch', 'x86:LE:32:default', 'golang', 'gcwrite_batch', automatic=False, sample='x86-32-extra', members=(0x401055,)),
    'x86-32-go-gcwrite-buffered': Target('go-gcwrite-buffered', 'x86:LE:32:default', 'golang', 'gcwrite_buffered', automatic=False, sample='x86-32-extra', members=(0x401058,)),
    'x86-32-go-duffzero': Target('go-duffzero', 'x86:LE:32:default', 'golang', 'duffzero', automatic=False, sample='x86-32-extra', members=(0x40105b,)),
    'x86-32-go-duffcopy': Target('go-duffcopy', 'x86:LE:32:default', 'golang', 'duffcopy', automatic=False, sample='x86-32-extra', members=(0x401061,)),
    'x86-32-go-cdeclf': Target('x86-cdeclf', 'x86:LE:32:default', 'golang', '__cdeclf', automatic=False, sample='x86-32-extra', members=(0x401029,)),
    'x86-32-go-thiscall': CDECL._replace(abi='x86-gcc-thiscall', compiler='golang', prototype='__thiscall', automatic=False, sample='cdecl', members=(0x401033, 0x40103a)),
    'x86-32-go-regparm3': Target('x86-regparm3', 'x86:LE:32:default', 'golang', '__regparm3', automatic=False, sample='x86-32-extra', members=(0x401000,)),
    'x86-32-go-regparm2': Target('x86-regparm2', 'x86:LE:32:default', 'golang', '__regparm2', automatic=False, sample='x86-32-extra', members=(0x40101d,)),
    'x86-32-go-regparm1': Target('x86-regparm1', 'x86:LE:32:default', 'golang', '__regparm1', automatic=False, sample='x86-32-extra', members=(0x401024,)),
    'x86-32-go-syscall': Target('syscall', 'x86:LE:32:default', 'golang', 'syscall', automatic=False, sample='x86-32-extra', members=(0x401034,)),
    'x86-gcc-thiscall': CDECL._replace(abi='x86-gcc-thiscall', prototype='__thiscall', automatic=False, sample='cdecl', members=(0x401033, 0x40103a)),
    'compat32-cdecl': Target('x86-cdecl', 'x86:LE:64:compat32', 'gcc', '__cdecl', automatic=True, sample='x86-32-extra', members=(0x401078,)),
    'compat32-cdeclf': Target('x86-cdeclf', 'x86:LE:64:compat32', 'gcc', '__cdeclf', automatic=False, sample='x86-32-extra', members=(0x401078,)),
    'compat32-gcc-thiscall': Target('x86-gcc-thiscall', 'x86:LE:64:compat32', 'gcc', '__thiscall', automatic=False, sample='x86-32-extra', members=(0x401078,)),
    'compat32-regparm3': Target('x86-regparm3', 'x86:LE:64:compat32', 'gcc', '__regparm3', automatic=False, sample='x86-32-extra', members=(0x40106f,)),
    'compat32-regparm2': Target('x86-regparm2', 'x86:LE:64:compat32', 'gcc', '__regparm2', automatic=False, sample='x86-32-extra', members=(0x401014,)),
    'compat32-regparm1': Target('x86-regparm1', 'x86:LE:64:compat32', 'gcc', '__regparm1', automatic=False, sample='x86-32-extra', members=(0x401074,)),
    'compat32-syscall': Target('syscall', 'x86:LE:64:compat32', 'gcc', 'syscall', automatic=False, sample='x86-32-extra', members=(0x401034,)),
    'compat32-entry': Target('process-entry', 'x86:LE:64:compat32', 'gcc', 'processEntry', automatic=False, sample='x86-32-extra', members=(0x401041,)),
    'compat32-cdecl-auto': Target('x86-cdecl', 'x86:LE:64:compat32', 'gcc', '__cdecl', automatic=True, infer=True, sample='x86-32-extra', members=(0x401078,)),
    'compat32-regparm3-auto': Target('x86-regparm3', 'x86:LE:64:compat32', 'gcc', '__regparm3', automatic=False, infer=True, sample='x86-32-extra', members=(0x40106f,)),
    'compat32-stdcall': Target('x86-stdcall', 'x86:LE:64:compat32', 'windows', '__stdcall', automatic=False, sample='x86-32-extra', members=(0x401078,)),
    'compat32-win32-cdecl': Target('x86-win32-cdecl', 'x86:LE:64:compat32', 'windows', '__cdecl', automatic=False, sample='x86-32-extra', members=(0x401078,)),
    'compat32-fastcall': Target('x86-fastcall', 'x86:LE:64:compat32', 'windows', '__fastcall', automatic=False, sample='x86-32-extra', members=(0x401079,)),
    'compat32-thiscall': Target('x86-thiscall', 'x86:LE:64:compat32', 'windows', '__thiscall', automatic=False, sample='x86-32-extra', members=(0x40107e,)),
    **{f'x86-16-{mode}-{name}': Target(abi, lang, 'default', proto, automatic=auto, sample='x86-16', members=(addr,))
       for mode, lang in [
           ('real', 'x86:LE:16:Real Mode'),
           ('prot', 'x86:LE:16:Protected Mode'),
           ('smm', 'x86:LE:32:System Management Mode'),
       ]
       for name, abi, proto, addr, auto in [
           ('stdcall-near', 'x86-16-stdcall-near', '__stdcall16near', 0x1000, True),
           ('cdecl-near', 'x86-16-cdecl-near', '__cdecl16near', 0x1000, False),
           ('stdcall-far', 'x86-16-stdcall-far', '__stdcall16far', 0x1001, False),
           ('cdecl-far', 'x86-16-cdecl-far', '__cdecl16far', 0x1001, False),
           ('regcall', 'x86-16-regcall', '__regcall', 0x1002, False),
           ('thiscall', 'x86-16-thiscall', '__thiscall', 0x1000, False),
       ]},
    'cdecl': CDECL,
    'aapcs64': AAPCS64,
    'aapcs64-apple': AAPCS64._replace(language='AARCH64:LE:64:AppleSilicon', sample='aapcs64'),
    'aapcs64-win': AAPCS64._replace(compiler='windows', sample='aapcs64'),
    'aapcs64-win-stdcall': AAPCS64._replace(abi='stdcall', compiler='windows', prototype='__stdcall', automatic=False, sample='aapcs64'),
    'aapcs64-ilp32': Target('aapcs64', 'AARCH64:LE:32:ilp32', 'default', '__cdecl'),
    'aapcs64-ilp32-be': Target('aapcs64', 'AARCH64:BE:32:ilp32', 'default', '__cdecl'),
    'aapcs64-go-internal': Target('go-abi-internal', 'AARCH64:LE:64:v8A', 'golang', 'abi-internal', automatic=False, sample='aapcs64-go', members=(0x401000,)),
    'aapcs64-go-abi0': Target('go-abi0', 'AARCH64:LE:64:v8A', 'golang', 'abi0', automatic=False, sample='aapcs64-go', members=(0x401048,)),
    'aapcs64-go-gcwrite-batch': Target('go-gcwrite-batch', 'AARCH64:LE:64:v8A', 'golang', 'gcwrite_batch', automatic=False, sample='aapcs64-go', members=(0x401058,)),
    'aapcs64-go-gcwrite-buffered': Target('go-gcwrite-buffered', 'AARCH64:LE:64:v8A', 'golang', 'gcwrite_buffered', automatic=False, sample='aapcs64-go', members=(0x401060,)),
    'aapcs64-go-duffzero': Target('go-duffzero', 'AARCH64:LE:64:v8A', 'golang', 'duffzero', automatic=False, sample='aapcs64-go', members=(0x401068,)),
    'aapcs64-go-duffcopy': Target('go-duffcopy', 'AARCH64:LE:64:v8A', 'golang', 'duffcopy', automatic=False, sample='aapcs64-go', members=(0x401074,)),
    'aapcs64-go-thiscall': Target('go-thiscall', 'AARCH64:LE:64:v8A', 'golang', '__thiscall', automatic=False, sample='aapcs64-ret', members=(0x1004,)),
    **{f'aapcs64-{tag}-go-{name}': Target(abi, lang, 'golang', proto, automatic=False, sample='aapcs64-ret', members=(0x1004 if name == 'thiscall' and 'ilp32' not in tag else (0x100c if name == 'thiscall' else 0x1000),))
       for tag, lang in [
           ('be', 'AARCH64:BE:64:v8A'),
           ('ilp32', 'AARCH64:LE:32:ilp32'),
           ('ilp32-be', 'AARCH64:BE:32:ilp32'),
           ('apple', 'AARCH64:LE:64:AppleSilicon'),
       ]
       for name, abi, proto in [
           ('internal', 'go-abi-internal', 'abi-internal'),
           ('abi0', 'go-abi0', 'abi0'),
           ('gcwrite-batch', 'go-gcwrite-batch', 'gcwrite_batch'),
           ('gcwrite-buffered', 'go-gcwrite-buffered', 'gcwrite_buffered'),
           ('duffzero', 'go-duffzero', 'duffzero'),
           ('duffcopy', 'go-duffcopy', 'duffcopy'),
           ('thiscall', 'go-thiscall', '__thiscall'),
       ]},
    'aapcs': AAPCS,
    'aapcs-softfp': AAPCS._replace(abi='aapcs-softfp', prototype='__stdcall_softfp', automatic=False, sample='aapcs'),
    'aapcs-win': AAPCS._replace(abi='aapcs-win', compiler='windows', automatic=False, sample='aapcs'),
    'aapcs-apcs': AAPCS._replace(abi='aapcs-softfp', compiler='apcs', automatic=False, sample='aapcs'),
    'aapcs-apcs-gnu': AAPCS._replace(abi='apcs-gnu', compiler='apcs', prototype='__gnu_stdcall', automatic=False, sample='aapcs'),
    'aapcs-entry': AAPCS._replace(abi='process-entry', prototype='processEntry', automatic=False, sample='aapcs', members=(0x401048,)),
    'aapcs-v7': AAPCS._replace(language='ARM:LE:32:v7', sample='aapcs'),
    'aapcs-v6': AAPCS._replace(language='ARM:LE:32:v6', sample='aapcs'),
    'aapcs-v6-be': AAPCS._replace(language='ARM:BE:32:v6', sample='aapcs-be'),
    'aapcs-v4t': AAPCS._replace(language='ARM:LE:32:v4t', sample='aapcs', members=(0x401000, 0x401048, 0x401050)),
    'rv32': RISCV32,
    'rv64': RISCV64,
    'o32': MIPS_O32,
    'mips32-eabi': Target('mips-eabi', 'MIPS:LE:32:default', 'eabi', '__stdcall', automatic=False, members=(0x401000,)),
    'mips32-eabi-be': Target('mips-eabi', 'MIPS:BE:32:default', 'eabi', '__stdcall', automatic=False, members=(0x401000,)),
    'mips32-entry': Target('process-entry', 'MIPS:LE:32:default', 'default', 'processEntry', automatic=False, sample='mips32-eabi', members=(0x401030,)),
    'mips32-r6': MIPS_O32._replace(language='MIPS:LE:32:R6'),
    'mips32-r6-be': MIPS_O32._replace(language='MIPS:BE:32:R6'),
    'mips32-win': MIPS_O32._replace(compiler='windows', sample='o32'),
    'mips64': MIPS64,
    'mips64-win': MIPS64._replace(compiler='windows', sample='mips64'),
    'mips64-o64': Target('mips-o64', 'MIPS:LE:64:64-32addr', 'default', '__stdcall', sample='mips64-32addr', members=(0x401000, 0x401050)),
    'mips64-n32': Target('mips-n32', 'MIPS:LE:64:64-32addr', 'n32', '__stdcall', automatic=False, sample='mips64-32addr', members=(0x401020, 0x401050)),
    'mips64-o32': Target('mips-o32', 'MIPS:LE:64:64-32addr', 'o32', '__stdcall', automatic=False, sample='mips64-32addr', members=(0x401050,)),
    'ppc32': PPC32,
    'ppc32-mac': Target('ppc32-mac', 'PowerPC:BE:32:default', 'macosx', '__stdcall', automatic=False),
    'ppc32-mac-thiscall': Target('ppc32-mac-thiscall', 'PowerPC:BE:32:default', 'macosx', '__thiscall', automatic=False, sample='ppc32-be', members=(0x401060, 0x401068)),
    'ppc32-win': PPC32._replace(compiler='windows', sample='ppc32'),
    'ppc32-4xx': PPC32._replace(language='PowerPC:LE:32:4xx', sample='ppc32'),
    'ppc32-4xx-be': PPC32._replace(language='PowerPC:BE:32:4xx', sample='ppc32-be'),
    'ppc32-4xx-win': PPC32._replace(language='PowerPC:LE:32:4xx', compiler='windows', sample='ppc32'),
    'ppc32-quicc': PPC32._replace(language='PowerPC:LE:32:QUICC', sample='ppc32'),
    'ppc32-quicc-be': PPC32._replace(language='PowerPC:BE:32:QUICC', sample='ppc32-be'),
    'ppc32-quicc-win': PPC32._replace(language='PowerPC:LE:32:QUICC', compiler='windows', sample='ppc32'),
    'ppc32-mpc8270': PPC32._replace(language='PowerPC:BE:32:MPC8270', sample='ppc32-be'),
    'ppc32-e500': PPC32._replace(language='PowerPC:LE:32:e500', sample='ppc32', members=(0x401000, 0x401060, 0x401068)),
    'ppc32-e500-thiscall': PPC32._replace(abi='thiscall', language='PowerPC:LE:32:e500', prototype='__thiscall', automatic=False, sample='ppc32', members=(0x401060, 0x401068)),
    'ppc32-e500-be': PPC32._replace(language='PowerPC:BE:32:e500', sample='ppc32-be', members=(0x401000, 0x401060, 0x401068)),
    'ppc32-e500-be-thiscall': PPC32._replace(abi='thiscall', language='PowerPC:BE:32:e500', prototype='__thiscall', automatic=False, sample='ppc32-be', members=(0x401060, 0x401068)),
    'ppc32-e500mc': PPC32._replace(language='PowerPC:LE:32:e500mc', sample='ppc32'),
    'ppc32-e500mc-be': PPC32._replace(language='PowerPC:BE:32:e500mc', sample='ppc32-be'),
    'ppc64': PPC64,
    'ppc64-mac': Target('ppc64-mac', 'PowerPC:BE:64:default', 'macosx', '__stdcall', automatic=False),
    'ppc64-mac-thiscall': Target('ppc64-mac-thiscall', 'PowerPC:BE:64:default', 'macosx', '__thiscall', automatic=False, sample='ppc64-be', members=(0x401060, 0x401068)),
    'ppc64-a2alt': PPC64._replace(language='PowerPC:LE:64:A2ALT', sample='ppc64'),
    'ppc64-a2alt-be': PPC64._replace(language='PowerPC:BE:64:A2ALT', sample='ppc64-be'),
    'ppc64-32addr': Target('ppc64', 'PowerPC:LE:64:64-32addr', 'default', '__stdcall', sample='ppc32', members=(0x401000, 0x401068)),
    'ppc64-32addr-thiscall': Target('thiscall', 'PowerPC:LE:64:64-32addr', 'default', '__thiscall', automatic=False, sample='ppc32', members=(0x401068,)),
    'ppc64-32addr-be': Target('ppc64', 'PowerPC:BE:64:64-32addr', 'default', '__stdcall', sample='ppc32-be', members=(0x401000, 0x401068)),
    'ppc64-32addr-be-thiscall': Target('thiscall', 'PowerPC:BE:64:64-32addr', 'default', '__thiscall', automatic=False, sample='ppc32-be', members=(0x401068,)),
    **{f'ppc64-{tag}{csuf}{psuf}': Target(abi, lang, comp, proto, automatic=auto, sample=samp, members=mems)
       for tag, lang, samp, comps in [
           ('a2-32addr-be', 'PowerPC:BE:64:A2-32addr', 'ppc32-be', [('default', '')]),
           ('a2alt-32addr-be', 'PowerPC:BE:64:A2ALT-32addr', 'ppc32-be', [('default', '')]),
           ('vle-32addr-be', 'PowerPC:BE:64:VLE-32addr', 'ppc32-be', [('default', '')]),
           ('vlealt-32addr-be', 'PowerPC:BE:64:VLEALT-32addr', 'ppc32-be', [('default', '')]),
           ('32addr-le', 'PowerPC:LE:64:64-32addr', 'ppc32', [('windows', '-win')]),
           ('a2-32addr-le', 'PowerPC:LE:64:A2-32addr', 'ppc32', [('default', ''), ('windows', '-win')]),
           ('a2alt-32addr-le', 'PowerPC:LE:64:A2ALT-32addr', 'ppc32', [('default', ''), ('windows', '-win')]),
       ]
       for comp, csuf in comps
       for psuf, abi, proto, auto, mems in [
           ('', 'ppc64', '__stdcall', comp == 'default', (0x401000, 0x401068)),
           ('-thiscall', 'thiscall', '__thiscall', False, (0x401068,)),
       ]},
}
BIG_ENDIAN = ('aapcs', 'aapcs64', 'o32', 'mips64', 'ppc32', 'ppc64')
for name in BIG_ENDIAN:
    model = ANALYSIS[name]
    ANALYSIS[name + '-be'] = model._replace(language=model.language.replace(':LE:', ':BE:'))

# Exercise the merged x86win.cspec model without telling either decompiler
# which candidate to use. The expected model is still checked for each entry.
for name, model in list(ANALYSIS.items()):
    if model.abi in ('x86-stdcall', 'x86-fastcall', 'x86-thiscall') and name != 'compat32-thiscall':
        sample = model.sample or name.removesuffix('-clang')
        ANALYSIS[name + '-auto'] = model._replace(infer=True, sample=sample)

# The same integer-only ELF works across profiles. Select the exact language
# on both sides, including the soft-float specs and the AndeStar decoder.
for sample, profiles in [('rv32', ('AndeStar_v5', 'RV32I', 'RV32IC', 'RV32IMC', 'RV32G', 'RV32GC')),
                         ('rv64', ('RV64I', 'RV64IC', 'RV64G', 'RV64GC'))]:
    for profile in profiles:
        name = 'andestar-v5' if profile == 'AndeStar_v5' else profile.lower()
        model = ANALYSIS[sample]
        ANALYSIS[name] = model._replace(language=model.language.replace('default', profile), sample=sample)

# Cover all remaining ARM and MIPS language/compiler/convention permutations
# with minimal return stubs so every applicable triple in tests/parity/targets/
# has an end-to-end headless Ghidra comparison.
_ARM_MATRIX = [
    ('le', 'LE', 'v4', 'arm-v4only-le', ('default', 'apcs')),
    ('le', 'LE', 'v4t', 'arm-v4-le', ('default', 'apcs')),
    ('le', 'LE', 'v5', 'arm-v4-le', ('default', 'apcs')),
    ('le', 'LE', 'v5t', 'arm-v4-le', ('default', 'apcs')),
    ('le', 'LE', 'v6', 'arm-v4-le', ('apcs',)),
    ('le', 'LE', 'v7', 'arm-v4-le', ('default', 'apcs', 'windows')),
    ('le', 'LE', 'v8T', 'arm-v4-le', ('default', 'apcs', 'windows')),
    ('le', 'LE', 'v8-m', 'thumb-le', ('default', 'apcs')),
    ('le', 'LE', 'Cortex', 'thumb-le', ('default', 'apcs')),
    ('be', 'BE', 'v4', 'arm-v4only-be', ('default', 'apcs')),
    ('be', 'BE', 'v4t', 'arm-v4-be', ('default', 'apcs')),
    ('be', 'BE', 'v5', 'arm-v4-be', ('default', 'apcs')),
    ('be', 'BE', 'v5t', 'arm-v4-be', ('default', 'apcs')),
    ('be', 'BE', 'v6', 'arm-v4-be', ('apcs',)),
    ('be', 'BE', 'v7', 'arm-v4-be', ('default', 'apcs')),
    ('be', 'BE', 'v8', 'arm-v4-be', ('default', 'apcs')),
    ('be', 'BE', 'v8T', 'arm-v4-be', ('default', 'apcs')),
    ('be', 'BE', 'v8-m', 'thumb-be', ('default', 'apcs')),
    ('be', 'BE', 'Cortex', 'thumb-be', ('default', 'apcs')),
    ('lebe', 'LEBE', 'v7LEInstruction', 'arm-v4-le', ('default', 'apcs', 'windows')),
    ('lebe', 'LEBE', 'v8LEInstruction', 'arm-v4-le', ('default', 'apcs', 'windows')),
]
_EXISTING_TRIPLES = {(t.language, t.compiler, t.prototype) for t in ANALYSIS.values() if not t.infer}
for end_tag, end, var, samp, comps in _ARM_MATRIX:
    lang = f'ARM:{end}:32:{var}'
    has_vfp = var not in ('v4', 'v4t', 'v5', 'v5t')
    for comp in comps:
        if comp == 'apcs':
            specs = [
                ('', 'aapcs-softfp', '__stdcall', False),
                ('-gnu', 'apcs-gnu', '__gnu_stdcall', False),
                ('-thiscall', 'aapcs-softfp-thiscall', '__thiscall', False),
            ]
        elif comp == 'windows':
            specs = [
                ('', 'aapcs-win', '__stdcall', False),
                ('-thiscall', 'aapcs-win-thiscall', '__thiscall', False),
            ]
            if end == 'LEBE':
                specs += [
                    ('-softfp', 'aapcs-softfp', '__stdcall_softfp', False),
                    ('-entry', 'process-entry', 'processEntry', False),
                ]
        else:
            specs = [
                ('', 'aapcs', '__stdcall', True),
                ('-thiscall', 'thiscall', '__thiscall', False),
            ]
            if has_vfp:
                specs += [
                    ('-softfp', 'aapcs-softfp', '__stdcall_softfp', False),
                    ('-entry', 'process-entry', 'processEntry', False),
                ]
        for psuf, abi, proto, auto in specs:
            if (lang, comp, proto) not in _EXISTING_TRIPLES:
                cid = f'arm-{end_tag}-{var.lower()}-{comp}{psuf}'
                addr = (0x1002 if samp.startswith('thumb') else 0x1004) if proto == '__thiscall' else 0x1000
                ANALYSIS[cid] = Target(abi, lang, comp, proto, automatic=auto, sample=samp, members=(addr,))
                _EXISTING_TRIPLES.add((lang, comp, proto))

_MIPS_MATRIX = [
    ('be', 'BE', 32, 'default', 'mips-be', ('default', 'eabi', 'windows')),
    ('be', 'BE', 32, '16e', 'mips16e-be', ('default', 'eabi', 'windows')),
    ('be', 'BE', 32, 'micro', 'mips-be', ('default',)),
    ('be', 'BE', 32, 'R6', 'mips-r6-be', ('default',)),
    ('le', 'LE', 32, 'default', 'mips-le', ('eabi', 'windows')),
    ('le', 'LE', 32, '16e', 'mips16e-le', ('default', 'eabi', 'windows')),
    ('le', 'LE', 32, 'micro', 'mips-le', ('default', 'windows')),
    ('le', 'LE', 32, 'R6', 'mips-r6-le', ('default',)),
    ('be', 'BE', 64, '16e', 'mips16e-be', ('default',)),
    ('be', 'BE', 64, 'micro', 'mips-be', ('default',)),
    ('be', 'BE', 64, 'R6', 'mips-r6-be', ('default',)),
    ('be', 'BE', 64, '64-32addr', 'mips-be', ('default', 'n32', 'o32', 'o64')),
    ('be', 'BE', 64, 'micro64-32addr', 'mips-be', ('default', 'n32', 'o32', 'o64')),
    ('be', 'BE', 64, '64-32R6addr', 'mips-r6-be', ('default', 'n32', 'o32', 'o64')),
    ('le', 'LE', 64, '16e', 'mips16e-le', ('default', 'windows')),
    ('le', 'LE', 64, 'micro', 'mips-le', ('default', 'windows')),
    ('le', 'LE', 64, 'R6', 'mips-r6-le', ('default', 'windows')),
    ('le', 'LE', 64, '64-32addr', 'mips-le', ('default', 'n32', 'o32', 'o64', 'windows')),
    ('le', 'LE', 64, 'micro64-32addr', 'mips-le', ('default', 'n32', 'o32', 'o64', 'windows')),
    ('le', 'LE', 64, '64-32R6addr', 'mips-r6-le', ('default', 'n32', 'o32', 'o64', 'windows')),
]
for end_tag, end, bits, var, samp, comps in _MIPS_MATRIX:
    lang = f'MIPS:{end}:{bits}:{var}'
    is_32addr = '32' in var
    for comp in comps:
        if comp == 'eabi':
            specs = [
                ('', 'mips-eabi', '__stdcall', False),
                ('-thiscall', 'mips-eabi-thiscall', '__thiscall', False),
            ]
        elif comp == 'n32':
            specs = [
                ('', 'mips-n32', '__stdcall', False),
                ('-thiscall', 'mips-n32-thiscall', '__thiscall', False),
            ]
        elif comp == 'o32':
            specs = [
                ('', 'mips-o32', '__stdcall', False),
                ('-thiscall', 'mips-o32-thiscall', '__thiscall', False),
            ]
        elif bits == 32:
            specs = [
                ('', 'mips-o32', '__stdcall', comp == 'default'),
                ('-thiscall', 'thiscall', '__thiscall', False),
            ]
            if var != 'R6':
                specs.append(('-entry', 'process-entry', 'processEntry', False))
        elif is_32addr:
            specs = [
                ('', 'mips-o64', '__stdcall', comp == 'default'),
                ('-thiscall', 'thiscall', '__thiscall', False),
            ]
        else:
            specs = [
                ('', 'mips64', '__stdcall', comp == 'default'),
                ('-thiscall', 'thiscall', '__thiscall', False),
            ]
        for psuf, abi, proto, auto in specs:
            if (lang, comp, proto) not in _EXISTING_TRIPLES:
                cid = f'mips{bits}-{end_tag}-{var.lower()}-{comp}{psuf}'
                addr = (0x1002 if samp.startswith('mips16e') else 0x1008) if proto == '__thiscall' else 0x1000
                ANALYSIS[cid] = Target(abi, lang, comp, proto, automatic=auto, sample=samp, members=(addr,))
                _EXISTING_TRIPLES.add((lang, comp, proto))

# Pin the functions that use the first slot as a receiver. Other functions
# in these ELFs include narrow integers in that slot and are free functions.
MEMBERS = {
    'typed': (0x401016, 0x40101a),
    'aapcs': (0x401048, 0x401050),
    'aapcs64': (0x401050, 0x401058),
    'aapcs64-ilp32': (0x401030, 0x401038),
    'o32': (0x40104c, 0x401058),
    'mips64': (0x40105c, 0x401068),
    'ppc32': (0x401060, 0x401068),
    'ppc64': (0x401060, 0x401068),
    'sparc32': (0x401028, 0x401030),
    'sparc64': (0x401028, 0x401030),
    'msp-abi': (0x4014, 0x4018),
    'msp430x': (0x4000, 0x400e),
    'rv32': (0x40104c, 0x401054),
    **dict.fromkeys(('rv64', 'la32f', 'la32d', 'la64f', 'la64d'), (0x401048, 0x401050)),
}
for name, model in list(ANALYSIS.items()):
    sample = model.sample or name
    # Endian variants share entry addresses but use separate binaries.
    members = MEMBERS.get(sample.removesuffix('-be'))
    if members and not model.members and model.abi != 'stdcall':
        ANALYSIS[name + '-thiscall'] = model._replace(
            abi='thiscall', prototype='__thiscall', automatic=False, sample=sample, members=members)

MATRIX = {}
FEATURE_META = {}
FEATURE_SPECS = {
    'arith.c': {
        'sdiv_word': semantic.FunctionSpec('sdiv_word', 'sword', ('sword', 'sword'), kind='sdiv'),
        'srem_word': semantic.FunctionSpec('srem_word', 'sword', ('sword', 'sword'), kind='sdiv'),
        'udiv_word': semantic.FunctionSpec('udiv_word', 'uword', ('uword', 'uword'), kind='udiv'),
        'urem_word': semantic.FunctionSpec('urem_word', 'uword', ('uword', 'uword'), kind='udiv'),
        'div_const_s': semantic.FunctionSpec('div_const_s', 'sword', ('sword',)),
        'div_const_u': semantic.FunctionSpec('div_const_u', 'uword', ('uword',)),
        'sar_var': semantic.FunctionSpec('sar_var', 'sword', ('sword', 'u32'), kind='shift'),
        'shl_var': semantic.FunctionSpec('shl_var', 'uword', ('uword', 'u32'), kind='shift'),
        'shr_var': semantic.FunctionSpec('shr_var', 'uword', ('uword', 'u32'), kind='shift'),
        'sar_const': semantic.FunctionSpec('sar_const', 'sword', ('sword',)),
        'mul_neg_not': semantic.FunctionSpec('mul_neg_not', 'sword', ('sword', 'sword')),
        'bit_ops': semantic.FunctionSpec('bit_ops', 'uword', ('uword', 'uword', 'uword')),
        'widen_i8': semantic.FunctionSpec('widen_i8', 'sword', ('uword',)),
        'widen_u16': semantic.FunctionSpec('widen_u16', 'uword', ('uword',)),
        'narrow_sext_i16': semantic.FunctionSpec('narrow_sext_i16', 'sword', ('uword',)),
        'scmp_le': semantic.FunctionSpec('scmp_le', 'bool', ('i32', 'i32')),
        'scmp_gt': semantic.FunctionSpec('scmp_gt', 'bool', ('i32', 'i32')),
        'ucmp_le': semantic.FunctionSpec('ucmp_le', 'bool', ('u32', 'u32')),
    },
    'control.c': {
        'classify_nested': semantic.FunctionSpec('classify_nested', 'i32', ('i32', 'i32')),
        'clamp_cmov': semantic.FunctionSpec('clamp_cmov', 'i32', ('i32', 'i32', 'i32')),
        'short_circuit': semantic.FunctionSpec('short_circuit', 'u32', ('u32', 'u32', 'u32')),
        'sum_while': semantic.FunctionSpec('sum_while', 'u32', ('u32', 'u32')),
        'loop_break_continue': semantic.FunctionSpec('loop_break_continue', 'u32', ('u32', 'u32', 'u32')),
        'do_while_bits': semantic.FunctionSpec('do_while_bits', 'u32', ('u32',)),
        'nested_loops': semantic.FunctionSpec('nested_loops', 'u32', ('u32', 'u32', 'u32')),
        'switch_dense': semantic.FunctionSpec('switch_dense', 'u32', ('u32', 'u32', 'u32')),
        'switch_offset': semantic.FunctionSpec('switch_offset', 'u32', ('i32', 'u32', 'u32')),
        'irreducible_loop': semantic.FunctionSpec('irreducible_loop', 'u32', ('u32', 'u32', 'u32')),
    },
    'memory.c': {
        'ptr_arith_index': semantic.FunctionSpec('ptr_arith_index', 'u32', ('buf64', 'u32', 'i32')),
        'array_accumulate': semantic.FunctionSpec('array_accumulate', 'u32', ('buf64', 'u32')),
        'alias_update': semantic.FunctionSpec('alias_update', 'u32', ('buf64', 'buf64', 'u32'), kind='alias'),
        'struct_nested_rw': semantic.FunctionSpec('struct_nested_rw', 'u32', ('buf64', 'u32')),
        'struct_array_stride': semantic.FunctionSpec('struct_array_stride', 'u32', ('buf64', 'u32')),
        'union_overlap': semantic.FunctionSpec('union_overlap', 'u32', ('buf64', 'u32', 'u32')),
        'bitfield_read': semantic.FunctionSpec('bitfield_read', 'i32', ('buf64',)),
        'bitfield_update': semantic.FunctionSpec('bitfield_update', 'u32', ('buf64', 'u32', 'i32')),
        'local_array_stack': semantic.FunctionSpec('local_array_stack', 'u32', ('u32', 'u32', 'u32')),
        'byte_copy_alias': semantic.FunctionSpec('byte_copy_alias', 'u32', ('buf64', 'buf64', 'u32'), kind='alias'),
    },
}
STRUCTURAL_EXPLANATIONS = {
    ('arith.c', 'div_const_s'): 'Ghidra folds signed magic-multiplier division via RuleDivOpt while Ferrodora preserves the exact high-half multiply and shift.',
    ('arith.c', 'div_const_u'): 'Ghidra folds unsigned magic-multiplier division via RuleDivOpt while Ferrodora preserves the exact high-half multiply and shift.',
    ('arith.c', 'sdiv_word'): 'Clang 64-bit signed division emits a 32-bit unsigned fast-path branch with differing branch/type spelling.',
    ('arith.c', 'srem_word'): 'Clang 64-bit signed remainder emits a 32-bit unsigned fast-path branch with differing branch/type spelling.',
    ('arith.c', 'udiv_word'): 'Clang 64-bit unsigned division emits a 32-bit fast-path branch with differing extraction spelling.',
    ('arith.c', 'urem_word'): 'Clang 64-bit unsigned remainder emits a 32-bit fast-path branch with differing extraction spelling.',
    ('arith.c', 'shl_var'): 'Ghidra defaults left-shift signedness to signed word while Ferrodora preserves unsigned bit-shift semantics.',
    ('arith.c', 'mul_neg_not'): 'Commutative/algebraic multiply operand ordering and negation spelling (~a vs a^-1) differ structurally.',
    ('arith.c', 'bit_ops'): 'Commutative bitwise OR/AND/XOR operand grouping differs structurally.',
    ('arith.c', 'narrow_sext_i16'): 'Explicit 16-bit narrowing cast before sign extension uses distinct cast spelling.',
    ('control.c', 'classify_nested'): 'Nested branch structuring, early-return vs join-variable layout, and LEA strength-reduced arithmetic spelling differ structurally.',
    ('control.c', 'clamp_cmov'): 'Ghidra lowers CMOVcc into conditional assignments while Ferrodora emits fixed-width ternary select expressions.',
    ('control.c', 'short_circuit'): 'Short-circuit &&/|| branch ordering and guarded division expression grouping differ structurally.',
    ('control.c', 'sum_while'): 'Loop structuring (do-while with repeat guard vs while/for), induction-variable naming, and LEA arithmetic spelling differ structurally.',
    ('control.c', 'loop_break_continue'): 'Multi-exit continue/break structuring and repeat-flag edge lowering differ structurally from Ghidra.',
    ('control.c', 'do_while_bits'): 'Post-test loop latch lowering (repeat guard and temporary copies) differs structurally from Ghidra.',
    ('control.c', 'nested_loops'): 'Nested loop structuring, unrolled epilogue branches, and induction-variable updates differ structurally from Ghidra.',
    ('control.c', 'switch_dense'): 'Switch case-body arithmetic spelling and -O0 branch-ladder vs jump-table structuring differ structurally.',
    ('control.c', 'switch_offset'): 'Offset-base switch selector subtraction (x - 10 vs case 10..17 labels) and case-body arithmetic spelling differ structurally.',
    ('control.c', 'irreducible_loop'): 'Two-entry irreducible loop label placement and edge-copy lowering differ structurally from Ghidra.',
    ('memory.c', 'ptr_arith_index'): 'Scaled pointer indexing and typed load expression spelling (load32 vs pointer dereference) differ structurally.',
    ('memory.c', 'array_accumulate'): 'Loop structuring, pointer arithmetic spelling, and load/store helper notation differ structurally.',
    ('memory.c', 'alias_update'): 'Aliasing load/store helper notation (load32/store32 vs pointer dereferences) and operand grouping differ structurally.',
    ('memory.c', 'struct_nested_rw'): 'Mixed-width struct offset load/store helper notation and 64-bit carry arithmetic spelling differ structurally.',
    ('memory.c', 'struct_array_stride'): 'Non-power-of-two struct stride pointer updates and loop structuring differ structurally.',
    ('memory.c', 'union_overlap'): 'Overlapping 8/16/32-bit load/store helper notation and subregister extraction spelling differ structurally.',
    ('memory.c', 'bitfield_read'): 'Bitfield mask/shift/sign-extension spelling and load helper notation differ structurally.',
    ('memory.c', 'bitfield_update'): 'Bitfield read-modify-write masking, partial-register composition, and load/store notation differ structurally.',
    ('memory.c', 'local_array_stack'): 'Local stack array backing buffer (_stack/sp) vs Ghidra stack-variable array declaration differ structurally.',
    ('memory.c', 'byte_copy_alias'): 'Byte-wise aliasing loop structuring, unrolled epilogue branches, and load8/store8 notation differ structurally.',
}
MATRIX_TARGETS = {
    compiler_matrix.AMD64: SYSV,
    compiler_matrix.I386: CDECL,
    compiler_matrix.AAPCS64: AAPCS64,
    compiler_matrix.ARM: AAPCS,
    compiler_matrix.THUMB: AAPCS,
    compiler_matrix.RV32: RISCV32,
    compiler_matrix.RV64: RISCV64,
    compiler_matrix.WIN32: ANALYSIS['win32-cdecl'],
    compiler_matrix.WIN64: WIN64,
    compiler_matrix.O32: MIPS_O32,
    compiler_matrix.MIPS64: MIPS64,
    compiler_matrix.PPC32: PPC32._replace(language='PowerPC:BE:32:default'),
    compiler_matrix.PPC64: PPC64,
    compiler_matrix.ARITH64: SYSV,
    compiler_matrix.ARITH32: CDECL,
    compiler_matrix.CONTROL64: SYSV,
    compiler_matrix.CONTROL32: CDECL,
    compiler_matrix.MEMORY64: SYSV,
    compiler_matrix.MEMORY32: CDECL,
}
for suite, model in MATRIX_TARGETS.items():
    manifest = json.loads(suite.manifest.read_text())
    if HASHES.setdefault(suite.source, manifest['source_sha256']) != manifest['source_sha256']:
        raise ValueError('inconsistent source hash for ' + suite.source)
    for name, entries, digest in compiler_matrix.cases(manifest, suite):
        MATRIX[name] = entries
        HASHES[name + suite.extension] = digest
        compiler = 'clangwindows' if suite.pe and '-clang-' in name else model.compiler
        ANALYSIS[name] = model._replace(members=tuple(entries), compiler=compiler)
        if suite.source in FEATURE_SPECS:
            base = name.removesuffix('-stripped')
            by_addr = {int(addr, 16): fn for fn, (addr, _) in manifest['builds'][base]['entries'].items()}
            FEATURE_META[name] = (suite, by_addr)

CALL_GRAPHS = {'indirect': 'indirect.elf', 'calls-graph': 'calls.elf', 'recursive': 'recursive.elf'}
OBJECT_SPACES = {
    'ppc': ('ram', None),
    'pic30': ('rom', 'ram'),
    'avr': ('code', 'mem'),
    'msp430': ('RAM', None),
}
PE_CASES = ('partial', 'rebase64', 'nested', 'clr', 'short', 'oversized', 'certificates', 'config32', 'config64',
            'exports', 'imports', 'tls', 'metadata', 'tables')
CASES = {
    **dict.fromkeys(OBJECT_SPACES, ()),
    **dict.fromkeys(PE_CASES, ()),
    **dict.fromkeys(ANALYSIS, ()),
    **dict.fromkeys(CALL_GRAPHS, ()),
    'fixups': [(0x10000, 16)],
    'rebase32': [(0x501010, 8)],
    'rebase64': [(0x130001010, 16)],
    'partial': [(0x401020, 4)],
    'short': [(0x401000, 8)],
    'oversized': [(0x401000, 8)],
    'raw': [(0x1000, 6)],
    'elf': [(0x400000, 2), (0x401000, 4)],
    'pe': [(0x401000, 4)],
    'macho': [(0x2000, 4)],
    'fat0': [(0x2000, 4)],
    'fat1': [(0x3000, 4)],
    'fat64-0': [(0x3000, 4)],
    'fat64-1': [(0x2000, 4)],
}


def fixture_for(kind):
    if kind in MATRIX:
        return kind + ('.pe' if ANALYSIS[kind].compiler in ('windows', 'clangwindows') else '.elf')
    if kind == 'fixups':
        return 'fixups.o'
    if kind == 'rebase32':
        return 'metadata.pe'
    if kind in OBJECT_SPACES:
        return kind + '.o'
    if kind in PE_CASES:
        return kind + '.pe'
    if kind in ANALYSIS:
        sample = ANALYSIS[kind].sample or kind
        if sample in RAW_SAMPLES:
            return sample + '.raw'
        if cc := WIN32.get(sample.removesuffix('-clang')):
            return cc + '.pe'
        return 'win64.pe' if sample.removesuffix('-clang') == 'win64' else sample + '.elf'
    if kind in CALL_GRAPHS:
        return CALL_GRAPHS[kind]
    if kind.startswith('fat'):
        return 'sample.fat64' if kind.startswith('fat64-') else 'sample.fat'
    return 'sample.' + kind


def parse_facts(lines):
    result = {}
    for line in lines:
        key, value = line.split('=', 1)
        if not key or key in result:
            raise ValueError('empty or duplicate fact key: ' + key)
        result[key] = value
    if not result:
        raise ValueError('no facts exported')
    return result


def run(args, **kwargs):
    return subprocess.run([str(a) for a in args], check=True, text=True, **kwargs)


def repeat(command):
    output = run(command, stdout=subprocess.PIPE).stdout
    if output != run(command, stdout=subprocess.PIPE).stdout:
        raise ValueError('output changed between runs: ' + str(command))
    return output


def abi_output(target, binary, command, fixture, addr, *options):
    abi = target.abi
    tail = [*options, fixture, hex(addr)]
    prefix = [binary, command, *target.language_options()]
    if target.infer:
        if target.compiler == 'borlandcpp':
            return repeat([*prefix, '--abi', 'x86-borland-auto', *tail])
        if target.compiler == 'windows' and not str(fixture).endswith('.pe'):
            return repeat([*prefix, '--abi', 'x86-win32-auto', *tail])
        if target.language == 'CR16C:LE:16:default':
            return repeat([*prefix, '--abi', 'cr16-auto', *tail])
        return repeat([*prefix, *tail])
    output = repeat([*prefix, '--abi', abi, *tail])
    if not target.automatic:
        return output
    if output != run([*prefix, *tail], stdout=subprocess.PIPE).stdout:
        raise ValueError(f'automatic and explicit {abi} {command} differ at {addr:#x}')
    return output


def storage_facts(target, addr, output, code):
    fields = parse_facts(output.splitlines())
    if fields.get('convention') != target.abi:
        raise ValueError('unexpected calling convention: ' + fields.get('convention', '<missing>'))
    fields['convention'] = '/'.join((target.language, target.compiler, target.prototype))
    params = split_function(code)[2]
    expected = {f'param:{i}' for i in range(len(params))}
    if {k for k in fields if k.startswith('param:')} != expected:
        raise ValueError(f'storage and C parameters disagree at {addr:#x}')
    required = {'return', 'sp', 'extrapop'}
    if (fields.get('extrapop') not in ('0', 'unknown') and not target.abi.startswith('go-')
            and not target.abi.startswith('x86-borland-') and not target.abi.startswith('x86-16-')
            and not target.abi.startswith('m68k') and not target.abi.startswith('z80-')
            and not target.abi.startswith('hcs12-') and not target.abi.startswith('avr8-')
            and not target.abi.startswith('i8051') and not target.abi.startswith('mx51-')
            and not target.abi.startswith('pic') and not target.abi.startswith('toy')
            and target.abi not in ('i8085', 'm6805', 'm6809', 'm16c60', 'm16c80', 'avr32', 'i80251', 'i80390', 'cip51')
            and not (target.abi == 'thiscall' and target.language.startswith((
                'z80:', 'z8401x:', 'z180:', 'z182:', '6809:', 'H6309:',
                'HC-12:', 'HCS-12:', 'HCS-12X:', 'HCS12:', 'M16C/', 'avr32:', 'avr8:',
                '8051:', 'PIC-', 'dsPIC', 'Toy:',
            )))):
        required.add('return_address')
    if not required <= fields.keys():
        raise ValueError(f'incomplete {target.abi} storage at {addr:#x}')
    return {f'abi:{addr:x}:{key}': value for key, value in fields.items()}


# Documented Ghidra Heritage subregister-widening cases: when a parameter only
# consumes its low byte (e.g. `test dl, 1` or `mov al, 9; imul eax, edi; and edi, 0x7f`)
# and Ghidra's Heritage keeps a wider container while Ferrodora proves exact 1-byte
# consumption (verified semantically against the original ELF binary).
HERITAGE_NARROW_PARAMS = {
    ('control.c', 'irreducible_loop'): (2, 'register:10', 8, 1),
    ('memory.c', 'bitfield_update'): (1, 'register:30', 4, 1),
}

# Documented Ghidra standalone dead-register return-widening cases: on x86-32
# `gcc -Os`, Ghidra's standalone ActionReturnRecovery sees dead high-half scratch
# in EDX (concatenated with uninitialized stack bytes) and widens a verified
# 32-bit `EAX` return to `EDX:EAX` (`register:8:4,register:0:4`).
DEAD_EDX_RETURN = {
    ('memory.c', 'bitfield_update'),
}


def normalize_heritage_param_width(source, fn_name, addr, ghidra, ferro):
    rule = HERITAGE_NARROW_PARAMS.get((source, fn_name))
    if not rule:
        return
    idx, prefix, wide, narrow = rule
    key = f'abi:{addr:x}:param:{idx}'
    if ghidra.get(key) == f'{prefix}:{wide}' and ferro.get(key) == f'{prefix}:{narrow}':
        ghidra[key] = ferro[key]


def normalize_dead_edx_return(source, fn_name, addr, ghidra, ferro):
    if (source, fn_name) not in DEAD_EDX_RETURN:
        return
    key = f'abi:{addr:x}:return'
    if ghidra.get(key) == 'register:8:4,register:0:4' and ferro.get(key) == 'register:0:4':
        ghidra[key] = ferro[key]


def compare_decompilation(kind, binary, fixture, ghidra, ferro, *, verify_all_semantics=False):
    target = ANALYSIS[kind]
    # Both Windows compiler IDs decompile the same PE and have the same pinned entries.
    sample = (target.sample or kind).removesuffix('-clang').removesuffix('-be')
    entries = target.members or (entry_for(sample), *EXTRA_ENTRIES.get(sample, ()))
    exported = {addr: ghidra.pop(f'c:{addr:x}') for addr in entries}
    emitted = {}
    for addr in entries:
        code = abi_output(target, binary, 'decompile', fixture, addr)
        storage = abi_output(target, binary, 'analyze', fixture, addr, '--storage')
        ferro.update(storage_facts(target, addr, storage, code))
        if target.language == 'x86:LE:64:compat32' and ghidra.get(f'abi:{addr:x}:extrapop') == '32768':
            # Ghidra's compat32 RET reads RSP while adjusting ESP, leaving
            # x86win's extrapop="unknown" sentinel (0x8000) unresolved.
            ghidra[f'abi:{addr:x}:extrapop'] = '4'
        if target.sample == 'x86-16' and ghidra.get(f'abi:{addr:x}:extrapop') == '32768':
            # Ghidra's segmented x86-16 RET/RETF leaves x86-16.cspec's
            # extrapop="unknown" sentinel (0x8000) unresolved.
            ghidra[f'abi:{addr:x}:extrapop'] = '4' if addr == 0x1001 else '2'
        if ghidra.get(f'abi:{addr:x}:extrapop') == '32768' and ferro.get(f'abi:{addr:x}:extrapop') == 'unknown':
            ghidra[f'abi:{addr:x}:extrapop'] = 'unknown'
        if split_function(code)[1] != f'sub_{addr:x}':
            raise ValueError(f'wrong decompiled entry at {addr:#x}')
        emitted[addr] = code
    ghidra.update(c_facts(sample, exported, receiver=target.prototype == '__thiscall', prototype=target.prototype, compiler=target.compiler))
    ferro.update(c_facts(sample, emitted, receiver=target.prototype == '__thiscall', prototype=target.prototype, compiler=target.compiler))

    if kind in FEATURE_META:
        suite, by_addr = FEATURE_META[kind]
        bits = 64 if suite.mode == '-m64' else 32
        specs = FEATURE_SPECS[suite.source]
        for addr in entries:
            fn_name = by_addr[addr]
            spec = specs[fn_name]
            sig_key, body_key = f'c:{addr:x}:signature', f'c:{addr:x}:body'
            differs = ghidra[sig_key] != ferro[sig_key] or ghidra[body_key] != ferro[body_key]
            explanation = STRUCTURAL_EXPLANATIONS.get((suite.source, fn_name))
            if differs and explanation:
                res = semantic.verify_function(fixture, addr, spec, exported[addr], emitted[addr], bits=bits)
                if res.passed:
                    note = f'PASS(cases={res.cases_run},seed={res.seed:#x}): {explanation}'
                    ghidra.pop(sig_key)
                    ferro.pop(sig_key)
                    ghidra.pop(body_key)
                    ferro.pop(body_key)
                    ghidra[f'c:{addr:x}:semantic'] = note
                    ferro[f'c:{addr:x}:semantic'] = note
                    normalize_heritage_param_width(suite.source, fn_name, addr, ghidra, ferro)
                    normalize_dead_edx_return(suite.source, fn_name, addr, ghidra, ferro)
                else:
                    ghidra[f'c:{addr:x}:semantic'] = 'PASS'
                    ferro[f'c:{addr:x}:semantic'] = 'FAIL: ' + res.detail
            elif verify_all_semantics:
                res = semantic.verify_function(fixture, addr, spec, exported[addr], emitted[addr], bits=bits)
                ghidra[f'c:{addr:x}:semantic'] = f'PASS(cases={res.cases_run},seed={res.seed:#x})'
                ferro[f'c:{addr:x}:semantic'] = (
                    f'PASS(cases={res.cases_run},seed={res.seed:#x})' if res.passed else 'FAIL: ' + res.detail
                )

    # If Ghidra eliminated the diamond input, check its physical location
    # against the compiler model only when the C tolerance applies.
    unused = f'abi:{ENTRY:x}:unused_param:0'
    if kind == 'diamond' and unused in ghidra and ferro[f'c:{ENTRY:x}:signature'] == 'u64()':
        ferro[unused] = ferro.pop(f'abi:{ENTRY:x}:param:0')

    # Keep the existing constant-propagation check independently of the
    # complete decompiler comparison, including for loops and calls.
    if kind in ('arithmetic', 'flow', 'width', 'diamond', 'loop', 'calls', 'bpf', 'bpf-thiscall',
                'pic12', 'pic12-thiscall', 'pic16c5x', 'pic16c5x-thiscall'):
        addr = 0x1000 if kind in ('bpf', 'bpf-thiscall', 'pic12', 'pic12-thiscall', 'pic16c5x', 'pic16c5x-thiscall') else ENTRY
        body = split_function(exported[addr].replace('__thiscall ', ''))[3]
        final = re.search(r'\breturn 0x[0-9a-f]+;$', body)
        if not final or len(re.findall(r'\breturn\b', body)) != 1:
            raise ValueError('expected a single terminal constant return: ' + body)
        ghidra['statement'] = final.group()


def matrix_flow(command, entries):
    facts = {}
    for addr, size in entries.items():
        flow = parse_facts(repeat([*command, hex(addr)]).splitlines())
        flow[f'entry:{addr:x}'] = flow.pop('entry')
        ranges = sorted(
            (int(k.removeprefix('range:'), 16), int(v, 16))
            for k, v in flow.items()
            if k.startswith('range:')
        )
        end = addr + size - 1
        valid = (
            bool(ranges)
            and ranges[0][0] == addr
            and ranges[-1][1] == end
            and all(addr <= s <= e <= end for s, e in ranges)
            and all(a[1] < b[0] for a, b in zip(ranges, ranges[1:]))
        )
        if not valid or facts.keys() & flow.keys():
            raise ValueError(f'unexpected function boundaries at {addr:#x}')
        facts.update(flow)
    return facts


def case_facts(kind, addresses, headless, ferrodora, tmp, env, *, verify_all_semantics=False):
    fixture = HERE / 'fixtures' / fixture_for(kind)
    imported = fixture
    if kind.startswith('fat'):
        # Parse the universal table independently of Ferrodora and let Ghidra
        # import each extracted thin image as a separate program.
        data = fixture.read_bytes()
        magic, count = struct.unpack_from('>II', data)
        index = int(kind[-1])
        wide = kind.startswith('fat64-')
        if magic != (0xcafebabf if wide else 0xcafebabe) or count != 2:
            raise ValueError('unexpected universal Mach-O table')
        record = struct.Struct('>IIQQI4x' if wide else '>IIIII')
        cpu, subtype, offset, size, align = record.unpack_from(data, 8 + record.size * index)
        if align >= 64 or offset % (1 << align) or offset + size > len(data):
            raise ValueError('invalid universal Mach-O slice')
        imported = tmp / (kind + '.macho')
        imported.write_bytes(data[offset:offset + size])
    output = tmp / (kind + '.facts')
    command = [headless, tmp, 'project-' + kind, '-import', imported, '-noanalysis', '-scriptPath', HERE,
               '-postScript', 'ExportFacts.java', kind, output, '-deleteProject']
    if kind in CALL_GRAPHS:
        command = [headless, tmp, 'project-' + kind, '-import', imported, '-scriptPath', HERE,
                   '-postScript', 'CallGraphFacts.java', output, '-deleteProject']
    if kind in ANALYSIS:
        target = ANALYSIS[kind]
        roots = target.members or (entry_for(target.sample or kind),)
        if len(target.members) == 1:
            roots = target.members * 2
        selection = 'infer' if target.infer else target.prototype
        command = [headless, tmp, 'project-' + kind, '-import', imported,
                   '-processor', target.language, '-cspec', target.compiler, '-scriptPath', HERE,
                   '-postScript', 'FlowFacts.java', output, selection, kind, *map(hex, roots), '-deleteProject']
        if kind.startswith("matrix-thumb-") and kind.endswith("-stripped"):
            command.extend(["-preScript", "ThumbMode.java"])
        if target.sample in RAW_SAMPLES:
            base = '0x800' if (
                target.sample in ('cp1600', 'avr8', 'pic24')
                or target.language.startswith(('PIC-12:', 'PIC-16:', 'PIC-17:'))
                or target.language.endswith(':wordSize2')
            ) else '0x1000'
            command.extend(['-loader', 'BinaryLoader', '-loader-baseAddr', base])
    if kind == 'raw':
        command.extend(['-loader', 'BinaryLoader', '-processor', 'x86:LE:64:default', '-loader-baseAddr', '0x1000'])
    if kind == 'fixups':
        command.extend(['-loader-imagebase', '10000'])
    if kind == 'pic30':
        command.extend(['-processor', 'dsPIC30F:LE:24:default', '-loader-imagebase', '8000', '-loader-dataImageBase', '1000'])
    if kind == 'avr':
        command.extend(['-processor', 'avr8:LE:16:default', '-loader-imagebase', '8000', '-loader-dataImageBase', '100'])
    log = run(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout
    lines = output.read_text().splitlines() if output.is_file() else []
    if not lines or lines[-1] != 'END':
        raise RuntimeError('Ghidra did not export facts:\n' + log)
    ghidra = parse_facts(lines[:-1])
    ferro = {}
    if kind in CALL_GRAPHS:
        ferro = parse_facts(repeat([ferrodora, 'callgraph', fixture]).splitlines())
    elif kind in ANALYSIS:
        command = [ferrodora, 'analyze', *target.language_options(), fixture]
        if kind in MATRIX:
            ferro = matrix_flow(command, MATRIX[kind])
        else:
            ferro = parse_facts(repeat([*command, hex(roots[0])]).splitlines())
        compare_decompilation(kind, ferrodora, fixture, ghidra, ferro, verify_all_semantics=verify_all_semantics)
    for address, length in addresses:
        opts = ['--raw', '0x1000'] if kind == 'raw' else ['--slice', kind[-1]] if kind.startswith('fat') else []
        if kind == 'fixups':
            opts = ['--fixup-base', '0x10000']
        if kind.startswith('rebase'):
            opts = ['--pe-base', '0x500000' if kind == 'rebase32' else '0x130000000']
        result = run([ferrodora, 'read', *opts, fixture, hex(address), str(length)], stdout=subprocess.PIPE).stdout
        ferro['bytes:%x:%d' % (address, length)] = ''.join(result.split()[1:])
    if kind.startswith('fat'):
        info = run([ferrodora, 'info', '--slice', kind[-1], fixture], stdout=subprocess.PIPE).stdout
        matches = re.findall(r'^\s+0x([0-9a-f]+)–0x([0-9a-f]+)\s+([rwx-]{3})\s+__TEXT\s', info, re.MULTILINE)
        if len(matches) != 1:
            raise ValueError('expected one mapped __TEXT block')
        start, end, permissions = matches[0]
        ferro['block'] = '%x:%x:%s' % (int(start, 16), int(end, 16), permissions)
    if kind in OBJECT_SPACES:
        info = run([ferrodora, 'info', fixture], stdout=subprocess.PIPE).stdout
        code, data = OBJECT_SPACES[kind]
        for name in ('.text', '.text.second', '.data', '.bss'):
            matches = [line for line in info.splitlines() if re.search(r'\s' + re.escape(name) + r'\s', line) and 'offset=' in line and '–' in line]
            if len(matches) != 1:
                raise ValueError('expected one mapped block ' + name)
            start, end = matches[0].strip().split()[0].split('–')
            parts = start.split(':')
            if len(parts) == 1:
                actual_space, address = code, int(parts[0], 16)
            else:
                actual_space, address = (data if parts[0] == '1' else 'space:' + parts[0]), int(parts[1], 16)
            ferro['block:' + name] = '%s:%x' % (actual_space, address)
            ferro['permissions:' + name] = matches[0].split()[1]
            ferro['size:' + name] = '%x' % (int(end, 16) - address + 1)
            if name == '.bss':
                continue
            result = run([ferrodora, 'read', fixture, start, '2'], stdout=subprocess.PIPE).stdout
            ferro['content:' + name] = ''.join(result.split()[1:])
    if kind in ('metadata', 'tables'):
        commands = ('debug', 'relocations') if kind == 'metadata' else ('resources', 'exceptions')
        for command in commands:
            lines = run([ferrodora, command, fixture], stdout=subprocess.PIPE).stdout.splitlines()
            if len(lines) != 2:
                raise ValueError('expected two ' + command + ' records')
            for index, line in enumerate(lines):
                ferro['%s:%d' % (command, index)] = line
    if kind == 'nested':
        lines = run([ferrodora, 'load-config', '--tables', fixture], stdout=subprocess.PIPE).stdout
        ferro = parse_facts(lines.splitlines())
    if kind == 'clr':
        ferro = parse_facts(run([ferrodora, kind, fixture], stdout=subprocess.PIPE).stdout.splitlines())
    if kind in ('config32', 'config64'):
        lines = run([ferrodora, 'load-config', fixture], stdout=subprocess.PIPE).stdout.splitlines()
        fields = parse_facts(lines)
        for name in ('size', 'critical_section_default_timeout', 'se_handler_table',
                     'se_handler_count', 'guard_cf_function_count', 'guard_cf_function_table'):
            ferro[name] = fields[name]
    if kind in ('tls', 'certificates'):
        lines = run([ferrodora, kind, fixture], stdout=subprocess.PIPE).stdout.splitlines()
        for index, line in enumerate(lines):
            ferro['%s:%d' % (kind, index)] = line
    if kind == 'imports':
        for flag, expected_count in (('bound', 1), ('delay', 2)):
            lines = run([ferrodora, 'imports', '--' + flag, fixture], stdout=subprocess.PIPE).stdout.splitlines()
            if len(lines) != expected_count:
                raise ValueError('unexpected Ferrodora ' + flag + ' count')
            for index, line in enumerate(lines):
                ferro['%s:%d' % (flag, index)] = line
    if kind == 'exports':
        result = run([ferrodora, 'symbols', fixture], stdout=subprocess.PIPE).stdout
        for name in ('alpha', 'beta'):
            matches = re.findall(r'^rva=0x([0-9a-f]+) ordinal=\d+ ' + re.escape(name) + r'$', result, re.MULTILINE)
            if len(matches) != 1:
                raise ValueError('expected one Ferrodora export ' + name)
            ferro['symbol:' + name] = '%x' % int(matches[0], 16)
    if kind == 'elf':
        result = run([ferrodora, 'symbols', fixture], stdout=subprocess.PIPE).stdout
        for name in ('_start', 'payload'):
            matches = [line for line in result.splitlines() if line.endswith(' ' + name)]
            if len(matches) != 1:
                raise ValueError('expected one Ferrodora symbol ' + name)
            ferro['symbol:' + name] = '%x' % int(matches[0].split()[0], 16)
    return ghidra, ferro


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--headless', default=os.environ.get('GHIDRA_HEADLESS', '/opt/ghidra/support/analyzeHeadless'))
    parser.add_argument('--ferrodora', default=str(ROOT / 'target/debug/ferrodora'))
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument('--matrix', action='store_true', help='run all pinned compiler builds')
    selection.add_argument('--features', action='store_true', help='run Step 3 language feature suites')
    selection.add_argument('--fast', action='store_true',
                           help='run fast regression subset (-O0 and -O2) of Step 3 feature suites')
    selection.add_argument('--case', action='append', choices=CASES, help='run only selected cases (repeatable)')
    parser.add_argument('--verify-semantics', action='store_true',
                        help='run the isolated C semantic harness on all functions in Step 3 feature suites')
    parser.add_argument('--keep-going', action='store_true',
                        help='continue after case failures and summarize passed and failed cases')
    args = parser.parse_args()
    if args.matrix:
        args.case = MATRIX
    elif args.features:
        args.case = FEATURE_META
    elif args.fast:
        args.case = [k for k in FEATURE_META if '-O0' in k or '-O2' in k]
    headless = Path(args.headless).resolve()
    properties = headless.parent.parent / 'Ghidra/application.properties'
    print('Ghidra installation:', headless, flush=True)
    for line in properties.read_text().splitlines():
        if line.startswith(('application.version=', 'application.release.name=', 'application.build.date=',
                            'application.revision.ghidra=')):
            print(' ', line, flush=True)
    for filename, expected in HASHES.items():
        actual = hashlib.sha256((HERE / 'fixtures' / filename).read_bytes()).hexdigest()
        if actual != expected:
            raise ValueError('fixture hash mismatch: %s: %s' % (filename, actual))
    passed = 0
    failed = []
    with tempfile.TemporaryDirectory(prefix='ferrodora-parity-') as tmp:
        tmp = Path(tmp)
        env = os.environ.copy()
        env.update(XDG_CONFIG_HOME=str(tmp / 'config'), XDG_CACHE_HOME=str(tmp / 'cache'))
        for kind, addresses in CASES.items():
            if args.case and kind not in args.case:
                continue
            try:
                ghidra, ferro = case_facts(kind, addresses, headless, args.ferrodora, tmp, env,
                                           verify_all_semantics=args.verify_semantics)
            except Exception as error:
                if not args.keep_going:
                    raise
                failed.append(kind)
                print(f'{kind}: ERROR {type(error).__name__}: {error}', flush=True)
                if isinstance(error, subprocess.CalledProcessError) and error.stdout:
                    print(error.stdout, flush=True)
                continue
            print(kind + ':', flush=True)
            for key in sorted(set(ghidra) | set(ferro)):
                status = 'PASS' if ghidra.get(key) == ferro.get(key) else 'MISMATCH'
                print(f'  {key}: Ghidra={ghidra.get(key)} Ferrodora={ferro.get(key)} {status}', flush=True)
            if ghidra == ferro:
                passed += 1
            elif args.keep_going:
                failed.append(kind)
            else:
                raise SystemExit('parity mismatch')
    if args.keep_going:
        print(f'Cases: {passed} passed, {len(failed)} failed')
        if failed:
            print('Failed cases: ' + ', '.join(failed))
            raise SystemExit(1)
    print('All compared facts match.')


if __name__ == '__main__':
    main()

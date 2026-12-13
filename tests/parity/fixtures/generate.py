"""Generate the small PE, ELF and Mach-O fixtures (Python 3, no dependencies)."""
from pathlib import Path
import struct
P = Path(__file__).resolve().parent

def put(b, offset, fmt, value):
    struct.pack_into('<' + fmt, b, offset, value)

b = bytearray(0x400)
b[:2] = b'MZ'
put(b, 0x3c, 'I', 0x80)
b[0x80:0x84] = b'PE\0\0'
for offset, fmt, value in [(0x84,'H',0x14c),(0x86,'H',1),(0x94,'H',0xe0),(0x96,'H',0x102),(0x98,'H',0x10b),(0xa8,'I',0x1000),(0xb4,'I',0x400000),(0xb8,'I',0x1000),(0xbc,'I',0x200),(0xd0,'I',0x2000),(0xd4,'I',0x200),(0xdc,'H',3),(0xf4,'I',16)]:
    put(b, offset, fmt, value)
s = 0x178
b[s:s+8] = b'.text\0\0\0'
for offset, value in [(8,4),(12,0x1000),(16,0x200),(20,0x200),(36,0x60000020)]:
    put(b, s+offset, 'I', value)
b[0x200:0x204] = b'\x90\xc3\xde\xad'
(P/'sample.pe').write_bytes(b)

# AMD64 PE32+ with two runtime functions and a bilingual named RCDATA resource.
tables = bytearray(b)
tables[0x188:0x1b0] = b[s:s + 40]
tables[0xf4:0x188] = bytes(0x188 - 0xf4)
put(tables, 0x84, 'H', 0x8664)
struct.pack_into('<HHH', tables, 0x94, 0xf0, 0x22, 0x20b)
put(tables, 0xb0, 'Q', 0x140000000)
put(tables, 0x104, 'I', 16)
put(tables, 0x190, 'I', 0x200)
struct.pack_into('<4I', tables, 0x118, 0x1080, 0x80, 0x1040, 24)
tables[0x200:0x204] = b'\x90\xc3\x90\xc3'
struct.pack_into('<6I', tables, 0x240, 0x1000, 0x1002, 0x1060, 0x1002, 0x1004, 0x1064)
tables[0x260] = tables[0x264] = 1
struct.pack_into('<HHII', tables, 0x28c, 0, 1, 10, 0x80000018)
struct.pack_into('<HHII', tables, 0x2a4, 1, 0, 0x80000070, 0x80000030)
struct.pack_into('<HH4I', tables, 0x2bc, 0, 2, 1033, 0x50, 1041, 0x60)
struct.pack_into('<8I', tables, 0x2d0, 0x1100, 3, 1252, 0, 0x1104, 4, 1200, 0)
struct.pack_into('<H8s', tables, 0x2f0, 4, 'demo'.encode('utf-16le'))
tables[0x300:0x308] = b'abc\0d\0e\0'
(P/'tables.pe').write_bytes(tables)

# Separate PE32 fixture with two named, non-forwarded exports. The directory
# and its tables live within the existing file-backed section.
exports = bytearray(b)
put(exports, s + 8, 'I', 0x200)  # mapped virtual extent covers export tables
put(exports, 0xf8, 'I', 0x1040)  # export directory RVA
put(exports, 0xfc, 'I', 0x80)    # directory extent (excluding code)
for offset, value in [(0x24c, 0x1090), (0x250, 1), (0x254, 2),
                      (0x258, 2), (0x25c, 0x1068), (0x260, 0x1070),
                      (0x264, 0x1078), (0x268, 0x1000), (0x26c, 0x1001),
                      (0x270, 0x1098), (0x274, 0x109e)]:
    put(exports, offset, 'I', value)
put(exports, 0x278, 'H', 0)
put(exports, 0x27a, 'H', 1)
exports[0x290:0x298] = b'fixture\0'
exports[0x298:0x29e] = b'alpha\0'
exports[0x29e:0x2a3] = b'beta\0'
(P/'exports.pe').write_bytes(exports)

# Bound imports in header space and delay imports in the mapped section.
imports = bytearray(b)
put(imports, s + 8, 'I', 0x200)
put(imports, 0x150, 'I', 0x1a0)
put(imports, 0x154, 'I', 0x38)
put(imports, 0x1a0, 'I', 0x12345678)
put(imports, 0x1a4, 'H', 24)
put(imports, 0x1a6, 'H', 1)
put(imports, 0x1a8, 'I', 0x23456789)
put(imports, 0x1ac, 'H', 34)
imports[0x1b8:0x1c2] = b'bound.dll\0'
imports[0x1c2:0x1ce] = b'forward.dll\0'
put(imports, 0x160, 'I', 0x1040)
put(imports, 0x164, 'I', 0x40)
for offset, value in [(0x240, 1), (0x244, 0x10a0), (0x24c, 0x10c0),
                      (0x250, 0x10b0), (0x25c, 0x3456789a),
                      (0x2b0, 0x10d0), (0x2b4, 0x8000002a),
                      (0x2c0, 0x401000), (0x2c4, 0x401001)]:
    put(imports, offset, 'I', value)
imports[0x2a0:0x2aa] = b'delay.dll\0'
put(imports, 0x2d0, 'H', 7)
imports[0x2d2:0x2d8] = b'hello\0'
(P/'imports.pe').write_bytes(imports)


# PE32 TLS directory with a template, writable index and two callback VAs.
tls = bytearray(b)
put(tls, s + 8, 'I', 0x200)
put(tls, s + 36, 'I', 0xe0000020)
struct.pack_into('<II', tls, 0xf8 + 9 * 8, 0x1040, 24)
struct.pack_into('<6I', tls, 0x240, 0x401080, 0x401084, 0x401088, 0x401090, 12, 0x300000)
tls[0x280:0x284] = b'data'
struct.pack_into('<III', tls, 0x290, 0x401000, 0x401001, 0)
(P/'tls.pe').write_bytes(tls)

# Two HIGHLOW relocations and two debug records with distinct payloads.
metadata = bytearray(b)
put(metadata, s + 8, 'I', 0x200)
struct.pack_into('<II', metadata, 0x210, 0x401000, 0x401001)
struct.pack_into('<II', metadata, 0xf8 + 5 * 8, 0x1040, 12)
struct.pack_into('<IIHH', metadata, 0x240, 0x1000, 12, 0x3010, 0x3014)
struct.pack_into('<II', metadata, 0xf8 + 6 * 8, 0x1060, 56)
struct.pack_into('<IIHHIIII', metadata, 0x260, 0, 0x12345678, 1, 2, 2, 36, 0x10a0, 0x2a0)
struct.pack_into('<IIHHIIII', metadata, 0x27c, 0, 0x23456789, 3, 4, 11, 16, 0x10d0, 0x2d0)
struct.pack_into('<4s16sI12s', metadata, 0x2a0, b'RSDS', bytes(range(16)), 1, b'fixture.pdb')
metadata[0x2d0:0x2e0] = bytes(range(16))
(P/'metadata.pe').write_bytes(metadata)

b = bytearray(0x104)
b[:4] = b'\xcf\xfa\xed\xfe'
for offset, fmt, value in [(4,'I',0x1000007),(8,'I',3),(12,'I',2),(16,'I',1),(20,'I',152),(32,'I',0x19),(36,'I',152),(56,'Q',0x2000),(64,'Q',4),(72,'Q',0x100),(80,'Q',4),(88,'I',7),(92,'I',5),(96,'I',1),(136,'Q',0x2000),(144,'Q',4),(152,'I',0x100),(168,'I',0x80000400)]:
    put(b, offset, fmt, value)
b[40:46] = b'__TEXT'
b[104:110] = b'__text'
b[120:126] = b'__TEXT'
b[0x100:0x104] = b'\x90\xc3\xde\xad'
(P/'sample.macho').write_bytes(b)

# A big-endian fat32 header with two page-aligned, thin 64-bit executables.
# Each embedded Mach-O retains slice-relative file offsets.
x86 = bytes(b)
arm = bytearray(b)
put(arm, 4, 'I', 0x100000c)  # CPU_TYPE_ARM64
put(arm, 8, 'I', 0)           # CPU_SUBTYPE_ARM64_ALL
put(arm, 56, 'Q', 0x3000)
put(arm, 136, 'Q', 0x3000)
arm[0x100:0x104] = bytes.fromhex('c0035fd6')  # ret
fat = bytearray(0x2000 + len(arm))
struct.pack_into('>II', fat, 0, 0xcafebabe, 2)
struct.pack_into('>IIIII', fat, 8, 0x1000007, 3, 0x1000, len(x86), 12)
struct.pack_into('>IIIII', fat, 28, 0x100000c, 0, 0x2000, len(arm), 12)
fat[0x1000:0x1000 + len(x86)] = x86
fat[0x2000:0x2000 + len(arm)] = arm
(P/'sample.fat').write_bytes(fat)

# Load configuration through GuardFlags in both optional header formats.
for wide in (False, True):
    config = bytearray(tables if wide else (P / 'sample.pe').read_bytes())
    directory = 0x108 if wide else 0xf8
    config[directory:directory + 128] = bytes(128)
    config[0x240:] = bytes(0x1c0)
    put(config, 0x190 if wide else s + 8, 'I', 0x200)
    size = 148 if wide else 92
    struct.pack_into('<II', config, directory + 80, 0x1040, size)
    put(config, 0x240, 'I', size)
    put(config, 0x254, 'I', 12345)
    if wide:
        struct.pack_into('<QI', config, 0x280, 0x100000001, 2)
        struct.pack_into('<QQQ', config, 0x298, 0x140001100, 0x140001120, 1)
    else:
        struct.pack_into('<II', config, 0x26c, 2, 1)
        struct.pack_into('<III', config, 0x27c, 0x401100, 0x401120, 1)
    put(config, 0x240 + size - 4, 'I', 0x100)
    (P / ('config64.pe' if wide else 'config32.pe')).write_bytes(config)

# Two synthetic WIN_CERTIFICATE records after the last mapped section.
certs = bytearray((P / 'sample.pe').read_bytes())
struct.pack_into('<II', certs, 0xf8 + 4 * 8, len(certs), 32)
certs.extend(struct.pack('<IHH3s5x', 11, 0x100, 1, b'abc'))
certs.extend(struct.pack('<IHH8s', 16, 0x200, 2, b'abcdefgh'))
(P / 'certificates.pe').write_bytes(certs)

# Preserve the section prefix but truncate its declared raw extent.
short = bytearray((P / 'sample.pe').read_bytes()[:0x204])
put(short, s + 8, 'I', 0x200)
put(short, 0xf4, 'I', 100)
put(short, 0xd4, 'I', 0x400)
(P / 'short.pe').write_bytes(short)
oversized = bytearray((P / 'sample.pe').read_bytes())
put(oversized, s + 8, 'I', 8)
put(oversized, s + 16, 'I', 0xffffffff)
oversized[0x204:0x208] = b'tail'
(P / 'oversized.pe').write_bytes(oversized)

# ELF32 EM_DSPIC30F. Each RAM byte is followed by a zero in the file.
pic = bytearray(0x80 + 6 * 40)
pic[:7] = b'\x7fELF\x01\x01\x01'
struct.pack_into('<HHIIIIIHHHHHH', pic, 16, 1, 118, 1, 0, 0, 0x80, 1,
                 52, 0, 0, 40, 6, 5)
pic[0x34:0x42] = bytes.fromhex('11223300 44556600 770088009900')
names = b'\0.text\0.text.second\0.data\0.bss\0.shstrtab\0'
pic[0x48:0x48 + len(names)] = names
for index, (name, kind, flags, offset, size, alignment) in enumerate([
        (b'.text', 1, 6, 0x34, 4, 2),
        (b'.text.second', 1, 6, 0x38, 4, 4),
        (b'.data', 1, 3, 0x3c, 6, 1),
        (b'.bss', 8, 3, 0x42, 6, 4),
        (b'.shstrtab', 3, 0, 0x48, len(names), 1)], 1):
    struct.pack_into('<10I', pic, 0x80 + index * 40, names.index(name), kind,
                     flags, 0, offset, size, 0, 0, alignment, 0)
(P / 'pic30.o').write_bytes(pic)

# Swap slice order to exercise fat_arch_64 independently of the fat32 case.
wide_fat = bytearray(0x2000 + len(x86))
struct.pack_into('>II', wide_fat, 0, 0xcafebabf, 2)
struct.pack_into('>IIQQII', wide_fat, 8, 0x100000c, 0, 0x1000, len(arm), 12, 0)
struct.pack_into('>IIQQII', wide_fat, 40, 0x1000007, 3, 0x2000, len(x86), 12, 0)
wide_fat[0x1000:0x1000 + len(arm)] = arm
wide_fat[0x2000:] = x86
(P / 'sample.fat64').write_bytes(wide_fat)

# COR20 header and BSJB metadata with an empty tables stream and a string heap.
clr = bytearray((P / 'sample.pe').read_bytes())
put(clr, 0x180, 'I', 0x200)
struct.pack_into('<II', clr, 0x168, 0x1040, 72)
struct.pack_into('<IHHIIII', clr, 0x240, 72, 2, 5, 0x1100, 96, 1, 0)
struct.pack_into('<4sHHII12sHH', clr, 0x300, b'BSJB', 1, 1, 0, 12, b'v4.0.30319', 0, 2)
struct.pack_into('<II4sII12s', clr, 0x320, 64, 24, b'#~', 88, 8, b'#Strings')
struct.pack_into('<IBBBBQQ', clr, 0x340, 0, 2, 0, 0, 1, 0, 0)
clr[0x358:0x360] = b'\0Hello!\0'
(P / 'clr.pe').write_bytes(clr)

# PE32 counted tables, two Guard CF entries with a flag byte each.
nested = bytearray((P / 'config32.pe').read_bytes())
for pos in (0x14c, 0x240):
    put(nested, pos, 'I', 172)
put(nested, 0x260, 'I', 0x401150)
struct.pack_into('<III', nested, 0x290, 0x401130, 2, 0x10000500)
struct.pack_into('<IIII', nested, 0x2a8, 0x401140, 1, 0x401144, 1)
struct.pack_into('<II', nested, 0x2e4, 0x401148, 1)
put(nested, 0x320, 'I', 0x1001)
struct.pack_into('<IBIB', nested, 0x330, 0x1000, 1, 0x1002, 2)
struct.pack_into('<III', nested, 0x340, 0x1100, 0x1003, 0x1004)
struct.pack_into('<II', nested, 0x350, 0x401003, 0)
(P / 'nested.pe').write_bytes(nested)

# A fourth section header would straddle the start of the first raw section.
partial = bytearray((P / 'sample.pe').read_bytes())
put(partial, 0x86, 'H', 4)
put(partial, 0x180, 'I', 0x200)
partial[0x200:0x204] = bytes(4)
partial[0x220:0x224] = b'keep'
(P / 'partial.pe').write_bytes(partial)

rebased = bytearray((P / 'config64.pe').read_bytes())
rebased[0x108:0x188] = bytes(128)
struct.pack_into('<II', rebased, 0x130, 0x1040, 12)
struct.pack_into('<QQ', rebased, 0x210, 0x140001000, 0x140001001)
struct.pack_into('<IIHH', rebased, 0x240, 0x1000, 12, 0xa010, 0xa018)
(P / 'rebase64.pe').write_bytes(rebased)

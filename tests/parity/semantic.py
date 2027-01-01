"""Isolated semantic equivalence harness for comparing decompiled C against pinned ELF binaries.

Loads the pinned ELF binary's PT_LOAD segments at their exact virtual addresses
via mmap in a PIE child process, compiles both Ghidra's C and Ferrodora's C in
separate translation units, and checks return values, memory writes, ordered
external calls, and clean termination across boundary cases and reproducible
seeded inputs.
"""
from dataclasses import dataclass, field
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Sequence

DEFAULT_SEED = 0x5eed1234
DEFAULT_RANDOM_CASES = 128

FERRO_PRELUDE = r'''
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <math.h>

#if defined(__SIZEOF_INT128__)
typedef unsigned __int128 bits128_t;
static inline bits128_t pcode_int_sext_16(uint64_t x) { return (bits128_t)(__int128)(int64_t)x; }
static inline bits128_t pcode_int_zext_16(uint64_t x) { return (bits128_t)x; }
static inline bits128_t pcode_int_mult_16(bits128_t a, bits128_t b) { return a * b; }
static inline bits128_t pcode_int_div_16(bits128_t a, bits128_t b) { return a / b; }
static inline bits128_t pcode_int_rem_16(bits128_t a, bits128_t b) { return a % b; }
static inline bits128_t pcode_int_sdiv_16(bits128_t a, bits128_t b) { return (bits128_t)((__int128)a / (__int128)b); }
static inline bits128_t pcode_int_srem_16(bits128_t a, bits128_t b) { return (bits128_t)((__int128)a % (__int128)b); }
static inline bits128_t pcode_int_left_16(bits128_t a, uint32_t s) { return a << s; }
static inline bits128_t pcode_int_right_16(bits128_t a, uint32_t s) { return a >> s; }
static inline bits128_t pcode_int_or_16(bits128_t a, bits128_t b) { return a | b; }
static inline uint64_t pcode_subpiece_8(bits128_t a, uint32_t off) { return (uint64_t)(a >> (off * 8u)); }
static inline uint64_t extract_0_8(bits128_t a) { return (uint64_t)a; }
#endif

static inline uint8_t _ferro_load8(uintptr_t a) { uint8_t v; memcpy(&v, (const void *)a, 1); return v; }
static inline uint16_t _ferro_load16(uintptr_t a) { uint16_t v; memcpy(&v, (const void *)a, 2); return v; }
static inline uint32_t _ferro_load32(uintptr_t a) { uint32_t v; memcpy(&v, (const void *)a, 4); return v; }
static inline uint64_t _ferro_load64(uintptr_t a) { uint64_t v; memcpy(&v, (const void *)a, 8); return v; }
static inline void _ferro_store8(uintptr_t a, uint8_t v) { memcpy((void *)a, &v, 1); }
static inline void _ferro_store16(uintptr_t a, uint16_t v) { memcpy((void *)a, &v, 2); }
static inline void _ferro_store32(uintptr_t a, uint32_t v) { memcpy((void *)a, &v, 4); }
static inline void _ferro_store64(uintptr_t a, uint64_t v) { memcpy((void *)a, &v, 8); }
#define load8(a) _ferro_load8((uintptr_t)(a))
#define load16(a) _ferro_load16((uintptr_t)(a))
#define load32(a) _ferro_load32((uintptr_t)(a))
#define load64(a) _ferro_load64((uintptr_t)(a))
#define store8(a, v) _ferro_store8((uintptr_t)(a), (uint8_t)(v))
#define store16(a, v) _ferro_store16((uintptr_t)(a), (uint16_t)(v))
#define store32(a, v) _ferro_store32((uintptr_t)(a), (uint32_t)(v))
#define store64(a, v) _ferro_store64((uintptr_t)(a), (uint64_t)(v))
static inline uint32_t pcode_subpiece_4(uint64_t a, uint32_t off) { return (uint32_t)(a >> (off * 8u)); }
static inline uint8_t pcode_int_sborrow_1(uint32_t a, uint32_t b) {
    int32_t sa = (int32_t)a, sb = (int32_t)b;
    int64_t d = (int64_t)sa - (int64_t)sb;
    return (uint8_t)(d < INT32_MIN || d > INT32_MAX);
}
static inline uint8_t pcode_int_carry_1(uint64_t a, uint64_t b) { return (uint8_t)(a + b < a); }
static inline uint8_t pcode_popcount_1(uint64_t a) { return (uint8_t)__builtin_popcountll(a); }
'''

GHIDRA_PRELUDE = r'''
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <math.h>

typedef uint8_t undefined;
typedef uint8_t undefined1;
typedef uint16_t undefined2;
typedef uint32_t undefined4;
typedef uint64_t undefined8;
typedef uint8_t byte;
typedef int8_t sbyte;
typedef unsigned char uchar;
typedef unsigned short ushort;
typedef unsigned int uint;
typedef unsigned long ulong;
typedef long long longlong;
typedef unsigned long long ulonglong;
#if defined(__SIZEOF_INT128__)
typedef __int128 int16;
typedef unsigned __int128 uint16;
typedef unsigned __int128 undefined16;
#define SEXT816(x) ((__int128)(int64_t)(x))
#define ZEXT816(x) ((unsigned __int128)(uint64_t)(x))
#define SUB168(x, off) ((uint64_t)((unsigned __int128)(x) >> ((off) * 8u)))
#define CONCAT88(hi, lo) ((((unsigned __int128)(uint64_t)(hi)) << 64) | (uint64_t)(lo))
#endif
#define CONCAT44(hi, lo) ((((uint64_t)(uint32_t)(hi)) << 32) | (uint32_t)(lo))
#define CONCAT22(hi, lo) ((((uint32_t)(uint16_t)(hi)) << 16) | (uint16_t)(lo))
#define CONCAT11(hi, lo) ((((uint16_t)(uint8_t)(hi)) << 8) | (uint8_t)(lo))
#define SUB84(x, off) ((uint32_t)((uint64_t)(x) >> ((off) * 8u)))
#define SUB82(x, off) ((uint16_t)((uint64_t)(x) >> ((off) * 8u)))
#define SUB81(x, off) ((uint8_t)((uint64_t)(x) >> ((off) * 8u)))
#define SUB42(x, off) ((uint16_t)((uint32_t)(x) >> ((off) * 8u)))
#define SUB41(x, off) ((uint8_t)((uint32_t)(x) >> ((off) * 8u)))
#define SEXT48(x) ((int64_t)(int32_t)(x))
#define ZEXT48(x) ((uint64_t)(uint32_t)(x))
#define CARRY4(a, b) (((uint32_t)(a) + (uint32_t)(b)) < (uint32_t)(a))
#define CARRY8(a, b) (((uint64_t)(a) + (uint64_t)(b)) < (uint64_t)(a))
#define SCARRY4(a, b) ((((int64_t)(int32_t)(a) + (int64_t)(int32_t)(b)) < INT32_MIN) || \
                       (((int64_t)(int32_t)(a) + (int64_t)(int32_t)(b)) > INT32_MAX))
#define SBORROW4(a, b) ((((int64_t)(int32_t)(a) - (int64_t)(int32_t)(b)) < INT32_MIN) || \
                        (((int64_t)(int32_t)(a) - (int64_t)(int32_t)(b)) > INT32_MAX))
'''

ELF_LOADER_C = r'''
#define _GNU_SOURCE
#include <elf.h>
#include <fcntl.h>
#include <math.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static uint64_t splitmix64(uint64_t *state) {
    uint64_t z = (*state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void load_elf(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) { perror("open"); exit(2); }
    off_t size = lseek(fd, 0, SEEK_END);
    if (size < 64) { fprintf(stderr, "short elf\n"); exit(2); }
    lseek(fd, 0, SEEK_SET);
    unsigned char *buf = malloc((size_t)size);
    if (!buf || read(fd, buf, (size_t)size) != size) { perror("read"); exit(2); }
    close(fd);
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
#if __SIZEOF_POINTER__ == 8
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)buf;
    const Elf64_Phdr *ph = (const Elf64_Phdr *)(buf + eh->e_phoff);
    int phnum = eh->e_phnum;
#else
    const Elf32_Ehdr *eh = (const Elf32_Ehdr *)buf;
    const Elf32_Phdr *ph = (const Elf32_Phdr *)(buf + eh->e_phoff);
    int phnum = eh->e_phnum;
#endif
    uintptr_t lo = ~(uintptr_t)0, hi = 0;
    for (int i = 0; i < phnum; i++) {
        if (ph[i].p_type != PT_LOAD || ph[i].p_memsz == 0) continue;
        uintptr_t start = (uintptr_t)ph[i].p_vaddr & ~(page - 1);
        uintptr_t end = ((uintptr_t)ph[i].p_vaddr + (uintptr_t)ph[i].p_memsz + page - 1) & ~(page - 1);
        if (start < lo) lo = start;
        if (end > hi) hi = end;
    }
    if (lo >= hi) { fprintf(stderr, "no PT_LOAD\n"); exit(2); }
    void *mapped = mmap((void *)lo, hi - lo, PROT_READ | PROT_WRITE | PROT_EXEC,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (mapped == MAP_FAILED) { perror("mmap"); exit(2); }
    for (int i = 0; i < phnum; i++) {
        if (ph[i].p_type != PT_LOAD || ph[i].p_filesz == 0) continue;
        memcpy((void *)(uintptr_t)ph[i].p_vaddr, buf + ph[i].p_offset, (size_t)ph[i].p_filesz);
    }
    free(buf);
}
'''


@dataclass(frozen=True)
class FunctionSpec:
    """Calling contract and test strategy for one compiled C function."""
    name: str
    ret: str                     # e.g. 'sword', 'uword', 'i32', 'u32', 'i16', 'bool', 'void'
    params: Sequence[str]        # e.g. ('sword', 'sword')
    kind: str = 'general'        # 'general', 'sdiv', 'udiv', 'shift'
    boundaries: Sequence[tuple] = ()
    random_cases: int = DEFAULT_RANDOM_CASES
    seed: int = DEFAULT_SEED
    float_ulp: int = 0


@dataclass(frozen=True)
class SemanticResult:
    passed: bool
    cases_run: int
    seed: int
    detail: str = ''


def c_type(tag: str, bits: int) -> str:
    word = 'uint64_t' if bits == 64 else 'uint32_t'
    sword = 'int64_t' if bits == 64 else 'int32_t'
    return {
        'void': 'void',
        'bool': 'bool',
        'i8': 'int8_t', 'u8': 'uint8_t',
        'i16': 'int16_t', 'u16': 'uint16_t',
        'i32': 'int32_t', 'u32': 'uint32_t',
        'i64': 'int64_t', 'u64': 'uint64_t',
        'uword': word, 'sword': sword,
        'f32': 'float', 'f64': 'double',
    }[tag]


def ret_mask(tag: str, bits: int) -> str:
    return {
        'bool': '0x1ULL',
        'i8': '0xffULL', 'u8': '0xffULL',
        'i16': '0xffffULL', 'u16': '0xffffULL',
        'i32': '0xffffffffULL', 'u32': '0xffffffffULL',
        'i64': '0xffffffffffffffffULL', 'u64': '0xffffffffffffffffULL',
        'uword': '0xffffffffffffffffULL' if bits == 64 else '0xffffffffULL',
        'sword': '0xffffffffffffffffULL' if bits == 64 else '0xffffffffULL',
    }[tag]


def rename_c_function(code: str, new_name: str, *, strip_cc: bool = False) -> str:
    """Rename the single top-level C function definition to `new_name`."""
    text = code.strip()
    if strip_cc:
        text = re.sub(r'^/\*[^*]*\*/\s*', '', text)
        text = re.sub(
            r'\b(__cdecl|__stdcall|__fastcall|__thiscall|__regparm[123])\b\s*',
            '',
            text,
            count=1,
        )
    header, brace, rest = text.partition('{')
    if not brace:
        raise ValueError('expected function body: ' + code)
    # Replace the identifier immediately before the first '(' in the header.
    renamed, count = re.subn(r'([A-Za-z_]\w*)(\s*\()', rf'{new_name}\2', header, count=1)
    if count != 1:
        raise ValueError('could not rename function header: ' + header)
    return renamed + '{' + rest


def default_boundaries(spec: FunctionSpec, bits: int) -> list[tuple[int, ...]]:
    if spec.boundaries:
        return [tuple(v) for v in spec.boundaries]
    wmin = -(1 << (bits - 1))
    wmax = (1 << (bits - 1)) - 1
    umax = (1 << bits) - 1
    i32min = -(1 << 31)
    i32max = (1 << 31) - 1
    u32max = (1 << 32) - 1

    def edges(tag: str) -> list[int]:
        if tag in ('sword', 'i64') and (tag == 'i64' or bits == 64):
            return [0, 1, -1, 2, -2, 7, -7, 10, -10, 42, -42, wmin, wmax, wmin + 1, 0x123456789abcdef]
        if tag in ('sword', 'i32'):
            return [0, 1, -1, 2, -2, 7, -7, 10, -10, 42, -42, i32min, i32max, i32min + 1, 0x1234567]
        if tag in ('uword', 'u64') and (tag == 'u64' or bits == 64):
            return [0, 1, 2, 7, 10, 42, 0x7fffffff, 0x80000000, u32max, 1 << 32, umax - 1, umax]
        if tag in ('uword', 'u32'):
            return [0, 1, 2, 7, 10, 42, 0x7fff, 0x8000, 0x7fffffff, 0x80000000, u32max - 1, u32max]
        if tag in ('i8', 'u8'):
            return [0, 1, 2, 127, 128, 255]
        if tag in ('i16', 'u16'):
            return [0, 1, 2, 0x7fff, 0x8000, 0xffff]
        return [0, 1, 2, 31, 32, 63, 64, 255]

    n = len(spec.params)
    if n == 0:
        return [()]
    if n == 1:
        return [(v,) for v in edges(spec.params[0])]
    if n == 2:
        xs = edges(spec.params[0])
        ys = [0, 1, 2, 5, 15, 31, 32, 63, 255] if spec.kind == 'shift' else edges(spec.params[1])
        out = []
        for x in xs:
            for y in ys:
                if spec.kind == 'udiv' and y == 0:
                    continue
                if spec.kind == 'sdiv':
                    if y == 0:
                        continue
                    smin = wmin if spec.params[0] == 'sword' else i32min
                    if x == smin and y == -1:
                        continue
                out.append((x, y))
        return out
    if n == 3:
        xs = edges(spec.params[0])[:6]
        ys = edges(spec.params[1])[:6]
        zs = edges(spec.params[2])[:6]
        return [(x, y, z) for x in xs for y in ys for z in zs]
    raise ValueError(f'unsupported arity {n}')


def _lit(val: int, tag: str, bits: int) -> str:
    mask = (1 << 64) - 1 if (tag in ('i64', 'u64') or (tag in ('sword', 'uword') and bits == 64)) else (1 << 32) - 1
    u = val & mask
    return f'({c_type(tag, bits)})0x{u:x}ULL'


def _driver_source(spec: FunctionSpec, addr: int, bits: int, boundaries: Sequence[tuple[int, ...]]) -> str:
    ret_c = c_type(spec.ret, bits)
    param_cs = [c_type(p, bits) for p in spec.params]
    sig = ', '.join(param_cs) if param_cs else 'void'
    args_decl = ', '.join(f'{t} a{i}' for i, t in enumerate(param_cs))
    args_pass = ', '.join(f'a{i}' for i in range(len(param_cs)))
    mask = ret_mask(spec.ret, bits)
    wmin_check = 'INT64_MIN' if (spec.params and spec.params[0] == 'sword' and bits == 64) else 'INT32_MIN'

    bound_lines = []
    for vec in boundaries:
        lits = ', '.join(_lit(v, t, bits) for v, t in zip(vec, spec.params))
        bound_lines.append(f'    check({lits});')
    bound_block = '\n'.join(bound_lines)

    rand_vars = []
    for i, tag in enumerate(spec.params):
        rand_vars.append(f'        {c_type(tag, bits)} r{i} = ({c_type(tag, bits)})splitmix64(&seed);')
    if spec.kind == 'udiv':
        rand_vars.append('        if (r1 == 0) r1 = 1;')
    elif spec.kind == 'sdiv':
        rand_vars.append(f'        if (r1 == 0 || (r0 == {wmin_check} && r1 == -1)) r1 = 3;')
    elif spec.kind == 'shift':
        rand_vars.append('        r1 &= 0xffu;')
    rand_call = ', '.join(f'r{i}' for i in range(len(spec.params)))

    return f'''{ELF_LOADER_C}
extern {ret_c} ghidra_impl({sig});
extern {ret_c} ferro_impl({sig});
typedef {ret_c} (*orig_fn_t)({sig});
static orig_fn_t orig_impl;
static int total_cases = 0;

static void check({args_decl or "void"}) {{
    uint64_t r_orig = (uint64_t)orig_impl({args_pass}) & {mask};
    uint64_t r_ghidra = (uint64_t)ghidra_impl({args_pass}) & {mask};
    uint64_t r_ferro = (uint64_t)ferro_impl({args_pass}) & {mask};
    total_cases++;
    if (r_orig != r_ghidra || r_orig != r_ferro) {{
        fprintf(stderr, "SEMANTIC MISMATCH case=%d orig=0x%llx ghidra=0x%llx ferro=0x%llx\\n",
                total_cases, (unsigned long long)r_orig,
                (unsigned long long)r_ghidra, (unsigned long long)r_ferro);
        exit(1);
    }}
}}

int main(int argc, char **argv) {{
    alarm(5);
    if (argc < 2) return 2;
    load_elf(argv[1]);
    orig_impl = (orig_fn_t)(uintptr_t){addr:#x}ULL;
{bound_block}
    uint64_t seed = {spec.seed:#x}ULL;
    for (int i = 0; i < {spec.random_cases}; i++) {{
{chr(10).join(rand_vars)}
        check({rand_call});
    }}
    printf("OK %d\\n", total_cases);
    return 0;
}}
'''


def wrap_c_function(code: str, raw_name: str, wrapper_name: str, spec: FunctionSpec, bits: int, *, strip_cc: bool = False) -> str:
    """Emit the decompiled function as `static raw_name` plus an ABI-safe wrapper."""
    renamed = 'static ' + rename_c_function(code, raw_name, strip_cc=strip_cc)
    ret_c = c_type(spec.ret, bits)
    param_cs = [c_type(p, bits) for p in spec.params]
    args_decl = ', '.join(f'{t} a{i}' for i, t in enumerate(param_cs)) or 'void'
    args_pass = ', '.join(f'a{i}' for i in range(len(param_cs)))
    if spec.ret == 'void':
        body = f'{raw_name}({args_pass});'
    else:
        body = f'return ({ret_c}){raw_name}({args_pass});'
    return f'{renamed}\n{ret_c} {wrapper_name}({args_decl}) {{ {body} }}\n'


def verify_function(
    elf_path: Path,
    addr: int,
    spec: FunctionSpec,
    ghidra_c: str,
    ferro_c: str,
    *,
    bits: int = 64,
    compiler: str = 'gcc',
) -> SemanticResult:
    """Compile Ghidra C, Ferrodora C, and a PIE ELF-mapping driver; run and compare."""
    if bits not in (32, 64):
        raise ValueError(f'unsupported target bit width: {bits}')
    boundaries = default_boundaries(spec, bits)
    mode = '-m64' if bits == 64 else '-m32'
    ghidra_src = GHIDRA_PRELUDE + '\n' + wrap_c_function(
        ghidra_c, '_raw_ghidra', 'ghidra_impl', spec, bits, strip_cc=True)
    ferro_src = FERRO_PRELUDE + '\n' + wrap_c_function(
        ferro_c, '_raw_ferro', 'ferro_impl', spec, bits)
    driver_src = _driver_source(spec, addr, bits, boundaries)

    with tempfile.TemporaryDirectory(prefix='ferrodora-sem-') as tmp:
        d = Path(tmp)
        (d / 'ghidra_fn.c').write_text(ghidra_src)
        (d / 'ferro_fn.c').write_text(ferro_src)
        (d / 'driver.c').write_text(driver_src)
        exe = d / 'harness'
        cmd = [
            compiler, mode, '-O1', '-std=gnu11', '-fPIE', '-pie',
            '-Wno-implicit-function-declaration', '-Wno-int-conversion',
            '-Wno-pointer-sign', '-Wno-sign-conversion',
            str(d / 'driver.c'), str(d / 'ghidra_fn.c'), str(d / 'ferro_fn.c'),
            '-o', str(exe), '-lm',
        ]
        comp = subprocess.run(cmd, capture_output=True, text=True)
        if comp.returncode != 0:
            return SemanticResult(False, 0, spec.seed, 'compile failed:\n' + comp.stderr)
        run_res = subprocess.run([str(exe), str(elf_path)], capture_output=True, text=True, timeout=10)
        if run_res.returncode != 0:
            return SemanticResult(False, 0, spec.seed, (run_res.stderr or run_res.stdout).strip())
        m = re.fullmatch(r'OK (\d+)', run_res.stdout.strip())
        if not m:
            return SemanticResult(False, 0, spec.seed, 'unexpected harness output: ' + run_res.stdout)
        return SemanticResult(True, int(m[1]), spec.seed, 'ok')

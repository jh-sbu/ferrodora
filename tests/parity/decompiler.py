"""Compare the small C subset emitted for the pinned programs.

Keep all tokens by default. Each non-lexical rewrite below requires the
specific widths and statement shape that make the two spellings equivalent.
"""
import re

ENTRY = 0x401000


def entry_for(kind):
    return 0x4000 if kind in ('msp-abi', 'msp430x') else ENTRY


EXTRA_ENTRIES = {
    'msp-abi': (0x4014, 0x4018, 0x401e),
    'msp430x': (0x4006, 0x400e),
    'sparc32': (0x401028, 0x401030, 0x401038),
    'sparc64': (0x401028, 0x401030, 0x401038, 0x401044),
    'sparc64-nonwindow': (0x401028,),
    **dict.fromkeys(('la32f', 'la32d', 'la64f', 'la64d'),
                    (0x401030, 0x401038, 0x401040, 0x401048, 0x401050, 0x401058)),
    **dict.fromkeys(('stdcall', 'fastcall', 'thiscall', 'win32-cdecl'), (0x401020, 0x401030, 0x401040)),
    'ppc64': (0x401030, 0x401038, 0x40104c, 0x401060, 0x401068, 0x401070),
    'ppc64-mac': (0x401030, 0x401038),
    'ppc32': (0x401030, 0x401038, 0x40104c, 0x401060, 0x401068, 0x401070),
    'ppc32-mac': (0x401030, 0x401038),
    'mips64': (0x401034, 0x401044, 0x401050, 0x40105c, 0x401068, 0x401074),
    'o32': (0x401024, 0x401034, 0x401040, 0x40104c, 0x401058, 0x401064),
    'mips32-r6': (0x401020,),
    'rv64': (0x401030, 0x401038, 0x401040, 0x401048, 0x401050, 0x401058),
    'rv32': (0x401030, 0x40103c, 0x401044, 0x40104c, 0x401054, 0x40105c),
    'aapcs': (0x401020, 0x401028, 0x401038, 0x401048, 0x401050, 0x401058),
    'aapcs64': (0x401030, 0x401038, 0x401044, 0x401050, 0x401058, 0x401060),
    'aapcs64-ilp32': (0x401030, 0x401038),
    'cdecl': (0x401011, 0x401017, 0x401026, 0x401033, 0x40103a, 0x401045),
    'win64': (0x401017, 0x40101b, 0x401024, 0x40102d, 0x401031, 0x401034),
    'calls': (0x401014,),
    'typed': (0x401004, 0x40100d, 0x401016, 0x40101a, 0x40101d),
}

# System V AMD64 uses LP64. Win64 uses LLP64 and x86-32 uses ILP32.
# Ghidra's undefinedN denotes raw storage of the given width.
TYPES = {
    'undefined8': 'u64', 'ulong': 'u64', 'uint64_t': 'u64', 'long': 'i64', 'int64_t': 'i64',
    'ulonglong': 'u64', 'longlong': 'i64',
    'undefined4': 'u32', 'uint': 'u32', 'uint32_t': 'u32', 'int': 'i32', 'int32_t': 'i32',
    'undefined2': 'u16', 'ushort': 'u16', 'uint16_t': 'u16', 'short': 'i16', 'int16_t': 'i16',
    'undefined': 'u8', 'undefined1': 'u8', 'byte': 'u8', 'uchar': 'u8', 'uint8_t': 'u8',
    'sbyte': 'i8', 'char': 'i8', 'int8_t': 'i8',
    'bool': 'bool', '_Bool': 'bool', 'void': 'void',
}
LONG32_TYPES = {**TYPES, 'long': 'i32', 'ulong': 'u32'}
MSP_TYPES = {**LONG32_TYPES, 'int': 'i16', 'uint': 'u16'}
GO64_TYPES = {**TYPES, 'int': 'i64', 'uint': 'u64'}
TOKEN = re.compile(r'0x[0-9a-fA-F]+|[0-9]+|[A-Za-z_]\w*|==|!=|<=|>=|\S')
IDENT = re.compile(r'[A-Za-z_]\w*')


def declaration(text, types):
    tokens = TOKEN.findall(text)
    if (len(tokens) not in (2, 3) or tokens[0] not in types or
            tokens[1:-1] not in ([], ['*']) or not IDENT.fullmatch(tokens[-1])):
        raise ValueError('unsupported C declaration: ' + text)
    return types[tokens[0]] + ''.join(tokens[1:-1]), tokens[-1]


def split_function(code, types=TYPES):
    header, brace, rest = code.strip().partition('{')
    match = re.fullmatch(r'([^()]+)\(([^()]*)\)\s*', header)
    if not match or not brace or not rest.endswith('}'):
        raise ValueError('expected a complete C function: ' + code)
    result, name = declaration(match[1], types)
    params = [] if match[2].strip() == 'void' else [declaration(p, types) for p in match[2].split(',')]
    if len({n for _, n in params}) != len(params):
        raise ValueError('duplicate parameter in ' + header)
    return result, name, params, rest[:-1].strip()


def tokens(body, names, types):
    def normalize(word):
        if word[0].isdigit():
            return str(int(word, 0))
        return names.get(word, types.get(word, word))
    return ' '.join(map(normalize, TOKEN.findall(body)))


def countdown(body):
    # The loop counter is dead at exit. Ferrodora tests the old counter
    # and only commits the decrement on the back edge. Ghidra decrements
    # on every iteration and tests the new counter. Compare the post-test.
    m = re.fullmatch(
        r'[iu]32 (v\d+) ; bool (repeat_[0-9a-f]+) ; \1 = arg0 ; '
        r'do \{ \2 = \( (?:\( u32 \) )?\1 != (\d+) \) ; if \( \2 \) \{ '
        r'\1 = \( \( u32 \) \( \( u64 \) (?:\( u32 \) )?\1 - (\d+) \) \) ; '
        r'\} \} while \( \2 \) ; return (\d+) ;', body)
    if m:
        old, step, result = map(int, m.groups()[2:])
        if old < 2**32 and step < 2**32:
            stop = (old - step) % 2**32
            return f'do {{ arg0 = arg0 - {step} ; }} while ( arg0 != {stop} ) ; return {result} ;'
    return body.replace('arg0 = arg0 + - ', 'arg0 = arg0 - ')


def calls(body):
    # The only use of the 32-bit result is a zero test.
    m = re.fullmatch(
        r'[iu]32 (v\d+|iVar\d+) ; \1 = (sub_[0-9a-f]+) \( \) ; '
        r'if \( (?:! \( \1 == 0 \)|\1 != 0) \) \{ (sub_[0-9a-f]+) \( \) ; \} '
        r'return (\d+) ;', body)
    if not m:
        return body
    return f'u32 tmp = {m[2]} ( ) ; if ( tmp != 0 ) {{ {m[3]} ( ) ; }} return {m[4]} ;'


def typed_body(result, args, body):
    if result == 'i64' and args == ['i32']:
        # Sign extend to 64 bits, then interpret those bits as the signed result.
        if body == 'return ( ( u64 ) ( i32 ) arg0 ) ;':
            return 'return ( i64 ) arg0 ;'
        if body == 'return ( ( u64 ) ( ( u64 ) ( ( u64 ) ( i32 ) arg0 ) + 1 ) ) ;':
            return 'return ( i64 ) arg0 + 1 ;'
    if result == 'i32' and args == ['i16']:
        # Sign extend to 32 bits, then interpret those bits as the signed result.
        if body == 'return ( ( u32 ) ( i16 ) arg0 ) ;':
            return 'return ( i32 ) arg0 ;'
    if result == 'bool':
        # Widening a comparison preserves its zero-or-one range.
        if args in (['u32', 'u32'], ['u64', 'u64']) and (
            body in (
                'return ( arg0 < arg1 ) ;',
                'return ( ( u64 ) ( ( u32 ) ( arg0 < arg1 ) ) ) ;',
                'return ( ( u64 ) ( arg0 < arg1 ) ) ;',
                'return ( ( u32 ) ( arg0 < arg1 ) ) ;',
            )
            or re.fullmatch(
                r'bool (v\d+) ; if \( arg0 < arg1 \) \{ \1 = 1 ; \} else \{ \1 = 0 ; \} return \1 ;',
                body,
            )
        ):
            return 'return arg0 < arg1 ;'
        if args == ['i32'] and (
            body in (
                'return ( ( i32 ) arg0 < ( i32 ) 0 ) ;',
                'return ( ( u64 ) ( ( u32 ) ( ( i32 ) arg0 < ( i32 ) 0 ) ) ) ;',
                'return ( ( u64 ) ( ( i32 ) arg0 < ( i32 ) 0 ) ) ;',
                'return ( ( u32 ) ( ( i32 ) arg0 < ( i32 ) 0 ) ) ;',
            )
            or re.fullmatch(
                r'bool (v\d+) ; if \( \( i32 \) arg0 < \( i32 \) 0 \) \{ \1 = 1 ; \} else \{ \1 = 0 ; \} return \1 ;',
                body,
            )
        ):
            return 'return arg0 < 0 ;'
        if args == ['i64'] and (
            body in (
                'return ( ( i64 ) arg0 < ( i64 ) 0 ) ;',
                'return ( ( u64 ) ( ( i64 ) arg0 < ( i64 ) 0 ) ) ;',
            )
            or re.fullmatch(
                r'bool (v\d+) ; if \( \( i64 \) arg0 < \( i64 \) 0 \) \{ \1 = 1 ; \} else \{ \1 = 0 ; \} return \1 ;',
                body,
            )
        ):
            return 'return arg0 < 0 ;'
    if result == 'u64' and args == ['u64*']:
        if re.fullmatch(r'u64 (v\d+) ; \1 = load64 \( arg0 \) ; return \1 ;', body):
            return 'return * arg0 ;'
    if result == 'u32' and args == ['u32*']:
        if re.fullmatch(r'u32 (v\d+) ; \1 = load32 \( arg0 \) ; return \1 ;', body):
            return 'return * arg0 ;'
    if args == ['u32*', 'u32']:
        body = body.replace('store32 ( arg0 , arg1 ) ;', '* arg0 = arg1 ;')
        if result == 'u32*':
            body = body.replace(
                '* arg0 = arg1 ; return ( u32 * ) ( uintptr_t ) ( ( u32 ) ( ( u64 ) ( uintptr_t ) arg0 + 4 ) ) ;',
                '* arg0 = arg1 ; return arg0 + 1 ;',
            )
        return body
    if result == 'void' and args == ['u32*', 'u32*']:
        if re.fullmatch(r'u32 (v\d+) ; \1 = load32 \( arg1 \) ; store32 \( arg0 , \1 \) ; return ;', body):
            return '* arg0 = * arg1 ; return ;'
    if result == 'u32' and args == ['u32']:
        if re.fullmatch(r'u32 (v\d+) ; \1 = load32 \( \( \( u64 \) arg0 \) \) ; return \1 ;', body):
            return 'return * ( u32 * ) ( u64 ) arg0 ;'
        if body == 'return ( ( u32 ) ( ( u64 ) arg0 ^ 7 ) ) ;':
            return 'return arg0 ^ 7 ;'
    if args == ['u64*', 'u64']:
        return body.replace('store64 ( arg0 , arg1 ) ;', '* arg0 = arg1 ;')
    if args == ['u32', 'u32*']:
        return body.replace('store32 ( arg1 , arg0 ) ;', '* arg1 = arg0 ;')
    if result == 'u64*' and args == ['u64*']:
        if body == 'store64 ( arg0 , 0 ) ; return ( u64 * ) ( uintptr_t ) ( ( u64 ) ( ( u64 ) ( uintptr_t ) arg0 + 8 ) ) ;':
            return '* arg0 = 0 ; return arg0 + 1 ;'
    if result == 'u64*' and args == ['u64*', 'u64*']:
        if re.fullmatch(r'u64 (v\d+) ; \1 = load64 \( arg1 \) ; store64 \( arg0 , \1 \) ; return \( u64 \* \) \( uintptr_t \) \( \( u64 \) \( \( u64 \) \( uintptr_t \) arg0 \+ 8 \) \) ;', body):
            return '* arg0 = * arg1 ; return arg0 + 1 ;'
    return body


XOR_ROOTS = {
    'msp-abi': (6, 'u16'),
    **dict.fromkeys(('cdecl', 'win32-cdecl', 'stdcall', 'fastcall', 'x86-32-extra'), (4, 'u32')),
    **dict.fromkeys(('aapcs', 'o32', 'mips32-r6'), (6, 'u32')),
    'sparc32': (8, 'u32'),
    **dict.fromkeys(('rv32', 'ppc32', 'ppc32-mac', 'la32f', 'la32d', 'mips32-eabi'), (10, 'u32')),
    **dict.fromkeys(('win64', 'x86-64-extra'), (6, 'u64')),
    **dict.fromkeys(('sysv', 'sparc64'), (8, 'u64')),
    **dict.fromkeys(('aapcs64', 'rv64', 'mips64', 'ppc64', 'ppc64-mac', 'la64f', 'la64d'), (10, 'u64')),
    'aapcs64-go': (17, 'u64'),
    'mips64-32addr': (6, 'u64'),
}


def matrix_body(result, args, body, word):
    """Normalize only the compiler suite's full-width, side-effect-free returns."""
    if result == word and len(args) in (8, 10) and args == [word] * len(args):
        # Each leaf is a full-width parameter. Reduce the typed
        # XOR nodes from the inside out, preserving operand order.
        arg = f'arg[0-{len(args) - 1}]'
        term = rf'({arg}(?: \^ {arg})*)'
        node = rf'\( \( {word} \) \( \( u64 \) {term} \^ {term} \) \)'
        expr = body
        for _ in range(len(args) - 1):
            expr, count = re.subn(node, r'\1 ^ \2', expr, count=1)
            if not count:
                break
        if re.fullmatch(rf'return {arg}(?: \^ {arg}){{{len(args) - 1}}} ;', expr):
            return expr
    signed = 'i32' if word == 'u32' else 'i64'
    if result == signed and args == [signed, signed]:
        # Ferrodora widens the left operand to u64 then truncates the
        # result to the machine word. Keep the order and wrapping width.
        arithmetic = re.fullmatch(
            rf'return \( \( {word} \) \( \( u64 \) \( {word} \) (arg[01]) ([+-]) \( {word} \) (arg[01]) \) \) ;',
            body)
        if arithmetic:
            return 'return ' + ' '.join(arithmetic.groups()) + ' ;'
        divrem = re.fullmatch(
            rf'return \( \( {word} \) \( \( {signed} \) (arg[01]) ([/%]) \( {signed} \) (arg[01]) \) \) ;',
            body)
        if divrem:
            return 'return ' + ' '.join(divrem.groups()) + ' ;'
    if result == word and args == [word, word]:
        divrem = re.fullmatch(
            rf'return \( \( {word} \) \( \( u64 \) (arg[01]) ([/%]) (arg[01]) \) \) ;',
            body)
        if divrem:
            return 'return ' + ' '.join(divrem.groups()) + ' ;'
    if result == signed and args == [signed]:
        sdiv_k = re.fullmatch(
            rf'return \( \( {word} \) \( \( {signed} \) arg0 / \( {signed} \) (\d+) \) \) ;',
            body)
        if sdiv_k:
            return f'return arg0 / {sdiv_k[1]} ;'
        sar_k = re.fullmatch(
            rf'return \( \( {word} \) \( \( {signed} \) arg0 > > (\d+) \) \) ;',
            body)
        if sar_k:
            return f'return arg0 > > {sar_k[1]} ;'
    if result == word and args == [word]:
        udiv_k = re.fullmatch(
            rf'return \( \( {word} \) \( \( u64 \) arg0 / (\d+) \) \) ;',
            body)
        if udiv_k:
            return f'return arg0 / {udiv_k[1]} ;'
    if result == signed and args == [signed, 'u8']:
        sar_v = re.fullmatch(
            rf'return \( \( {word} \) \( \( {signed} \) arg0 > > \( \( u8 \) \( \( u64 \) arg1 & (\d+) \) \) \) \) ;',
            body)
        if sar_v:
            return f'return arg0 > > ( arg1 & {sar_v[1]} ) ;'
    if result == word and args == [word, 'u8']:
        shr_v = re.fullmatch(
            rf'return \( \( {word} \) \( \( u64 \) arg0 > > \( \( u8 \) \( \( u64 \) arg1 & (\d+) \) \) \) \) ;',
            body)
        if shr_v:
            return f'return arg0 > > ( arg1 & {shr_v[1]} ) ;'
    if result == signed and args == ['i8'] and body == f'return ( ( {word} ) ( i8 ) arg0 ) ;':
        return f'return ( {signed} ) arg0 ;'
    if result == 'bool' and args in (['u32', 'u32'], ['u64', 'u64']):
        cmp_u = re.fullmatch(r'return \( (arg[01]) (<=|<) (arg[01]) \) ;', body)
        if cmp_u:
            return 'return ' + ' '.join(cmp_u.groups()) + ' ;'
    if result == 'bool' and args == ['i32', 'i32']:
        cmp_s = re.fullmatch(r'return \( \( i32 \) (arg[01]) (<=|<) \( i32 \) (arg[01]) \) ;', body)
        if cmp_s:
            return 'return ' + ' '.join(cmp_s.groups()) + ' ;'
    return typed_body(result, args, body)


def msp_body(body, width):
    # Keep the exact order, address masks and widths on these word accesses.
    address = rf'\( \( {width} \) \( \( u64 \) (arg\d+) & (\d+) \) \)'
    load = re.fullmatch(r'u16 (v\d+) ; \1 = load16 \( ' + address + r' \) ; return \1 ;', body)
    if load:
        return f'return * ( u16 * ) ( {load[2]} & {load[3]} ) ;'
    return re.sub(r'store16 \( ' + address + r' , (arg\d+) \) ;',
                  r'* ( u16 * ) ( \1 & \2 ) = \3 ;', body)


def c_facts(kind, functions, *, receiver=False, prototype=None, compiler=None):
    """Normalize one export independently. Function names map to entry addresses."""
    strip = None
    if receiver:
        strip = '__thiscall'
    elif prototype and (
        prototype in ('__stdcall', '__cdecl', '__cdeclf', '__fastcall', '__regparm1', '__regparm2',
                      '__regparm3', '__register', '__stdcall_softfp', '__gnu_stdcall', 'processEntry',
                      'MSABI', 'syscall', '__nonwindowcall', 'abi0', 'gcwrite_batch',
                      'gcwrite_buffered', 'duffzero', 'duffcopy', '__stdcall16near', '__cdecl16near',
                      '__stdcall16far', '__cdecl16far', '__regcall', 'register', 'standard',
                      '__call0', '__ptrcall', '__ptrcall2',
                      '__asmA', '__asmAF', '__asmA_longcall', '__asm_xgate',
                      'stdcall', 'asm', '__stackcall', 'ret_in_r7', 'ret_in_a',
                      '__keilmxs3', '__keilmxs2p1')
        or kind in ('fastcall', 'thiscall', 'win32-cdecl')
    ):
        strip = prototype
    elif kind in ('fastcall', 'thiscall', 'win32-cdecl', 'sparc64-nonwindow'):
        strip = '__nonwindowcall' if kind == 'sparc64-nonwindow' else '__' + kind.removeprefix('win32-')
    if kind.startswith('matrix-win32-gcc-') and not kind.endswith('-stripped'):
        # The PE loader can prepend an exact copy of the COFF function name.
        annotation = r'^/\* (\w+) \*/ (?=\w+ (?:\* )?__cdecl \1\()'
        functions = {addr: re.sub(annotation, '', code) for addr, code in functions.items()}
    if strip:
        # The prototype name is checked independently in the ABI facts.
        functions = {addr: re.sub(rf'^(\s*\w+\s+(?:\*\s*)?){re.escape(strip)}\s+', r'\1', code)
                     for addr, code in functions.items()}
    if kind == 'sparc64':
        # Ghidra prunes SLEIGH's physical register-window emulation at
        # DECOMPILE_MODE guards. Only strip those two precise diagnostics.
        functions = {addr: re.sub(r'^/\* WARNING: Removing unreachable block \(ram,0x00401044\) \*/ '
                                  r'/\* WARNING: Removing unreachable block \(ram,0x0040104c\) \*/ ', '', code)
                     if addr == 0x401044 else code for addr, code in functions.items()}
    if kind == 'avr8':
        # avr8.pspec declares <tracked_set><set name="R1" val="0"/></tracked_set>,
        # which Ghidra emits as an initial assignment to mem-mapped R1.
        functions = {addr: code.replace('R1 = 0;\n', '').replace('R1 = 0; ', '')
                     for addr, code in functions.items()}
    long32_matrix = kind.startswith(('matrix-cdecl-', 'matrix-arm-', 'matrix-thumb-', 'matrix-rv32-',
                                'matrix-win32-', 'matrix-win64-', 'matrix-o32-', 'matrix-ppc32-',
                                'matrix-arith32-', 'matrix-control32-', 'matrix-memory32-'))
    types = LONG32_TYPES if long32_matrix or (kind in (
        'sparc32', 'sparc64', 'sparc64-nonwindow', 'la32f', 'la32d', 'stdcall', 'fastcall', 'thiscall',
        'win64', 'cdecl', 'win32-cdecl', 'x86-32-extra', 'aapcs', 'aapcs64-ilp32', 'rv32', 'o32',
        'mips32-eabi', 'mips32-r6', 'mips64-32addr', 'ppc32', 'ppc32-mac',
        'ebpf', 'ebpf-le', 'ebpf-be', 'superh', 'superh4-le', 'v850', 'm68k', 'tricore',
        'xtensa', 'xtensa-le', 'xtensa-be', 'nds32', 'pa-risc', 'hexagon', 'bpf',
    ) and prototype != 'MSABI') or (kind == 'x86-64-extra' and receiver) else TYPES
    if kind in ('msp-abi', 'msp430x', 'x86-16', 'cr16c'):
        types = MSP_TYPES
    elif compiler == 'golang' and kind not in ('x86-32-extra', 'cdecl'):
        types = GO64_TYPES
    parsed = {addr: split_function(code, types) for addr, code in functions.items()}
    symbols = {name: f'sub_{addr:x}' for addr, (_, name, _, _) in parsed.items()}
    if len(symbols) != len(parsed):
        raise ValueError('duplicate decompiled function name')
    facts = {}
    for addr, (result, _, params, source) in parsed.items():
        names = {name: f'arg{i}' for i, (_, name) in enumerate(params)}
        args = [t for t, _ in params]
        body = tokens(source, {**symbols, **names}, types)
        if kind == 'diamond' and args == ['u32'] and 'arg0' not in body.split():
            # Ghidra eliminates the unused argument along with the two identical arms.
            args = []
        if kind == 'loop' and args in (['i32'], ['u32']):
            args = ['bits32']
            body = countdown(body)
        if kind == 'calls' and addr == ENTRY:
            body = calls(body)
        if receiver and args and args[0] == 'void*':
            # Ghidra casts the receiver at the access. Keep the width
            # and require an exact load or store of the first argument.
            for word in ('u32', 'u64'):
                access = f'* ( {word} * ) arg0'
                if ((result, args, body) == (word, ['void*'], f'return {access} ;') or
                        (result, args, body) == ('void', ['void*', word], f'{access} = arg1 ; return ;')):
                    args[0] = word + '*'
                    body = body.replace(access, '* arg0')
        if (kind == 'thiscall' or receiver or kind in ('m68k', 'tricore')) and len(args) == 2:
            for word, bits in (('u32', '32'), ('u64', '64')):
                if args[1] != word or result != word:
                    continue
                if args[0] == 'void*' and f'* ( {word} * ) arg0' in body:
                    args[0] = word + '*'
                    body = body.replace(f'* ( {word} * ) arg0', '* arg0')
                if args[0] == word + '*':
                    if word == 'u32' and re.fullmatch(r'u32 (v\d+) ; \1 = load32 \( arg0 \) ; return \( \( u32 \) \( \( u64 \) \1 \^ arg1 \) \) ;', body):
                        body = 'return * arg0 ^ arg1 ;'
                    if re.fullmatch(rf'{word} (v\d+|uVar\d+) ; \1 = (?:load{bits} \( arg0 \)|\* arg0) ; (?:store{bits} \( arg0 , arg1 \)|\* arg0 = arg1) ; return \1 ;', body):
                        body = f'{word} old = * arg0 ; * arg0 = arg1 ; return old ;'
        if kind in ('msp-abi', 'msp430x'):
            width = 'u16' if kind == 'msp-abi' else 'u32'
            if receiver and args and args[0] == 'void*':
                # Both casts convert the pointer to its native integer
                # width before masking. Preserve the mask and its operand.
                body = body.replace(f'( {width} ) ( ( u64 ) ( uintptr_t ) arg0 &',
                                    f'( {width} ) ( ( u64 ) arg0 &')
                body = body.replace(f'* ( u16 * ) ( ( {width} ) arg0 &', '* ( u16 * ) ( arg0 &')
            body = msp_body(body, width)
        xor = XOR_ROOTS.get(kind)
        if kind == 'sparc64' and addr == 0x401044:
            xor = (2, 'u64')
        elif kind == 'mips64-32addr' and addr == 0x401020:
            xor = (10, 'u64')
        elif kind == 'x86-64-extra' and addr == 0x401017:
            xor = (10, 'u64')
        elif kind == 'x86-32-extra' and addr in (0x401009, 0x401066):
            xor = (4, 'u32')
        elif kind == 'x86-32-extra' and addr in (0x401014, 0x401017, 0x401024, 0x401044, 0x401079):
            xor = (2, 'u32')
        elif kind == 'x86-32-extra' and addr in (0x40101d, 0x40106f):
            xor = (3, 'u32')
        elif kind == 'x86-32-extra' and addr == 0x401034:
            xor = (6, 'u32')
        elif kind == 'x86-16' and addr == 0x1002:
            xor = (4, 'u16')
        elif kind in ('ebpf', 'ebpf-le', 'ebpf-be') and addr == 0x1000:
            xor = (5, 'u64')
        elif kind in ('superh', 'superh4-le', 'v850') and addr == 0x1000:
            xor = (6, 'u32')
        elif kind == 'm68k' and addr == 0x1000:
            xor = (2, 'u32')
        elif kind == 'm68k' and addr == 0x1018:
            xor = (3, 'u32')
        elif kind == 'tricore' and addr == 0x1000:
            xor = (5, 'u32')
        elif kind in ('xtensa', 'xtensa-le', 'xtensa-be') and addr in (0x1000, 0x1017):
            xor = (7, 'u32')
        elif kind in ('nds32', 'hexagon') and addr == 0x1000:
            xor = (7, 'u32')
        elif kind == 'pa-risc' and addr == 0x1000:
            xor = (5, 'u32')
        elif kind == 'cr16c' and addr == 0x1000:
            xor = (5, 'u16')
        elif kind == 'cr16c' and addr == 0x1016:
            xor = (2, 'u32')
        elif addr != entry_for(kind):
            xor = None
        if kind == 'cr16c' and addr == 0x100e and result == 'u16' and args == ['u16*', 'u16', 'u16']:
            if re.fullmatch(r'u16 (v\d+) ; \1 = load16 \( arg0 \) ; return \( \( u16 \) \( \( u64 \) \( \( u16 \) \( \( u64 \) \1 \^ arg1 \) \) \^ arg2 \) \) ;', body):
                body = 'return * arg0 ^ arg1 ^ arg2 ;'
        if xor and result == xor[1] and args == [xor[1]] * xor[0]:
            # Every XOR operand and intermediate already has the unsigned word
            # type. Accept only the exact cast chain in the original order.
            arity, width = xor
            expr = 'arg0'
            for i in range(1, arity):
                expr = f'( ( {width} ) ( ( u64 ) {expr} ^ arg{i} ) )'
            if body == f'return {expr} ;':
                body = 'return ' + ' ^ '.join(f'arg{i}' for i in range(arity)) + ' ;'
        if kind in ('aapcs64-ilp32', 'ppc32') and addr == entry_for(kind) and result == 'u64' and args == ['u64'] * 8 + ['u32', 'u32']:
            expr = 'arg0'
            for i in range(1, 8):
                expr = f'( ( u64 ) ( ( u64 ) {expr} ^ arg{i} ) )'
            expr = f'( ( u64 ) ( ( u64 ) {expr} ^ ( ( u64 ) arg8 ) ) )'
            expr = f'( ( u64 ) ( ( u64 ) {expr} ^ ( ( u64 ) arg9 ) ) )'
            if body == f'return {expr} ;':
                body = 'return ' + ' ^ '.join(f'arg{i}' for i in range(8)) + ' ^ ( u64 ) arg8 ^ ( u64 ) arg9 ;'
        if kind == 'ppc32' and addr == entry_for(kind) and result == 'u32' and args == ['u32'] * 10:
            expr = 'arg0'
            for i in range(1, 8):
                expr = f'( ( u64 ) ( ( u64 ) {expr} ^ arg{i} ) )'
            expr = f'( ( u64 ) ( ( u64 ) {expr} ^ ( ( u64 ) arg8 ) ) )'
            expr = f'( ( u64 ) ( ( u64 ) {expr} ^ ( ( u64 ) arg9 ) ) )'
            if body == f'return ( ( u32 ) ( {expr} > > 0 ) ) ;':
                body = 'return ' + ' ^ '.join(f'arg{i}' for i in range(10)) + ' ;'
        if kind == 'sparc64-nonwindow' and addr == entry_for(kind) and result == 'void' and args == ['u64*'] + ['u64'] * 7:
            expr = 'arg1'
            for i in range(2, 8):
                expr = f'( ( u64 ) ( ( u64 ) {expr} ^ arg{i} ) )'
            if body == f'store64 ( arg0 , {expr} ) ; return ;':
                body = '* arg0 = ' + ' ^ '.join(f'arg{i}' for i in range(1, 8)) + ' ; return ;'
        if kind == 'typed' or (addr != entry_for(kind) and (kind in XOR_ROOTS or kind in ('thiscall', 'sparc64-nonwindow', 'aapcs64-ilp32', 'm68k', 'tricore', 'avr32', 'aapcs64-ret', 'arm-v4', 'arm-v4-le', 'arm-v4-be', 'arm-v4only', 'arm-v4only-le', 'arm-v4only-be', 'thumb', 'thumb-le', 'thumb-be', 'mips', 'mips-le', 'mips-be', 'mips-r6', 'mips-r6-le', 'mips-r6-be', 'mips16e', 'mips16e-be', 'mips16e-le'))):
            body = typed_body(result, args, body)
        # Ghidra initializes gp from the linker's __global_pointer$ symbol.
        # No instructions in these leaves reference gp.
        if kind.startswith(('matrix-rv32-', 'matrix-rv64-')) and not kind.endswith('-stripped'):
            body = body.removeprefix('gp = & __global_pointer_ ; ')
        if kind.startswith('matrix-'):
            word = 'u64' if kind.startswith('matrix-win64-') else types['ulong']
            body = matrix_body(result, args, body, word)
        facts[f'c:{addr:x}:signature'] = f"{result}({','.join(args)})"
        facts[f'c:{addr:x}:body'] = body
    return facts

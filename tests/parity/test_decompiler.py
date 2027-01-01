"""Regression tests for the allowed C differences. No Ghidra installation needed."""
import unittest
from unittest.mock import Mock, patch

import run
from decompiler import ENTRY, c_facts


class DecompilerParity(unittest.TestCase):
    def check_changes(self, kind, reference, emitted, changes, addr=ENTRY):
        expected = c_facts(kind, reference)
        self.assertEqual(expected, c_facts(kind, emitted))
        for old, new in changes:
            with self.subTest(old=old, new=new):
                changed = emitted.copy()
                self.assertIn(old, changed[addr])
                changed[addr] = changed[addr].replace(old, new, 1)
                self.assertNotEqual(expected, c_facts(kind, changed))

    def test_matrix_xor_preserves_order_operands_and_width(self):
        params = ','.join(f'ulong a{i}' for i in range(8))
        header = f'ulong mix({params})'
        chain = 'a4 ^ a5 ^ a2 ^ a3 ^ a0 ^ a1 ^ a6 ^ a7'
        reference = {ENTRY: header + ' { return ' + chain + '; }'}

        def xor(a, b):
            return f'((ulong)((ulong){a} ^ {b}))'

        tree = xor(xor('a4', 'a5'), xor(xor('a2', 'a3'), xor('a0', 'a1')))
        emitted = {ENTRY: header + ' { return ' + xor(xor(tree, 'a6'), 'a7') + '; }'}
        self.check_changes('matrix-clang-O2', reference, emitted, [
            ('a4 ^ a5', 'a5 ^ a4'), ('a4 ^ a5', 'a4 ^ a6'), ('^', '|'),
            ('(ulong)', '(uint)'), ('return ', 'a2++; return '),
        ])

    def test_matrix_xor_includes_both_stack_words(self):
        params = ','.join(f'ulong a{i}' for i in range(10))
        header = f'ulong mix({params})'
        chain = ' ^ '.join(f'a{i}' for i in range(10))
        expr = 'a0'
        for i in range(1, 10):
            expr = f'((ulong)((ulong){expr} ^ a{i}))'
        self.check_changes('matrix-aapcs64-gcc-O0',
                           {ENTRY: header + ' { return ' + chain + '; }'},
                           {ENTRY: header + ' { return ' + expr + '; }'},
                           [('^ a9', '^ a8'), ('^ a8', '| a8'), ('(ulong)', '(uint)')])

    def test_riscv_global_pointer_initialization_is_exact(self):
        reference = {ENTRY: 'long f(long a,long b) { return a - b; }'}
        emitted = {ENTRY: 'long f(long a,long b) { gp = &__global_pointer_; return a - b; }'}
        self.check_changes('matrix-rv64-gcc-O0', reference, emitted, [
            ('gp =', 'sp ='), ('__global_pointer_', 'data'), ('a - b', 'b - a'),
            ('return', 'gp = &__global_pointer_; return'),
        ])
        for case in ('matrix-rv64-gcc-O0-stripped', 'matrix-aapcs64-gcc-O0'):
            self.assertNotEqual(c_facts(case, reference), c_facts(case, emitted))

    def test_windows_coff_annotation_and_llp64_predicate(self):
        kind = 'matrix-win32-gcc-O0'
        code = 'int __cdecl difference(int x,int y) { return x - y; }'
        def facts(prefix):
            return c_facts(kind, {ENTRY: prefix + code}, prototype='__cdecl')
        self.assertEqual(facts(''), facts('/* difference */ '))
        with self.assertRaises(ValueError):
            facts('/* wrong_name */ ')
        self.check_changes('matrix-win64-clang-O1',
                           {ENTRY: 'bool f(ulonglong x,ulonglong y) { return x < y; }'},
                           {ENTRY: '_Bool f(uint64_t x,uint64_t y) { return (x < y); }'},
                           [('x < y', 'y < x'), ('uint64_t x', 'ulong x')])

    def test_matrix_signed_arithmetic_keeps_operator_and_cast_width(self):
        for op in '+-':
            header = 'long arithmetic(long a,long b)'
            reference = {ENTRY: header + f' {{ return a {op} b; }}'}
            emitted = {ENTRY: header + ' { return ((ulong)((ulong)(ulong)a ' + op + ' (ulong)b)); }'}
            self.check_changes('matrix-gcc-Os', reference, emitted, [
                (op, '^'), ('(ulong)a', '(ulong)b'), ('(ulong)b', '(uint)b'),
                ('long a', 'ulong a'), ('(ulong)((ulong)', '(uint)((ulong)'),
            ])

    def test_cdecl_matrix_uses_32_bit_words_and_preserves_widening(self):
        kind = 'matrix-cdecl-clang-O2'
        params = ','.join(f'ulong a{i}' for i in range(8))
        header = f'ulong mix({params})'
        reference = {ENTRY: header + ' { return a0 ^ a1 ^ a2 ^ a3 ^ a4 ^ a5 ^ a6 ^ a7; }'}
        tree = 'a0'
        for i in range(1, 8):
            tree = f'((uint32_t)((uint64_t){tree} ^ a{i}))'
        emitted = {ENTRY: header.replace('ulong', 'uint32_t') + ' { return ' + tree + '; }'}
        self.check_changes(kind, reference, emitted, [
            ('a0 ^ a1', 'a1 ^ a0'), ('^ a4', '^ a5'), ('^', '|'),
            ('(uint32_t)', '(uint16_t)'), ('(uint64_t)', '(uint16_t)'),
        ])
        for op in '+-':
            reference = {ENTRY: 'long f(long a,long b) { return a ' + op + ' b; }'}
            emitted = {ENTRY: 'int f(int a,int b) { return ((uint)((uint64_t)(uint)a ' + op + ' (uint)b)); }'}
            self.check_changes(kind, reference, emitted, [
                (op, '^'), ('(uint)a', '(uint)b'), ('(uint)b', '(ushort)b'),
                ('(uint64_t)', '(uint16_t)'), ('int a', 'uint a'), ('(uint)', '(uint64_t)'),
            ])

    def test_matrix_predicate_keeps_direction_and_signedness(self):
        reference = {ENTRY: 'bool below(uint a,uint b) { return a < b; }'}
        emitted = {ENTRY: '_Bool below(uint a,uint b) { return (a < b); }'}
        self.check_changes('matrix-gcc-O0', reference, emitted, [
            ('a < b', 'b < a'), ('<', '<='), ('uint a', 'int a'), ('_Bool', 'uint'),
        ])
        self.check_changes('matrix-arith-gcc-O2',
                           {ENTRY: 'bool le(int a,int b) { return a <= b; }'},
                           {ENTRY: '_Bool le(int32_t a,int32_t b) { return ((int32_t)a <= (int32_t)b); }'},
                           [('(int32_t)a <= (int32_t)b', '(int32_t)b <= (int32_t)a'),
                            ('<=', '<'), ('int32_t a', 'uint32_t a')])

    def test_matrix_div_rem_shifts_and_widen_preserve_ops_and_signedness(self):
        for op in '/%':
            self.check_changes('matrix-arith-gcc-O2',
                               {ENTRY: f'long f(long a,long b) {{ return a {op} b; }}'},
                               {ENTRY: f'int64_t f(int64_t a,int64_t b) {{ return ((uint64_t)((int64_t)a {op} (int64_t)b)); }}'},
                               [(f'a {op}', f'b {op}'), (op, '+' if op == '/' else '/'), ('int64_t a', 'uint64_t a')])
            self.check_changes('matrix-arith32-gcc-O2',
                               {ENTRY: f'uint f(uint a,uint b) {{ return a {op} b; }}'},
                               {ENTRY: f'uint32_t f(uint32_t a,uint32_t b) {{ return ((uint32_t)((uint64_t)a {op} b)); }}'},
                               [(f'a {op}', f'b {op}'), (op, '+' if op == '/' else '/'), ('uint32_t a', 'int32_t a')])
        self.check_changes('matrix-arith-gcc-O2',
                           {ENTRY: 'long f(long a,byte n) { return a >> (n & 0x1f); }'},
                           {ENTRY: 'int64_t f(int64_t a,uint8_t n) { return ((uint64_t)((int64_t)a >> ((uint8_t)((uint64_t)n & 0x1f)))); }'},
                           [('0x1f', '0x0f'), ('>>', '<<'), ('int64_t a', 'uint64_t a')])
        self.check_changes('matrix-arith-gcc-O2',
                           {ENTRY: 'long f(long a) { return a >> 5; }'},
                           {ENTRY: 'int64_t f(int64_t a) { return ((uint64_t)((int64_t)a >> 5)); }'},
                           [('>> 5', '>> 4'), ('int64_t a', 'uint64_t a')])
        self.check_changes('matrix-arith-gcc-O2',
                           {ENTRY: 'ulong f(ulong a,byte n) { return a >> (n & 0x1f); }'},
                           {ENTRY: 'uint64_t f(uint64_t a,uint8_t n) { return ((uint64_t)((uint64_t)a >> ((uint8_t)((uint64_t)n & 0x1f)))); }'},
                           [('0x1f', '0x0f'), ('>>', '<<'), ('uint64_t a', 'int64_t a')])
        self.check_changes('matrix-arith-gcc-O2',
                           {ENTRY: 'long f(char a) { return (long)a; }'},
                           {ENTRY: 'int64_t f(int8_t a) { return ((uint64_t)(int8_t)a); }'},
                           [('int8_t a', 'uint8_t a'), ('int64_t f', 'uint64_t f')])

    def test_countdown_checks_step_exit_and_back_edge(self):
        ghidra = {ENTRY: '''undefined8 countdown(int counter) {
            do { counter = counter + -1; } while (counter != 0);
            return 0x2a;
        }'''}
        ferro = {ENTRY: '''uint64_t sub_401000(uint32_t arg0) {
            uint32_t v5;
            _Bool repeat_401005;
            v5 = arg0;
            do {
                repeat_401005 = (v5 != 0x1);
                if (repeat_401005) { v5 = ((uint32_t)((uint64_t)v5 - 0x1)); }
            } while (repeat_401005);
            return 42;
        }'''}
        self.check_changes('loop', ghidra, ferro, [
            ('!= 0x1', '!= 0x2'), ('- 0x1', '- 0x2'), ('v5 = arg0', 'v5 = 0'),
            ('if (repeat', 'if (!repeat'), ('while (repeat', 'while (!repeat'),
            ('return 42', 'return v5'), ('uint32_t v5', 'uint64_t v5'),
        ])

    def test_calls_check_both_addresses_and_the_condition(self):
        ghidra = {
            ENTRY: '''undefined8 caller(void) {
                int iVar1; iVar1 = helper(); if (iVar1 != 0) { helper(); } return 42;
            }''',
            0x401014: 'undefined8 helper(void) { return 7; }',
        }
        ferro = {
            ENTRY: '''uint64_t sub_401000(void) {
                uint32_t v13; v13 = sub_401014();
                if (!(v13 == 0x0)) { sub_401014(); } return 0x2a;
            }''',
            0x401014: 'uint64_t sub_401014(void) { return 0x7; }',
        }
        self.check_changes('calls', ghidra, ferro, [
            ('= sub_401014', '= sub_401000'), ('{ sub_401014', '{ sub_401000'),
            ('==', '!='), ('{ sub_401014(); }', '{ }'), ('uint32_t v13', 'uint64_t v13'),
        ])
        self.assertNotEqual(c_facts('calls', ghidra), c_facts('calls', {ENTRY: ferro[ENTRY]}))

    def test_switch_preserves_grouping_default_and_selector(self):
        ghidra = {ENTRY: '''undefined8 root(undefined4 selector) {
            switch(selector) { case 0: case 2: return 10; default: return 40; }
        }'''}
        ferro = {ENTRY: '''uint64_t sub_401000(uint32_t arg0) {
            switch (arg0) { case 0: case 2: return 0xa; default: return 0x28; }
        }'''}
        self.check_changes('switch', ghidra, ferro, [
            ('(arg0)', '(0)'), ('case 2:', ''), ('0xa;', '0x14;'),
            ('default: return 0x28;', ''), ('0x28', '0x29'),
        ])

    def test_signatures_and_widths(self):
        self.check_changes('typed',
            {ENTRY: 'long extend(int n) { return (long)n; }'},
            {ENTRY: 'int64_t sub_401000(int32_t arg0) { return ((uint64_t)(int32_t)arg0); }'},
            [('int64_t sub', 'uint64_t sub'), ('int32_t arg0', 'uint32_t arg0'),
             ('(int32_t)arg0', '(uint32_t)arg0')])
        self.check_changes('typed',
            {ENTRY: 'int extend(short n) { return (int)n; }'},
            {ENTRY: 'int32_t sub_401000(int16_t arg0) { return ((uint32_t)(int16_t)arg0); }'},
            [('int32_t sub', 'uint32_t sub'), ('int16_t arg0', 'uint16_t arg0'),
             ('(int16_t)arg0', '(uint16_t)arg0')])
        self.check_changes('typed',
            {ENTRY: 'bool below(uint a, uint b) { return a < b; }'},
            {ENTRY: '_Bool sub_401000(uint32_t arg0, uint32_t arg1) { return ((uint64_t)((uint32_t)(arg0 < arg1))); }'},
            [('_Bool', 'uint64_t'), ('arg0 < arg1', 'arg1 < arg0'), ('<', '<=')])
        self.check_changes('typed',
            {ENTRY: 'bool below(uint a, uint b) { return a < b; }'},
            {ENTRY: '_Bool sub_401000(uint32_t arg0, uint32_t arg1) { return ((uint32_t)(arg0 < arg1)); }'},
            [('_Bool', 'uint32_t'), ('arg0 < arg1', 'arg1 < arg0'), ('<', '<=')])

    def test_pointer_widths_and_memory_effects(self):
        self.check_changes('typed',
            {ENTRY: 'undefined8 read_quad(undefined8 *p) { return *p; }'},
            {ENTRY: 'uint64_t sub_401000(uint64_t *arg0) { uint64_t v2; v2 = load64(arg0); return v2; }'},
            [('load64', 'load32'), ('*arg0', 'arg0'), ('return v2', 'return 0')])
        self.check_changes('typed',
            {ENTRY: 'undefined4 read_word(undefined4 *p) { return *p; }'},
            {ENTRY: 'uint32_t sub_401000(uint32_t *arg0) { uint32_t v2; v2 = load32(arg0); return v2; }'},
            [('load32', 'load64'), ('*arg0', 'arg0'), ('return v2', 'return 0')])
        self.check_changes('typed',
            {ENTRY: 'void write_word(undefined4 *p, undefined4 x) { *p = x; return; }'},
            {ENTRY: 'void sub_401000(uint32_t *arg0, uint32_t arg1) { store32(arg0, arg1); return; }'},
            [('uint32_t *', 'uint64_t *'), ('store32', 'store64'), ('store32(arg0, arg1);', ''),
             ('return;', 'store32(arg0, arg1); return;')])
        self.check_changes('typed',
            {ENTRY: 'bool is_below(uint a, uint b) { return a < b; }'},
            {ENTRY: '_Bool sub_401000(uint32_t arg0, uint32_t arg1) { _Bool v33; if (arg0 < arg1) { v33 = 0x1; } else { v33 = 0x0; } return v33; }'},
            [('v33 = 0x1', 'v33 = 0x0'), ('arg0 < arg1', 'arg1 < arg0')])
        self.check_changes('typed',
            {ENTRY: 'undefined4 * store_and_return(undefined4 x, undefined4 *p) { *p = x; return p; }'},
            {ENTRY: 'uint32_t * sub_401000(uint32_t arg0, uint32_t *arg1) { store32(arg1, arg0); return arg1; }'},
            [('store32(arg1, arg0)', 'store32(arg0, arg1)'), ('return arg1;', 'return arg0;')])

    def test_unused_argument_tolerance_is_specific_to_diamond(self):
        ghidra = {ENTRY: 'undefined8 diamond(void) { return 42; }'}
        ferro = {ENTRY: 'uint64_t sub_401000(uint32_t arg0) { return 0x2a; }'}
        self.check_changes('diamond', ghidra, ferro, [
            ('uint32_t arg0', 'uint64_t arg0'), ('return 0x2a;', 'return arg0;'),
        ])
        self.assertNotEqual(c_facts('flow', ghidra), c_facts('flow', ferro))

    def test_xor_requires_all_register_and_stack_arguments_in_order(self):
        for kind, word, ctype, count in [
            ('sysv', 'ulong', 'uint64_t', 8),
            ('win64', 'ulonglong', 'uint64_t', 6),
            ('cdecl', 'uint', 'uint32_t', 4),
            ('aapcs64', 'ulong', 'uint64_t', 10),
            ('aapcs', 'uint', 'uint32_t', 6),
            ('rv32', 'uint', 'uint32_t', 10),
            ('rv64', 'ulong', 'uint64_t', 10),
            ('o32', 'uint', 'uint32_t', 6),
            ('mips64', 'ulong', 'uint64_t', 10),
            ('ppc32', 'uint', 'uint32_t', 10),
            ('ppc64', 'ulong', 'uint64_t', 10),
            ('la32f', 'uint', 'uint32_t', 10),
            ('la64d', 'ulong', 'uint64_t', 10),
            ('sparc32', 'uint', 'uint32_t', 8),
            ('sparc64', 'ulonglong', 'uint64_t', 8),
        ]:
            with self.subTest(kind=kind):
                params = ', '.join(f'{word} a{i}' for i in range(count))
                fparams = ', '.join(f'{ctype} a{i}' for i in range(count))
                expr = ' ^ '.join(f'a{i}' for i in range(count))
                ghidra = {ENTRY: f'{word} mix({params}) {{ return {expr}; }}'}
                nested = 'a0'
                for i in range(1, count):
                    nested = f'(({ctype})((uint64_t){nested} ^ a{i}))'
                ferro = {ENTRY: f'{ctype} sub_401000({fparams}) {{ return {nested}; }}'}
                last = count - 1
                alt = 'uint16_t' if ctype == 'uint32_t' else 'uint32_t'
                self.check_changes(kind, ghidra, ferro, [
                    (f'^ a{last}', f'^ a{last-1}'), (f'^ a{last-1}', f'+ a{last-1}'),
                    ('(uint64_t)a0', '(uint32_t)a0'), (f'{ctype} a{last}', f'{alt} a{last}'),
                    ('^ a3', ''),
                ])

    def test_windows_long_is_32_bits_in_declarations_and_casts(self):
        source = {ENTRY: 'ulong f(long a) { return (ulong)a; }'}
        self.check_changes('win64', source,
            {ENTRY: 'uint32_t f(int32_t a) { return (uint32_t)a; }'},
            [('uint32_t f', 'uint64_t f'), ('int32_t a', 'int64_t a'), ('(uint32_t)', '(uint64_t)')])
        self.assertNotEqual(c_facts('win64', source), c_facts('sysv', source))
        entry = 0x401017
        emitted = {entry: 'int64_t f(int32_t n) { return ((uint64_t)(int32_t)n); }'}
        for word in ('longlong', 'long'):
            reference = {entry: f'{word} f(int n) {{ return ({word})n; }}'}
            self.assertEqual(c_facts('win64', reference) == c_facts('win64', emitted), word == 'longlong')

    def test_win64_checks_compiler_id_and_stack_offset(self):
        code = 'uint64_t mix(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e) { return e; }'
        storage = ('convention=win64\nextrapop=8\nsp=register:20:8\nreturn_address=stack:0:8\n'
                   'param:0=register:8:8\nparam:1=register:10:8\nparam:2=register:80:8\n'
                   'param:3=register:88:8\nparam:4=stack:28:8\nreturn=register:0:8\n')
        for kind, compiler in [('win64', 'windows'), ('win64-clang', 'clangwindows')]:
            target = run.ANALYSIS[kind]
            self.assertEqual(run.fixture_for(kind), 'win64.pe')
            facts = run.storage_facts(target, ENTRY, storage, code)
            self.assertEqual(facts['abi:401000:convention'], f'x86:LE:64:default/{compiler}/__fastcall')
            bad = storage.replace('stack:28:8', 'stack:20:8')
            self.assertNotEqual(facts, run.storage_facts(target, ENTRY, bad, code))
            with self.assertRaises(ValueError):
                run.storage_facts(target, ENTRY, storage.replace('win64', 'sysv-amd64'), code)

    def test_sysv_storage_checks_offsets_widths_and_convention(self):
        code = 'uint64_t sub_401000(uint64_t a, uint32_t b) { return a; }'
        storage = ('convention=sysv-amd64\nextrapop=8\nsp=register:20:8\n'
                   'return_address=stack:0:8\npreserved:18=register:18:8\n'
                   'param:0=register:38:8\nparam:1=register:30:4\nreturn=register:0:8\n')
        expected = run.storage_facts(run.SYSV, ENTRY, storage, code)
        self.assertEqual(expected['abi:401000:convention'], 'x86:LE:64:default/gcc/__stdcall')
        for old, new in [('register:38:8', 'register:30:8'), ('register:30:4', 'register:30:8'),
                         ('register:0:8', 'register:8:8'), ('return=register:0:8', 'return=void'),
                         ('stack:0:8', 'stack:8:8'), ('extrapop=8', 'extrapop=0'),
                         ('preserved:18=register:18:8\n', '')]:
            with self.subTest(old=old, new=new):
                self.assertNotEqual(expected, run.storage_facts(run.SYSV, ENTRY, storage.replace(old, new), code))
        for bad in [storage.replace('sysv-amd64', 'win64'), storage + 'param:2=stack:8:8',
                    storage.replace('param:1=register:30:4\n', ''), storage + 'return=void',
                    storage.replace('return=register:0:8\n', '')]:
            with self.assertRaises(ValueError):
                run.storage_facts(run.SYSV, ENTRY, bad, code)

    def test_diamond_unused_input_still_checks_register_and_width(self):
        code = 'uint64_t sub_401000(uint32_t arg0) { return 0x2a; }'
        key = 'abi:401000:unused_param:0'
        for location in ('register:38:4', 'register:38:8', 'register:30:4'):
            ghidra = {'c:401000': 'undefined8 diamond(void) { return 0x2a; }', key: 'register:38:4'}
            ferro = {}
            storage = ('convention=sysv-amd64\nreturn=register:0:8\nsp=register:20:8\n'
                       f'extrapop=8\nreturn_address=stack:0:8\nparam:0={location}\n')
            with patch.object(run, 'abi_output', side_effect=[code, storage]):
                run.compare_decompilation('diamond', 'ferrodora', 'diamond.elf', ghidra, ferro)
            self.assertEqual(ferro[key], location)
            self.assertEqual(ghidra[key] == ferro[key], location == 'register:38:4')

    def test_cdecl_storage_checks_offsets_widths_and_convention(self):
        code = 'uint32_t sub_401000(uint32_t a, uint32_t b) { return a; }'
        storage = ('convention=x86-cdecl\nextrapop=4\nsp=register:10:4\n'
                   'return_address=stack:0:4\npreserved:c=register:c:4\n'
                   'param:0=stack:4:4\nparam:1=stack:8:4\nreturn=register:0:4\n')
        target = run.ANALYSIS['cdecl']
        self.assertEqual(run.fixture_for('cdecl'), 'cdecl.elf')
        expected = run.storage_facts(target, ENTRY, storage, code)
        self.assertEqual(expected['abi:401000:convention'], 'x86:LE:32:default/gcc/__cdecl')
        for old, new in [('stack:4:4', 'stack:8:4'), ('stack:8:4', 'stack:c:4'),
                         ('register:0:4', 'register:0:1'), ('extrapop=4', 'extrapop=8'),
                         ('preserved:c=register:c:4\n', '')]:
            with self.subTest(old=old, new=new):
                self.assertNotEqual(expected, run.storage_facts(target, ENTRY, storage.replace(old, new, 1), code))
        with self.assertRaises(ValueError):
            run.storage_facts(target, ENTRY, storage.replace('x86-cdecl', 'sysv-amd64'), code)

    def test_aapcs64_storage_checks_offsets_widths_and_convention(self):
        code = 'uint64_t sub_401000(uint64_t a, uint32_t b) { return a; }'
        storage = ('convention=aapcs64\nextrapop=0\nsp=register:8:8\n'
                   'preserved:40f0=register:40f0:8\npreserved:5100=register:5100:8\n'
                   'param:0=register:4000:8\nparam:1=register:4008:4\nreturn=register:4000:8\n')
        target = run.ANALYSIS['aapcs64']
        self.assertEqual(run.fixture_for('aapcs64'), 'aapcs64.elf')
        expected = run.storage_facts(target, ENTRY, storage, code)
        self.assertEqual(expected['abi:401000:convention'], 'AARCH64:LE:64:v8A/default/__cdecl')
        for old, new in [('register:4000:8', 'register:4008:8'), ('register:4008:4', 'register:4008:8'),
                         ('preserved:5100=register:5100:8\n', ''), ('preserved:40f0=register:40f0:8\n', '')]:
            with self.subTest(old=old, new=new):
                self.assertNotEqual(expected, run.storage_facts(target, ENTRY, storage.replace(old, new, 1), code))
        with self.assertRaises(ValueError):
            run.storage_facts(target, ENTRY, storage.replace('extrapop=0', 'extrapop=8'), code)
        with self.assertRaises(ValueError):
            run.storage_facts(target, ENTRY, storage.replace('aapcs64', 'sysv-amd64'), code)

    def test_aapcs_storage_checks_offsets_widths_and_convention(self):
        code = 'uint32_t sub_401000(uint32_t a, uint16_t b) { return a; }'
        storage = ('convention=aapcs\nextrapop=0\nsp=register:54:4\n'
                   'preserved:58=register:58:4\npreserved:5c=register:5c:4\n'
                   'preserved:340=register:340:8\n'
                   'param:0=register:20:4\nparam:1=register:24:2\nreturn=register:20:4\n')
        target = run.ANALYSIS['aapcs']
        self.assertEqual(run.fixture_for('aapcs'), 'aapcs.elf')
        expected = run.storage_facts(target, ENTRY, storage, code)
        self.assertEqual(expected['abi:401000:convention'], 'ARM:LE:32:v8/default/__stdcall')
        for old, new in [('register:20:4', 'register:24:4'), ('register:24:2', 'register:24:4'),
                         ('preserved:340=register:340:8\n', ''), ('preserved:58=register:58:4\n', ''),
                         ('preserved:5c=register:5c:4\n', '')]:
            with self.subTest(old=old, new=new):
                self.assertNotEqual(expected, run.storage_facts(target, ENTRY, storage.replace(old, new, 1), code))
        with self.assertRaises(ValueError):
            run.storage_facts(target, ENTRY, storage.replace('extrapop=0', 'extrapop=4'), code)
        with self.assertRaises(ValueError):
            run.storage_facts(target, ENTRY, storage.replace('aapcs', 'sysv-amd64'), code)

    def test_riscv_storage_checks_offsets_widths_and_convention(self):
        for kind, fixture, lang, code, storage in [
            ('rv32', 'rv32.elf', 'RISCV:LE:32:default/gcc/__stdcall',
             'uint32_t sub_401000(uint32_t a, uint16_t b) { return a; }',
             'convention=riscv\nextrapop=0\nsp=register:2008:4\nreturn_address=register:2004:4\n'
             'preserved:3040=register:3040:8\nparam:0=register:2028:4\nparam:1=register:202c:2\n'
             'return=register:2028:4\n'),
            ('rv64', 'rv64.elf', 'RISCV:LE:64:default/gcc/__stdcall',
             'uint64_t sub_401000(uint64_t a, uint32_t b) { return a; }',
             'convention=riscv\nextrapop=0\nsp=register:2010:8\nreturn_address=register:2008:8\n'
             'preserved:3040=register:3040:8\nparam:0=register:2050:8\nparam:1=register:2058:4\n'
             'return=register:2050:8\n'),
        ]:
            with self.subTest(kind=kind):
                target = run.ANALYSIS[kind]
                self.assertEqual(run.fixture_for(kind), fixture)
                expected = run.storage_facts(target, ENTRY, storage, code)
                self.assertEqual(expected['abi:401000:convention'], lang)
                for old, new in [('preserved:3040=register:3040:8\n', ''),
                                 ('return_address=register:', 'return_address=stack:')]:
                    self.assertNotEqual(expected, run.storage_facts(target, ENTRY, storage.replace(old, new, 1), code))
                with self.assertRaises(ValueError):
                    run.storage_facts(target, ENTRY, storage.replace('riscv', 'sysv-amd64'), code)

    def test_mips_storage_checks_offsets_widths_and_convention(self):
        for kind, fixture, lang, code, storage in [
            ('o32', 'o32.elf', 'MIPS:LE:32:default/default/__stdcall',
             'uint32_t sub_401000(uint32_t a, uint16_t b) { return a; }',
             'convention=mips-o32\nextrapop=0\nsp=register:74:4\nreturn_address=register:7c:4\n'
             'preserved:1050=register:1050:4\nparam:0=register:10:4\nparam:1=register:14:2\n'
             'return=register:8:4\n'),
            ('mips64', 'mips64.elf', 'MIPS:LE:64:default/default/__stdcall',
             'uint64_t sub_401000(uint64_t a, uint32_t b) { return a; }',
             'convention=mips64\nextrapop=0\nsp=register:e8:8\n'
             'preserved:10c0=register:10c0:8\nparam:0=register:20:8\nparam:1=register:28:4\n'
             'return=register:10:8\n'),
        ]:
            with self.subTest(kind=kind):
                target = run.ANALYSIS[kind]
                self.assertEqual(run.fixture_for(kind), fixture)
                expected = run.storage_facts(target, ENTRY, storage, code)
                self.assertEqual(expected['abi:401000:convention'], lang)
                self.assertNotEqual(expected, run.storage_facts(target, ENTRY, storage.replace('preserved:', 'preserved:0', 1), code))
                with self.assertRaises(ValueError):
                    run.storage_facts(target, ENTRY, storage.replace(target.abi, 'sysv-amd64'), code)

    def test_ppc_storage_checks_offsets_widths_and_convention(self):
        for kind, fixture, lang, code, storage in [
            ('ppc32', 'ppc32.elf', 'PowerPC:LE:32:default/default/__stdcall',
             'uint32_t sub_401000(uint32_t a, uint16_t b) { return a; }',
             'convention=ppc32\nextrapop=0\nsp=register:4:4\n'
             'preserved:902=register:902:1\npreserved:40e8=register:40e8:8\n'
             'param:0=register:c:4\nparam:1=register:10:2\nreturn=register:c:4\n'),
            ('ppc64', 'ppc64.elf', 'PowerPC:LE:64:default/default/__stdcall',
             'uint64_t sub_401000(uint64_t a, uint32_t b) { return a; }',
             'convention=ppc64\nextrapop=0\nsp=register:8:8\n'
             'preserved:988=register:988:8\npreserved:40e8=register:40e8:8\n'
             'param:0=register:18:8\nparam:1=register:20:4\nreturn=register:18:8\n'),
        ]:
            with self.subTest(kind=kind):
                target = run.ANALYSIS[kind]
                self.assertEqual(run.fixture_for(kind), fixture)
                expected = run.storage_facts(target, ENTRY, storage, code)
                self.assertEqual(expected['abi:401000:convention'], lang)
                self.assertNotEqual(expected, run.storage_facts(target, ENTRY, storage.replace('preserved:40e8=register:40e8:8\n', ''), code))
                with self.assertRaises(ValueError):
                    run.storage_facts(target, ENTRY, storage.replace(target.abi, 'sysv-amd64'), code)

    def test_win32_cdecl_uses_pe_entries_and_explicit_selection(self):
        for kind, compiler in [('win32-cdecl', 'windows'), ('win32-cdecl-clang', 'clangwindows')]:
            target = run.ANALYSIS[kind]
            self.assertEqual(run.fixture_for(kind), 'cdecl.pe')
            self.assertEqual(target.compiler, compiler)
            self.assertEqual(target.prototype, '__cdecl')
            with patch.object(run, 'run', return_value=Mock(stdout='same')) as command:
                run.abi_output(target, 'ferrodora', 'decompile', 'cdecl.pe', ENTRY)
                self.assertEqual(command.call_count, 2)
                for call in command.call_args_list:
                    self.assertEqual(call.args[0][2:4], ['--abi', 'x86-cdecl'])

        addr = ENTRY + 0x40
        ghidra = {addr: 'undefined4 * __cdecl store(uint *p, uint n) { *p = n; return p; }'}
        ferro = {addr: 'uint32_t *sub_401040(uint32_t *p, uint32_t n) { store32(p,n); return p; }'}
        self.check_changes('win32-cdecl', ghidra, ferro, [('store32', 'store16'), ('return p', 'return n')], addr)
        with self.assertRaises(ValueError):
            c_facts('win32-cdecl', {addr: ghidra[addr].replace('__cdecl', '__stdcall')})

    def test_win32_resolver_runs_unforced_and_checks_actual_choice(self):
        for cc in ('stdcall', 'fastcall', 'thiscall'):
            for suffix in ('', '-clang'):
                case = cc + suffix + '-auto'
                target = run.ANALYSIS[case]
                self.assertEqual(run.fixture_for(case), cc + '.pe')
                self.assertEqual(target.prototype, '__' + cc)
                with patch.object(run, 'run', return_value=Mock(stdout='same')) as command:
                    run.abi_output(target, 'ferrodora', 'analyze', cc + '.pe', ENTRY, '--storage')
                    self.assertEqual(command.call_count, 2)
                    for call in command.call_args_list:
                        self.assertEqual(call.args[0], ['ferrodora', 'analyze', '--storage', cc + '.pe', '0x401000'])
                wrong = 'x86-fastcall' if cc == 'stdcall' else 'x86-stdcall'
                with self.assertRaisesRegex(ValueError, 'unexpected calling convention'):
                    run.storage_facts(target, ENTRY, 'convention=' + wrong, 'void f(void) { return; }')

    def test_receiver_alias_keeps_language_compiler_and_fixture(self):
        for base in ('typed', 'sparc32', 'sparc64', *run.BIG_ENDIAN):
            entries = run.EXTRA_ENTRIES[base]
            methods = entries[:2] if base.startswith('sparc') else entries[-3:-1]
            for suffix in ('', '-be') if base in run.BIG_ENDIAN else ('',):
                name = base + suffix
                case = name + '-thiscall'
                with self.subTest(case=case):
                    parent, alias = run.ANALYSIS[name], run.ANALYSIS[case]
                    self.assertEqual(run.fixture_for(case), name + '.elf')
                    self.assertEqual(alias.members, methods)
                    self.assertEqual((alias.language, alias.compiler), (parent.language, parent.compiler))
                    self.assertEqual((alias.abi, alias.prototype), ('thiscall', '__thiscall'))
                    self.assertFalse(alias.infer or alias.automatic)

    def test_receiver_alias_checks_pointer_width_member_and_value(self):
        for kind, reference, emitted, changes in [
            ('rv64', 'ulong __thiscall read(void *this) { return *(ulong *)this; }',
             'uint64_t f(uint64_t *p) { uint64_t v5; v5 = load64(p); return v5; }',
             [('load64', 'load32'), ('uint64_t *p', 'uint32_t *p'), ('return v5', 'return 1')]),
            ('la32d', 'void __thiscall write(void *this, uint n) { *(uint *)this = n; return; }',
             'void f(uint32_t *p, uint32_t n) { store32(p,n); return; }',
             [('store32', 'store16'), ('p,n', 'n,p'), ('uint32_t *p', 'void *p')]),
            ('msp-abi', 'uint __thiscall read(void *this) { return *(uint *)((uint)this & 0xfffe); }',
             'uint16_t f(void *p) { uint16_t v4; v4 = load16(((uint16_t)((uint64_t)(uintptr_t)p & 0xfffe))); return v4; }',
             [('0xfffe', '0xffff'), ('load16', 'load32'), ('uintptr_t', 'uint32_t')]),
            ('msp430x', 'void __thiscall write(void *this, uint n) { *(uint *)((ulong)this & 0xffff) = n; return; }',
             'void f(void *p, uint16_t n) { store16(((uint32_t)((uint64_t)(uintptr_t)p & 0xffff)),n); return; }',
             [('0xffff', '0xfffe'), ('uint32_t', 'uint16_t'), (',n);', ',p);')]),
        ]:
            addr = run.MEMBERS[kind][0]
            expected = c_facts(kind, {addr: reference}, receiver=True)
            self.assertEqual(expected, c_facts(kind, {addr: emitted}, receiver=True))
            for old, new in changes:
                with self.subTest(kind=kind, old=old):
                    self.assertIn(old, emitted)
                    self.assertNotEqual(expected, c_facts(kind, {addr: emitted.replace(old, new)}, receiver=True))
            with self.assertRaises(ValueError):
                c_facts(kind, {addr: reference.replace('__thiscall', '__fastcall')}, receiver=True)

    def test_riscv_profile_used_for_explicit_and_default_abi(self):
        for case in ('rv32i', 'andestar-v5', 'rv64gc', 'rv64ic-thiscall'):
            target = run.ANALYSIS[case]
            with patch.object(run, 'run', return_value=Mock(stdout='same')) as command:
                run.abi_output(target, 'ferrodora', 'decompile', run.fixture_for(case), ENTRY)
                for call in command.call_args_list:
                    self.assertEqual(call.args[0][2:4], ['--language', target.language])
                self.assertEqual(command.call_count, 2 if target.members else 3)

    def test_thiscall_member_access(self):
        ghidra = {ENTRY: 'uint __thiscall mix(void *this,uint n) { return *(uint *)this ^ n; }'}
        ferro = {ENTRY: 'uint32_t f(uint32_t *p,uint32_t n) { uint32_t v2; v2 = load32(p); return ((uint32_t)((uint64_t)v2 ^ n)); }'}
        self.check_changes('thiscall', ghidra, ferro, [('load32', 'load16'), ('^', '+'), ('^ n', '^ 1')])
        ghidra = {ENTRY: 'uint __thiscall swap(void *this,uint n) { uint uVar1; uVar1 = *(uint *)this; *(uint *)this = n; return uVar1; }'}
        ferro = {ENTRY: 'uint32_t f(uint32_t *p,uint32_t n) { uint32_t v2; v2 = load32(p); store32(p,n); return v2; }'}
        self.check_changes('thiscall', ghidra, ferro, [('load32', 'load16'), ('store32', 'store16'), ('return v2', 'return n')])

    def test_msp430_word_masks_and_store_order(self):
        ghidra = {0x4000: 'void f(ulong p, uint n, ulong q, uint m) { '
                           '*(uint *)(p & 0xffff) = n; *(uint *)(q & 0xffff) = m; return; }'}
        header = 'void f(uint32_t p, uint16_t n, uint32_t q, uint16_t m) { '
        first = 'store16(((uint32_t)((uint64_t)p & 0xffff)),n); '
        second = 'store16(((uint32_t)((uint64_t)q & 0xffff)),m); '
        expected = c_facts('msp430x', ghidra)
        for pair in [first + second, second + first, second, first + first]:
            facts = c_facts('msp430x', {0x4000: header + pair + 'return; }'})
            self.assertEqual(facts == expected, pair == first + second)
        self.check_changes('msp-abi',
            {ENTRY: 'uint read(uint p) { return *(uint *)(p & 0xfffe); }'},
            {ENTRY: 'uint16_t f(uint16_t a) { uint16_t v4; v4 = load16(((uint16_t)((uint64_t)a & 0xfffe))); return v4; }'},
            [('0xfffe', '0xffff'), ('load16', 'load32'), ('return v4', 'return a')])
        self.check_changes('msp430x',
            {ENTRY: 'void write(ulong p, uint n) { *(uint *)(p & 0xffff) = n; return; }'},
            {ENTRY: 'void f(uint32_t a, uint16_t b) { store16(((uint32_t)((uint64_t)a & 0xffff)),b); return; }'},
            [('0xffff', '0xfffe'), ('store16', 'store32'), (',b);', ',a);'), ('uint32_t a', 'uint16_t a')])

    def test_sparc_window_diagnostics_preserve_expression(self):
        addr = 0x401044
        reference = {addr: '/* WARNING: Removing unreachable block (ram,0x00401044) */ '
                           '/* WARNING: Removing unreachable block (ram,0x0040104c) */ '
                           'ulonglong window(ulonglong a, ulonglong b) { return a ^ b; }'}
        emitted = 'uint64_t f(uint64_t a,uint64_t b) { return ((uint64_t)((uint64_t)a ^ b)); }'
        expected = c_facts('sparc64', reference)
        self.assertEqual(expected, c_facts('sparc64', {addr: emitted}))
        self.assertNotEqual(expected, c_facts('sparc64', {addr: emitted.replace('^', '|')}))
        with self.assertRaises(ValueError):
            c_facts('sparc64', {addr: reference[addr].replace('40104c', '401048')})

    def test_sparc64_nonwindow_checks_store_and_operands(self):
        ghidra = {
            ENTRY: 'void __nonwindowcall store_mix(ulonglong *p, ulonglong a, ulonglong b, ulonglong c, ulonglong d, ulonglong e, ulonglong f, ulonglong g) { *p = a ^ b ^ c ^ d ^ e ^ f ^ g; return; }',
            0x401028: 'void __nonwindowcall store_word(uint *p, uint v) { *p = v; return; }',
        }
        expr = 'a'
        for name in 'bcdefg':
            expr = f'((uint64_t)((uint64_t){expr} ^ {name}))'
        ferro = {
            ENTRY: f'void sub_401000(uint64_t *p, uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g) {{ store64(p, {expr}); return; }}',
            0x401028: 'void sub_401028(uint32_t *p, uint32_t v) { store32(p, v); return; }',
        }
        self.check_changes('sparc64-nonwindow', ghidra, ferro, [('store64', 'store32'), ('^ g', '| g')], ENTRY)
        self.check_changes('sparc64-nonwindow', ghidra, ferro, [('store32', 'store16'), ('p, v', 'v, p')], 0x401028)

    def test_aarch64_ilp32_and_go_normalizations(self):
        ghidra_duff = {0x401068: 'undefined8 * duffzero go_duffzero(undefined8 *p) { *p = 0; return p + 1; }'}
        ferro_duff = {0x401068: 'uint64_t *sub_401068(uint64_t *p) { store64(p, 0); return (uint64_t *)(uintptr_t)((uint64_t)((uint64_t)(uintptr_t)p + 8)); }'}
        expected = c_facts('aapcs64-go', ghidra_duff, prototype='duffzero')
        self.assertEqual(expected, c_facts('aapcs64-go', ferro_duff, prototype='duffzero'))
        self.assertNotEqual(expected, c_facts('aapcs64-go', {0x401068: ferro_duff[0x401068].replace('+ 8', '+ 4')}, prototype='duffzero'))
        self.assertNotEqual(expected, c_facts('aapcs64-go', {0x401068: ferro_duff[0x401068].replace('store64', 'store32')}, prototype='duffzero'))

    def test_automatic_selection_must_match_explicit(self):
        for abi, fixture in [('sysv-amd64', 'typed.elf'), ('win64', 'win64.pe'), ('x86-stdcall', 'stdcall.pe'),
                             ('x86-cdecl', 'cdecl.elf'), ('aapcs64', 'aapcs64.elf'),
                             ('aapcs', 'aapcs.elf'), ('riscv', 'rv32.elf'),
                             ('riscv', 'rv64.elf'), ('mips-o32', 'o32.elf'),
                             ('mips64', 'mips64.elf'), ('ppc32', 'ppc32.elf'),
                             ('ppc64', 'ppc64.elf')]:
            with patch.object(run, 'run', side_effect=[Mock(stdout=s) for s in ('one', 'one', 'two')]) as cmd:
                with self.assertRaisesRegex(ValueError, 'automatic and explicit'):
                    target = run.ANALYSIS[fixture.split('.')[0]]
                    run.abi_output(target, 'ferrodora', 'decompile', fixture, ENTRY)
                self.assertEqual(cmd.call_args_list[0].args[0][2:4], ['--abi', abi])
                self.assertNotIn('--abi', cmd.call_args_list[2].args[0])

    def test_runner_checks_more_than_the_analysis_return(self):
        ghidra = {'c:401000': 'undefined8 answer(void) { return 0x2a; }'}
        ferro = {'statement': 'return 0x2a;'}
        changed = 'uint64_t sub_401000(void) { extra_call(); return 0x2a; }'
        with patch.object(run, 'run') as command:
            storage = ('convention=sysv-amd64\nreturn=register:0:8\n'
                       'sp=register:20:8\nextrapop=8\nreturn_address=stack:0:8\n')
            command.side_effect = lambda args, **kw: Mock(stdout=storage if '--storage' in args else changed)
            run.compare_decompilation('flow', 'ferrodora', 'flow.elf', ghidra, ferro)
            self.assertEqual(command.call_count, 6)
            self.assertEqual(command.call_args_list[0].args[0],
                             ['ferrodora', 'decompile', '--abi', 'sysv-amd64', 'flow.elf', '0x401000'])
            self.assertEqual(command.call_args_list[3].args[0],
                             ['ferrodora', 'analyze', '--abi', 'sysv-amd64', '--storage', 'flow.elf', '0x401000'])
        self.assertEqual(ghidra['statement'], ferro['statement'])
        self.assertNotEqual(ghidra['c:401000:body'], ferro['c:401000:body'])

    def test_incomplete_and_duplicate_exports_fail(self):
        for bad in ('', 'uint64_t f(void) { return 0;', 'uint64_t f(uint32_t n, uint32_t n) {}'):
            with self.assertRaises(ValueError):
                c_facts('flow', {ENTRY: bad})
        with self.assertRaises(ValueError):
            c_facts('calls', {ENTRY: 'void f(void) {}', 0x401014: 'void f(void) {}'})

    def test_heritage_param_width_normalization_is_narrow_and_exact(self):
        for src, fn, idx, wide, narrow in [
            ('control.c', 'irreducible_loop', 2, 'register:10:8', 'register:10:1'),
            ('memory.c', 'bitfield_update', 1, 'register:30:4', 'register:30:1'),
        ]:
            key = f'abi:{ENTRY:x}:param:{idx}'
            ghidra, ferro = {key: wide}, {key: narrow}
            run.normalize_heritage_param_width(src, fn, ENTRY, ghidra, ferro)
            self.assertEqual(ghidra[key], narrow)
        # Wrong register, wrong width, wrong parameter index, or other function stay untouched.
        key = f'abi:{ENTRY:x}:param:2'
        for src, fn, g, f in [
            ('control.c', 'irreducible_loop', 'register:10:8', 'register:18:1'),
            ('control.c', 'irreducible_loop', 'register:10:4', 'register:10:1'),
            ('control.c', 'irreducible_loop', 'register:10:8', 'register:10:2'),
            ('control.c', 'sum_while', 'register:10:8', 'register:10:1'),
            ('arith.c', 'irreducible_loop', 'register:10:8', 'register:10:1'),
        ]:
            with self.subTest(src=src, fn=fn, g=g, f=f):
                gd, fd = {key: g}, {key: f}
                run.normalize_heritage_param_width(src, fn, ENTRY, gd, fd)
                self.assertEqual(gd[key], g)
                self.assertNotEqual(gd[key], fd[key])
        key1 = f'abi:{ENTRY:x}:param:1'
        for g, f in [
            ('register:30:8', 'register:30:1'),
            ('register:30:4', 'register:30:2'),
            ('register:10:4', 'register:10:1'),
        ]:
            gd, fd = {key1: g}, {key1: f}
            run.normalize_heritage_param_width('memory.c', 'bitfield_update', ENTRY, gd, fd)
            self.assertEqual(gd[key1], g)

    def test_dead_edx_return_normalization_is_narrow_and_exact(self):
        key = f'abi:{ENTRY:x}:return'
        ghidra, ferro = {key: 'register:8:4,register:0:4'}, {key: 'register:0:4'}
        run.normalize_dead_edx_return('memory.c', 'bitfield_update', ENTRY, ghidra, ferro)
        self.assertEqual(ghidra[key], 'register:0:4')
        for src, fn, g, f in [
            ('memory.c', 'bitfield_update', 'register:c:4,register:0:4', 'register:0:4'),
            ('memory.c', 'bitfield_update', 'register:8:4,register:0:4', 'register:0:2'),
            ('memory.c', 'bitfield_update', 'register:0:4', 'register:8:4,register:0:4'),
            ('memory.c', 'struct_nested_rw', 'register:8:4,register:0:4', 'register:0:4'),
            ('control.c', 'bitfield_update', 'register:8:4,register:0:4', 'register:0:4'),
        ]:
            with self.subTest(src=src, fn=fn, g=g, f=f):
                gd, fd = {key: g}, {key: f}
                run.normalize_dead_edx_return(src, fn, ENTRY, gd, fd)
                self.assertEqual(gd[key], g)
                self.assertNotEqual(gd[key], fd[key])


if __name__ == '__main__':
    unittest.main()

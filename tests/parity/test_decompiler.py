"""Regression tests for the allowed C differences. No Ghidra installation needed."""
import unittest
from unittest.mock import patch

import run
from decompiler import ENTRY, c_facts


class DecompilerParity(unittest.TestCase):
    def check_changes(self, kind, reference, emitted, changes):
        expected = c_facts(kind, reference)
        self.assertEqual(expected, c_facts(kind, emitted))
        for old, new in changes:
            with self.subTest(old=old, new=new):
                changed = emitted.copy()
                self.assertIn(old, changed[ENTRY])
                changed[ENTRY] = changed[ENTRY].replace(old, new, 1)
                self.assertNotEqual(expected, c_facts(kind, changed))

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
            {ENTRY: 'bool below(uint a, uint b) { return a < b; }'},
            {ENTRY: '_Bool sub_401000(uint32_t arg0, uint32_t arg1) { return ((uint64_t)((uint32_t)(arg0 < arg1))); }'},
            [('_Bool', 'uint64_t'), ('arg0 < arg1', 'arg1 < arg0'), ('<', '<=')])

    def test_pointer_widths_and_memory_effects(self):
        self.check_changes('typed',
            {ENTRY: 'undefined8 read_quad(undefined8 *p) { return *p; }'},
            {ENTRY: 'uint64_t sub_401000(uint64_t *arg0) { uint64_t v2; v2 = load64(arg0); return v2; }'},
            [('load64', 'load32'), ('*arg0', 'arg0'), ('return v2', 'return 0')])
        self.check_changes('typed',
            {ENTRY: 'void write_word(undefined4 *p, undefined4 x) { *p = x; return; }'},
            {ENTRY: 'void sub_401000(uint32_t *arg0, uint32_t arg1) { store32(arg0, arg1); return; }'},
            [('uint32_t *', 'uint64_t *'), ('store32', 'store64'), ('store32(arg0, arg1);', ''),
             ('return;', 'store32(arg0, arg1); return;')])

    def test_unused_argument_tolerance_is_specific_to_diamond(self):
        ghidra = {ENTRY: 'undefined8 diamond(void) { return 42; }'}
        ferro = {ENTRY: 'uint64_t sub_401000(uint32_t arg0) { return 0x2a; }'}
        self.check_changes('diamond', ghidra, ferro, [
            ('uint32_t arg0', 'uint64_t arg0'), ('return 0x2a;', 'return arg0;'),
        ])
        self.assertNotEqual(c_facts('flow', ghidra), c_facts('flow', ferro))

    def test_runner_checks_more_than_the_analysis_return(self):
        ghidra = {'c:401000': 'undefined8 answer(void) { return 0x2a; }'}
        ferro = {'statement': 'return 0x2a;'}
        changed = 'uint64_t sub_401000(void) { extra_call(); return 0x2a; }'
        with patch.object(run, 'run') as command:
            command.return_value.stdout = changed
            run.compare_decompilation('flow', 'ferrodora', 'flow.elf', ghidra, ferro)
            self.assertEqual(command.call_count, 2)
            self.assertEqual(command.call_args.args[0],
                             ['ferrodora', 'decompile', 'flow.elf', '0x401000'])
        self.assertEqual(ghidra['statement'], ferro['statement'])
        self.assertNotEqual(ghidra['c:401000:body'], ferro['c:401000:body'])

    def test_incomplete_and_duplicate_exports_fail(self):
        for bad in ('', 'uint64_t f(void) { return 0;', 'uint64_t f(uint32_t n, uint32_t n) {}'):
            with self.assertRaises(ValueError):
                c_facts('flow', {ENTRY: bad})
        with self.assertRaises(ValueError):
            c_facts('calls', {ENTRY: 'void f(void) {}', 0x401014: 'void f(void) {}'})


if __name__ == '__main__':
    unittest.main()

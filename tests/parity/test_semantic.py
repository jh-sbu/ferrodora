"""Unit and negative tests for the isolated C semantic equivalence harness."""
from pathlib import Path
import unittest

import semantic

FIXTURES = Path(__file__).resolve().parent / 'fixtures'


class SemanticHarnessTests(unittest.TestCase):
    def test_rename_strips_cc_and_comment(self):
        code = '/* add */ int __cdecl add(int a, int b) { return a + b; }'
        self.assertEqual(
            semantic.rename_c_function(code, 'ghidra_impl', strip_cc=True),
            'int ghidra_impl(int a, int b) { return a + b; }',
        )

    def test_matches_real_elf64_and_rejects_mutations(self):
        elf = FIXTURES / 'matrix-gcc-O2.elf'
        # add_words at 0x4010a0 in matrix-gcc-O2.elf? Look up from manifest.
        import json
        manifest = json.loads((FIXTURES / 'matrix.json').read_text())
        addr = int(manifest['builds']['matrix-gcc-O2']['entries']['add_words'][0], 16)
        spec = semantic.FunctionSpec('add_words', 'sword', ('sword', 'sword'), random_cases=32)
        ghidra = 'long add_words(long a, long b) { return a + b; }'
        ferro = 'int64_t sub_0(int64_t arg0, int64_t arg1) { return ((uint64_t)((uint64_t)(uint64_t)arg0 + (uint64_t)arg1)); }'
        res = semantic.verify_function(elf, addr, spec, ghidra, ferro, bits=64)
        self.assertTrue(res.passed, res.detail)
        self.assertGreater(res.cases_run, 100)
        # Negative test: changing + to - must fail.
        bad = semantic.verify_function(elf, addr, spec, ghidra, ferro.replace('+', '-'), bits=64)
        self.assertFalse(bad.passed)
        self.assertIn('SEMANTIC MISMATCH', bad.detail)

    def test_matches_real_elf32_and_rejects_mutations(self):
        import json
        elf = FIXTURES / 'matrix-cdecl-gcc-O2.elf'
        manifest = json.loads((FIXTURES / 'matrix-cdecl.json').read_text())
        addr = int(manifest['builds']['matrix-cdecl-gcc-O2']['entries']['difference'][0], 16)
        spec = semantic.FunctionSpec('difference', 'sword', ('sword', 'sword'), random_cases=32)
        ghidra = 'int __cdecl difference(int a, int b) { return a - b; }'
        ferro = 'int32_t sub_0(int32_t arg0, int32_t arg1) { return ((uint32_t)((uint64_t)(uint32_t)arg0 - (uint32_t)arg1)); }'
        res = semantic.verify_function(elf, addr, spec, ghidra, ferro, bits=32)
        self.assertTrue(res.passed, res.detail)
        bad = semantic.verify_function(elf, addr, spec, ghidra, ferro.replace('-', '+'), bits=32)
        self.assertFalse(bad.passed)
        self.assertIn('SEMANTIC MISMATCH', bad.detail)

    def test_compile_error_is_reported_as_failure(self):
        import json
        elf = FIXTURES / 'matrix-gcc-O2.elf'
        manifest = json.loads((FIXTURES / 'matrix.json').read_text())
        addr = int(manifest['builds']['matrix-gcc-O2']['entries']['add_words'][0], 16)
        spec = semantic.FunctionSpec('add_words', 'sword', ('sword', 'sword'), random_cases=8)
        bad = semantic.verify_function(elf, addr, spec, 'long f(long a, long b) { return a + b; }',
                                       'int64_t sub_0(int64_t a, int64_t b) { return missing_sym; }', bits=64)
        self.assertFalse(bad.passed)
        self.assertIn('compile failed', bad.detail)

    def test_buffer_memory_writes_and_aliasing_negative_tests(self):
        import json
        elf = FIXTURES / 'matrix-memory-gcc-O2.elf'
        manifest = json.loads((FIXTURES / 'matrix-memory.json').read_text())
        addr = int(manifest['builds']['matrix-memory-gcc-O2']['entries']['alias_update'][0], 16)
        spec = semantic.FunctionSpec('alias_update', 'u32', ('buf64', 'buf64', 'u32'),
                                     kind='alias', random_cases=16)
        exact = (
            'uint32_t alias_update(uint32_t *a, uint32_t *b, uint32_t x) {'
            ' uint32_t old_a = *a; *a = old_a + x; uint32_t seen_b = *b;'
            ' *b = seen_b ^ 0x5a5a5a5au; return (*a + *b) ^ seen_b; }'
        )
        ok = semantic.verify_function(elf, addr, spec, exact, exact, bits=64)
        self.assertTrue(ok.passed, ok.detail)
        # Negative test 1: corrupting a single written memory byte must fail.
        wrong_mem = (
            'uint32_t alias_update(uint32_t *a, uint32_t *b, uint32_t x) {'
            ' uint32_t old_a = *a; *a = old_a + x; uint32_t seen_b = *b;'
            ' *b = seen_b ^ 0x5a5a5a5au; uint32_t r = (*a + *b) ^ seen_b;'
            ' ((uint8_t *)a)[63] ^= 1u; return r; }'
        )
        bad_mem = semantic.verify_function(elf, addr, spec, exact, wrong_mem, bits=64)
        self.assertFalse(bad_mem.passed)
        self.assertIn('SEMANTIC MEMORY MISMATCH', bad_mem.detail)
        # Negative test 2: hoisting *b before *a = ... breaks exact aliasing (a == b).
        broken_alias = (
            'uint32_t alias_update(uint32_t *a, uint32_t *b, uint32_t x) {'
            ' uint32_t seen_b = *b; uint32_t old_a = *a; *a = old_a + x;'
            ' *b = seen_b ^ 0x5a5a5a5au; return (*a + *b) ^ seen_b; }'
        )
        bad_alias = semantic.verify_function(elf, addr, spec, exact, broken_alias, bits=64)
        self.assertFalse(bad_alias.passed)
        self.assertIn('SEMANTIC', bad_alias.detail)


if __name__ == '__main__':
    unittest.main()

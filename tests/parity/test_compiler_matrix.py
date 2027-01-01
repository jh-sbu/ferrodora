"""Validate pinned compiler coverage without a compiler or Ghidra."""
import json
import unittest
from unittest.mock import patch

import compiler_matrix as matrix
import run


class CompilerMatrixTests(unittest.TestCase):
    def setUp(self):
        self.manifest = json.loads(matrix.AMD64.manifest.read_text())

    def test_all_builds_are_runnable_with_pinned_entries_and_hashes(self):
        self.assertEqual(set(matrix.SUITES), set(run.MATRIX_TARGETS))
        self.assertEqual(len(run.MATRIX), len(matrix.SUITES) * 20)
        for suite, target, elf_class in ((matrix.AMD64, run.SYSV, 2), (matrix.I386, run.CDECL, 1),
                                         (matrix.AAPCS64, run.AAPCS64, 2),
                                         (matrix.ARM, run.AAPCS, 1), (matrix.THUMB, run.AAPCS, 1),
                                         (matrix.RV32, run.RISCV32, 1), (matrix.RV64, run.RISCV64, 2),
                                         (matrix.WIN32, run.ANALYSIS['win32-cdecl'], 1),
                                         (matrix.WIN64, run.WIN64, 2),
                                         (matrix.O32, run.MIPS_O32, 1), (matrix.MIPS64, run.MIPS64, 2),
                                         (matrix.PPC32, run.ANALYSIS['ppc32-be'], 1),
                                         (matrix.PPC64, run.PPC64, 2),
                                         (matrix.ARITH64, run.SYSV, 2),
                                         (matrix.ARITH32, run.CDECL, 1),
                                         (matrix.CONTROL64, run.SYSV, 2),
                                         (matrix.CONTROL32, run.CDECL, 1),
                                         (matrix.MEMORY64, run.SYSV, 2),
                                         (matrix.MEMORY32, run.CDECL, 1)):
            manifest = json.loads(suite.manifest.read_text())
            self.assertEqual(run.HASHES[suite.source], matrix.digest(matrix.FIXTURES / suite.source))
            builds = list(matrix.cases(manifest, suite))
            self.assertEqual(len(builds), 20)
            for case, entries, digest in builds:
                with self.subTest(case=case):
                    self.assertIn(case, run.CASES)
                    self.assertEqual(run.ANALYSIS[case], target._replace(
                        members=tuple(entries),
                        compiler='clangwindows' if suite.pe and '-clang-' in case else target.compiler))
                    self.assertEqual(len(entries), len(suite.functions))
                    self.assertEqual(run.MATRIX[case.removesuffix('-stripped')], entries)
                    filename = run.fixture_for(case)
                    self.assertEqual(filename, case + suite.extension)
                    self.assertEqual(run.HASHES[filename], digest)
                    path = matrix.FIXTURES / filename
                    self.assertEqual(matrix.digest(path), digest)
                    data = path.read_bytes()
                    if suite.pe:
                        header = int.from_bytes(data[60:64], 'little')
                        self.assertEqual(data[header:header+4], b'PE\0\0')
                        self.assertEqual(data[header+25], elf_class)
                    else:
                        self.assertEqual(data[4], elf_class)

    def test_manifests_cannot_be_swapped_between_targets(self):
        with self.assertRaisesRegex(ValueError, 'wrong source'):
            list(matrix.cases(self.manifest, matrix.I386))

    def test_flow_covers_all_entries_and_rejects_bad_boundaries(self):
        first = 'entry=1000\nrange:1000=1003\nblock:1000=1003\n'
        second = 'entry=1010\nrange:1010=1011\nblock:1010=1011\n'
        entries = {0x1000: 4, 0x1010: 2}
        with patch.object(run, 'repeat', side_effect=[first, second]) as repeat:
            facts = run.matrix_flow(['analyze'], entries)
        self.assertEqual([call.args[0][-1] for call in repeat.call_args_list], ['0x1000', '0x1010'])
        self.assertEqual(facts['entry:1000'], '1000')
        self.assertEqual(facts['entry:1010'], '1010')
        for bad in (second.replace('1011', '1012'), second + 'range:1020=1021\n',
                    second + 'block:1000=1003\n'):
            with patch.object(run, 'repeat', side_effect=[first, bad]):
                with self.assertRaisesRegex(ValueError, 'unexpected function boundaries'):
                    run.matrix_flow(['analyze'], entries)

    def test_pe_size_excludes_padding_and_rejects_missing_return(self):
        text = '00401000 <_mix_ten>:\n  401000:\t90 nop\n  401001:\tc3 ret\n  401002:\t90 nop'
        self.assertEqual(matrix.leaf_entries(text, matrix.WIN32), {'mix_ten': ['0x401000', 2]})
        with self.assertRaisesRegex(ValueError, 'missing return'):
            matrix.leaf_entries(text.replace('c3 ret', '90 nop') + '\n00401003 <next>:', matrix.WIN32)

    def test_elfv1_uses_code_label_and_excludes_traceback(self):
        text = ('00401000 <.mix_ten>:\n  401000: 78 22 63 7c xor r3,r3,r4\n'
                '  401004: 20 00 80 4e blr\n  401008: 00 00 00 00 .long 0')
        self.assertEqual(matrix.leaf_entries(text, matrix.PPC64), {'mix_ten': ['0x401000', 8]})
        with self.assertRaisesRegex(ValueError, 'missing return'):
            matrix.leaf_entries(text.replace('blr', 'nop'), matrix.PPC64)

    def test_missing_configuration_is_an_error(self):
        del self.manifest['builds']['matrix-clang-Os']
        with self.assertRaisesRegex(ValueError, 'incomplete compiler matrix'):
            list(matrix.cases(self.manifest, matrix.AMD64))

    def test_lost_or_duplicate_entry_is_an_error(self):
        functions = self.manifest['builds']['matrix-gcc-O0']['entries']
        functions['write_word'] = functions['read_quad']
        with self.assertRaisesRegex(ValueError, 'invalid pinned functions'):
            list(matrix.cases(self.manifest, matrix.AMD64))
        del functions['write_word']
        with self.assertRaisesRegex(ValueError, 'invalid pinned functions'):
            list(matrix.cases(self.manifest, matrix.AMD64))


if __name__ == '__main__':
    unittest.main()

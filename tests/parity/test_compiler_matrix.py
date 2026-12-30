"""Validate pinned compiler coverage without a compiler or Ghidra."""
import json
import unittest
from unittest.mock import patch

import compiler_matrix as matrix
import run


class CompilerMatrixTests(unittest.TestCase):
    def setUp(self):
        self.manifest = json.loads(matrix.MANIFEST.read_text())

    def test_all_builds_are_runnable_with_pinned_entries_and_hashes(self):
        self.assertEqual(len(run.MATRIX), 20)
        self.assertEqual(run.HASHES[matrix.SOURCE], matrix.digest(matrix.FIXTURES / matrix.SOURCE))
        for case, entries, digest in matrix.cases(self.manifest):
            with self.subTest(case=case):
                self.assertIn(case, run.CASES)
                self.assertEqual(run.ANALYSIS[case], run.SYSV._replace(members=tuple(entries)))
                self.assertEqual(len(entries), 8)
                self.assertEqual(run.MATRIX[case.removesuffix('-stripped')], entries)
                filename = run.fixture_for(case)
                self.assertEqual(filename, case + '.elf')
                self.assertEqual(run.HASHES[filename], digest)
                self.assertEqual(matrix.digest(matrix.FIXTURES / filename), digest)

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

    def test_missing_configuration_is_an_error(self):
        del self.manifest['builds']['matrix-clang-Os']
        with self.assertRaisesRegex(ValueError, 'incomplete compiler matrix'):
            list(matrix.cases(self.manifest))

    def test_lost_or_duplicate_entry_is_an_error(self):
        functions = self.manifest['builds']['matrix-gcc-O0']['entries']
        functions['write_word'] = functions['read_quad']
        with self.assertRaisesRegex(ValueError, 'invalid pinned functions'):
            list(matrix.cases(self.manifest))
        del functions['write_word']
        with self.assertRaisesRegex(ValueError, 'invalid pinned functions'):
            list(matrix.cases(self.manifest))


if __name__ == '__main__':
    unittest.main()

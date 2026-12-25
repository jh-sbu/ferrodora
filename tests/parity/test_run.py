"""Exercise the parity runner without launching Ghidra or Ferrodora."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import run


class RunnerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / 'Ghidra').mkdir()
        (root / 'Ghidra/application.properties').touch()
        self.headless = root / 'support/analyzeHeadless'
        self.output = StringIO()
        self.attempted = []

    def invoke(self, exports, *options):
        def execute(command, **kwargs):
            if command[0] == self.headless:
                index = command.index('ExportFacts.java')
                kind, output = command[index + 1:index + 3]
                self.attempted.append(kind)
                facts = exports[kind]
                if isinstance(facts, Exception):
                    raise facts
                output.write_text(facts)
                return subprocess.CompletedProcess(command, 0, stdout='headless log')
            self.assertEqual(command[1], 'read')
            data = ' aa' * int(command[-1])
            return subprocess.CompletedProcess(command, 0, stdout=command[-2] + data)

        argv = ['run.py', '--headless', str(self.headless), *options]
        for kind in exports:
            argv.extend(['--case', kind])
        with patch('sys.argv', argv), patch.object(run, 'run', execute), redirect_stdout(self.output):
            run.main()

    def test_default_stops_at_first_mismatch(self):
        with self.assertRaisesRegex(SystemExit, 'parity mismatch'):
            self.invoke({'raw': 'bytes:1000:6=ff\nEND\n', 'pe': 'bytes:401000:4=aaaaaaaa\nEND\n'})
        self.assertEqual(self.attempted, ['raw'])

    def test_default_propagates_case_errors(self):
        with self.assertRaisesRegex(RuntimeError, 'Ghidra did not export facts'):
            self.invoke({'raw': '', 'pe': 'bytes:401000:4=aaaaaaaa\nEND\n'})
        self.assertEqual(self.attempted, ['raw'])

    def test_keep_going_still_checks_fixture_hashes_before_running(self):
        with patch.object(run, 'HASHES', {'sample.pe': 'invalid'}):
            with self.assertRaisesRegex(ValueError, 'fixture hash mismatch'):
                self.invoke({'raw': ''}, '--keep-going')
        self.assertEqual(self.attempted, [])

    def test_keep_going_reports_mismatches_and_errors_then_runs_later_cases(self):
        with self.assertRaises(SystemExit) as exit_status:
            self.invoke({
                'rebase32': subprocess.CalledProcessError(1, 'headless', output='import failed'),
                'raw': 'bytes:1000:6=ff\nEND\n',
                'pe': 'bytes:401000:4=aaaaaaaa\n',
                'macho': 'bytes:2000:4=aaaaaaaa\nEND\n',
            }, '--keep-going')
        self.assertEqual(exit_status.exception.code, 1)
        self.assertEqual(self.attempted, ['rebase32', 'raw', 'pe', 'macho'])
        output = self.output.getvalue()
        for message in ('import failed', 'MISMATCH', 'Ghidra did not export facts',
                        '1 passed, 3 failed', 'Failed cases: rebase32, raw, pe'):
            self.assertIn(message, output)
        self.assertNotIn('All compared facts match.', output)

    def test_keep_going_all_selected_cases_pass(self):
        self.invoke({'pe': 'bytes:401000:4=aaaaaaaa\nEND\n', 'macho': 'bytes:2000:4=aaaaaaaa\nEND\n'},
                    '--keep-going')
        self.assertEqual(self.attempted, ['pe', 'macho'])
        self.assertIn('2 passed, 0 failed', self.output.getvalue())
        self.assertIn('All compared facts match.', self.output.getvalue())


if __name__ == '__main__':
    unittest.main()

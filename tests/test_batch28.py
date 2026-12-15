import io
import subprocess
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from qnxready.cli import main
from qnxready.scanner import scan_paths


def run_cli(*args):
    stdout, stderr = io.StringIO(), io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        rc = main(args)
    return rc, stdout.getvalue(), stderr.getvalue()


class ScanInputTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def test_missing_input_does_not_write_partial_report(self):
        missing = str(self.root / 'missing.c')
        clean = self.root / 'clean.c'
        clean.write_text('int main(void) { return 0; }\n')
        for command in ('scan', 'report'):
            output = self.root / (command + '.html')
            rc, stdout, stderr = run_cli(command, str(clean), missing, '--format', 'html', '-o', str(output))
            self.assertEqual((rc, stdout), (2, ''))
            self.assertIn('missing.c', stderr)
            self.assertFalse(output.exists())

    def test_read_failure_is_not_a_clean_scan(self):
        source = self.root / 'unreadable.c'
        source.write_text('int n;')
        with patch('qnxready.scanner.open', side_effect=PermissionError(13, 'Permission denied'), create=True):
            result = scan_paths([str(source)])
            rc, stdout, stderr = run_cli('scan', str(source), '--min-lines', '1', '--json-compact')
        self.assertEqual(result.files_scanned, 0)
        self.assertEqual(result.input_errors, [(str(source), 'Permission denied')])
        self.assertEqual((rc, stdout), (2, ''))
        self.assertIn('Permission denied', stderr)

    def test_broken_source_symlink_is_an_input_error(self):
        link = self.root / 'broken.c'
        try:
            link.symlink_to(self.root / 'gone.c')
        except (NotImplementedError, OSError):
            self.skipTest('filesystem does not support symlinks')
        rc, _, stderr = run_cli('scan', str(self.root))
        self.assertEqual(rc, 2)
        self.assertIn('broken.c', stderr)

    def test_require_source_is_opt_in_after_filters(self):
        (self.root / 'notes.txt').write_text('not a C source')
        self.assertEqual(run_cli('scan', str(self.root))[0], 0)
        rc, _, stderr = run_cli('scan', str(self.root), '--require-source')
        self.assertEqual(rc, 2)
        self.assertIn('no matching source files', stderr)
        self.assertEqual(run_cli('scan', str(self.root), '--require-source', '--ext', '.txt')[0], 0)

    def test_required_source_applies_after_direct_file_min_lines(self):
        source = self.root / 'short.c'
        source.write_text('int n;\n')
        rc, _, stderr = run_cli('scan', str(source), '--min-lines', '3', '--require-source')
        self.assertEqual(rc, 2)
        self.assertIn('no matching source files', stderr)
        self.assertEqual(run_cli('scan', str(source), '--min-lines', '3')[0], 0)

    def test_missing_list_is_input_error(self):
        rc, stdout, stderr = run_cli('scan', '--files-from', str(self.root / 'gone.txt'))
        self.assertEqual((rc, stdout), (2, ''))
        self.assertIn('cannot read --files-from', stderr)

    def test_changed_since_preserves_spaces_and_excludes_removed_files(self):
        def git(*args):
            subprocess.run(['git', '-C', str(self.root), *args], check=True, capture_output=True)

        git('init', '-q')
        git('config', 'user.name', 'Synthetic fixture')
        git('config', 'user.email', 'fixture@example.invalid')
        gone = self.root / 'gone.c'
        edited = self.root / 'with spaces.c'
        for source in (gone, edited):
            source.write_text('int n;\n')
        git('add', '.')
        git('commit', '-qm', 'base')
        gone.unlink()
        edited.write_text('#include <sys/epoll.h>\n')
        rc, stdout, stderr = run_cli('scan', str(self.root), '--changed-since', 'HEAD', '--require-source', '--compact')
        self.assertEqual(rc, 1)
        self.assertIn('QNX-HDR-001', stdout)
        self.assertIn('with spaces.c', stdout)
        self.assertNotIn('gone.c', stderr)

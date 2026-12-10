import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from secretscan import Finding, MAX_BYTES, main, rules_for, scan


SCRIPT = Path(__file__).resolve().parents[1] / 'secretscan.py'
SYNTHETIC = 'SampleThing_OnlyForTests_001'


class RulesTests(unittest.TestCase):
    def test_key_headers(self):
        for kind in ('', 'RSA ', 'OPENSSH ', 'ENCRYPTED '):
            self.assertEqual(rules_for(f'-----BEGIN {kind}PRIVATE KEY-----'), ['private-key-header'])
        self.assertEqual(rules_for('-----BEGIN PUBLIC KEY-----'), [])

    def test_github_shapes(self):
        for prefix in ('ghp_', 'ghu_', 'ghs_', 'github_pat_'):
            n = 60 if prefix == 'github_pat_' else 36
            self.assertEqual(rules_for(prefix + 'x' * n), ['github-token'])
        self.assertEqual(rules_for('ghp_' + 'x' * 37), [])

    def test_aws_id_shape(self):
        for prefix in ('AKIA', 'ASIA'):
            self.assertEqual(rules_for(prefix + '0' * 16), ['aws-access-key-id'])
        self.assertEqual(rules_for('AKIA' + '0' * 15), [])

    def test_literal_assignments(self):
        for line in (f'export SERVICE_API_KEY={SYNTHETIC}', f'"client_secret": "{SYNTHETIC}",',
                     f"  password: '{SYNTHETIC}'", f'auth-token = {SYNTHETIC}'):
            self.assertEqual(rules_for(line), ['credential-assignment'])

    def test_skips_placeholders_and_references(self):
        for value in ('changeme', '<placeholder>', '${ENV_TOKEN}', 'os.getenv("TOKEN")',
                      '"{{ .Values.password }}"', '********', '""'):
            self.assertEqual(rules_for(f'PASSWORD={value}'), [])

    def test_one_rule_for_token_assignment(self):
        self.assertEqual(rules_for('TOKEN=ghp_' + 'x' * 36), ['github-token'])


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode('utf-8') if isinstance(content, str) else content)
        return path

    def command(self, *args):
        return subprocess.run([sys.executable, str(SCRIPT), *args], cwd=self.root,
                              text=True, capture_output=True, check=False)

    def test_directory_is_read_only_and_reports_relative_location(self):
        path = self.write('sub/.env', f'# config\nPASSWORD={SYNTHETIC}\n')
        before = path.read_bytes()
        report = scan(self.root)
        self.assertEqual(report.findings, [Finding('sub/.env', 2, 'credential-assignment')])
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(report.scanned, 1)

    def test_metadata_and_dependencies_skipped(self):
        for name in ('.git/config', 'sub/.venv/.env', 'node_modules/.env'):
            self.write(name, f'PASSWORD={SYNTHETIC}')
        report = scan(self.root)
        self.assertEqual(report.findings, [])
        self.assertEqual(report.skipped['directory'], 3)
        self.assertTrue(scan(self.root / '.git' / 'config').errors)

    def test_git_worktree_pointer_not_read(self):
        self.write('.git', f'PASSWORD={SYNTHETIC}')
        self.assertFalse(scan(self.root).findings)

    def test_binary_and_invalid_utf8_skipped(self):
        self.write('one', b'ab\x00cd')
        self.write('two', b'\xff\xfe')
        self.assertEqual(scan(self.root).skipped['binary_or_non_utf8'], 2)

    def test_utf8_bom_and_crlf(self):
        path = self.write('.env', f'\ufeff# comment\r\nTOKEN={SYNTHETIC}\r\n')
        self.assertEqual(scan(path).findings, [Finding('.env', 2, 'credential-assignment')])

    def test_oversized_scan_is_incomplete(self):
        self.write('large', b'x' * (MAX_BYTES + 1))
        self.write('.env', f'TOKEN={SYNTHETIC}')
        result = self.command('--json')
        self.assertEqual(result.returncode, 2)
        report = json.loads(result.stdout)
        self.assertEqual(report['skipped']['too_large'], 1)
        self.assertEqual(len(report['findings']), 1)

    def test_missing_file(self):
        result = self.command('missing')
        self.assertEqual(result.returncode, 2)
        self.assertIn('could not access path', result.stdout)

    def test_read_error_has_no_raw_exception(self):
        path = self.write('.env', f'TOKEN={SYNTHETIC}')
        with patch('secretscan.os.open', side_effect=PermissionError(SYNTHETIC)):
            report = scan(path)
        self.assertEqual(report.errors, [{'path': '.env', 'reason': 'could not read file'}])

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'requires POSIX FIFO')
    def test_special_file_skipped_without_opening(self):
        fifo = self.root / 'pipe'
        os.mkfifo(fifo)
        self.assertEqual(scan(self.root).skipped['link_or_special'], 1)
        self.assertTrue(scan(fifo).errors)

    @unittest.skipUnless(os.name == 'posix', 'symlink privileges vary on Windows')
    def test_link_to_file_and_dir_not_followed(self):
        with tempfile.TemporaryDirectory() as outside:
            target = Path(outside) / '.env'
            target.write_text(f'TOKEN={SYNTHETIC}', encoding='utf-8')
            link = self.root / 'alias'
            link.symlink_to(target)
            (self.root / 'nested').symlink_to(target.parent, target_is_directory=True)
            report = scan(self.root)
            self.assertEqual(report.scanned, 0)
            self.assertEqual(report.skipped['link_or_special'], 2)
            self.assertTrue(scan(link).errors)
            self.assertTrue(scan(self.root / 'nested' / '.env').errors)

    def test_text_and_json_never_print_values_or_source(self):
        self.write('.env', f'PASSWORD={SYNTHETIC} # comment-not-for-output\n')
        for args in ((), ('--json',)):
            result = self.command(*args)
            self.assertEqual(result.returncode, 1)
            self.assertIn('credential-assignment', result.stdout)
            self.assertNotIn(SYNTHETIC, result.stdout + result.stderr)
            self.assertNotIn('comment-not-for-output', result.stdout + result.stderr)

    @unittest.skipUnless(os.name == 'posix', 'control characters in filenames require POSIX')
    def test_terminal_controls_escaped(self):
        self.write('odd\x1b[31m\nname', f'TOKEN={SYNTHETIC}')
        result = self.command()
        self.assertIn(r'\u001b', result.stdout)
        self.assertNotIn('\x1b', result.stdout)

    def test_detector_redacts_matching_filename(self):
        name = 'AKIA' + '0' * 16
        self.write(name, f'TOKEN={SYNTHETIC}')
        result = self.command('--json')
        self.assertNotIn(name, result.stdout)
        self.assertEqual(json.loads(result.stdout)['findings'][0]['path'], '[redacted filename]')

    def test_clean_exit(self):
        self.write('clean.py', 'print("Hello")\n')
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            self.assertEqual(main([str(self.root), '--json']), 0)
        self.assertEqual(json.loads(stdout.getvalue())['scanned'], 1)


if __name__ == '__main__':
    unittest.main()

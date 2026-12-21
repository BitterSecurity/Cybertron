import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import reproducibility as rep


class ReproducibilityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.a = self.base / 'first'
        self.b = self.base / 'second'
        self.a.mkdir()
        self.b.mkdir()
        self.pin = hashlib.sha256(b'hello').hexdigest()

    def put(self, root, name, data=b'hello'):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def cli(self, *args):
        return subprocess.run([sys.executable, str(Path(rep.__file__)), *map(str, args)],
                              capture_output=True, text=True, check=False)

    def test_independent_directories_and_shared_file_identity(self):
        a = self.put(self.a, 'output.bin')
        b = self.put(self.b, 'output.bin')
        self.assertEqual(rep.compare_directories(self.a, self.b)['status'], 'same')
        b.unlink()
        os.link(a, b)
        with self.assertRaises(rep.InvalidInput):
            rep.compare_directories(self.a, self.b)

    def test_pair_states_and_independent_hashes(self):
        a = self.put(self.a, 'file')
        b = self.put(self.b, 'file')
        self.assertEqual(rep.inspect_pair(a, b, self.pin), ('recorded', 'recorded'))
        b.write_bytes(b'other')
        self.assertEqual(rep.inspect_pair(a, b, self.pin), ('recorded', 'digest-mismatch'))
        self.assertEqual(rep.inspect_pair(a, b, 'wrong'), ('digest-mismatch', 'digest-mismatch'))
        b.write_bytes(b'')
        self.assertEqual(rep.inspect_pair(a, b, self.pin), ('recorded', 'missing-file'))
        b.unlink()
        self.assertEqual(rep.inspect_pair(a, b, self.pin), ('recorded', 'missing-file'))
        b.symlink_to(a)
        self.assertEqual(rep.inspect_pair(a, b, self.pin), ('recorded', 'missing-file'))

    def test_pair_same_and_hardlinked_inode(self):
        a = self.put(self.a, 'file')
        b = self.b / 'file'
        os.link(a, b)
        with mock.patch.object(rep, '_digest', wraps=rep._digest) as digest:
            self.assertEqual(rep.inspect_pair(a, b, self.pin), ('recorded', 'same-file'))
            self.assertEqual(digest.call_count, 1)
        self.assertEqual(rep.inspect_pair(a, a, 'wrong'), ('digest-mismatch', 'same-file'))
        a.write_bytes(b'')
        self.assertEqual(rep.inspect_pair(a, b, self.pin), ('missing-file', 'same-file'))

    def test_pair_unreadable_and_special(self):
        a = self.put(self.a, 'file')
        fifo = self.b / 'fifo'
        os.mkfifo(fifo)
        self.assertEqual(rep.inspect_pair(a, fifo, self.pin), ('recorded', 'missing-file'))
        with mock.patch.object(rep, '_open_regular', side_effect=PermissionError('private path')):
            self.assertEqual(rep.inspect_pair(a, a, self.pin), ('missing-file', 'missing-file'))

    def test_json_differences_sorted_and_redacted(self):
        self.put(self.a, 'z')
        self.put(self.a, 'nested/changed', b'first')
        self.put(self.a, 'nested/same')
        self.put(self.b, 'nested/changed', b'second')
        self.put(self.b, 'nested/same')
        self.put(self.b, 'a')
        run = self.cli('--json', self.a, self.b)
        self.assertEqual(run.returncode, 1)
        result = json.loads(run.stdout)
        self.assertEqual(result['counts'], {'same': 1, 'changed': 1, 'missing': 1, 'extra': 1})
        self.assertEqual(result['changed'], ['nested/changed'])
        self.assertEqual(result['missing'], ['z'])
        self.assertEqual(result['extra'], ['a'])
        self.assertNotIn(str(self.base), run.stdout + run.stderr)
        self.assertNotIn('first', run.stdout)

    def test_same_empty_files_and_streamed_large_files(self):
        self.put(self.a, 'empty', b'')
        self.put(self.b, 'empty', b'')
        self.put(self.a, 'big', b'x' * (1024 * 1024 + 3))
        self.put(self.b, 'big', b'x' * (1024 * 1024 + 3))
        run = self.cli(self.a, self.b)
        self.assertEqual(run.returncode, 0)
        self.assertEqual(json.loads(run.stdout)['same'], ['big', 'empty'])

    def test_invalid_roots_and_empty_directories(self):
        for left, right in [(self.a, self.b), (self.a, self.a),
                            (self.base, self.a), (self.a, self.base / 'absent')]:
            with self.subTest(left=left, right=right):
                run = self.cli(left, right)
                self.assertEqual(run.returncode, 2)
                self.assertEqual(json.loads(run.stdout)['status'], 'invalid')
                self.assertNotIn(str(self.base), run.stdout + run.stderr)

    def test_invalid_entries_and_hardlinks(self):
        a = self.put(self.a, 'file')
        b = self.b / 'other'
        os.link(a, b)
        self.assertEqual(self.cli(self.a, self.b).returncode, 2)
        b.unlink()
        b.symlink_to(a)
        self.assertEqual(self.cli(self.a, self.b).returncode, 2)
        b.unlink()
        os.mkfifo(b)
        self.assertEqual(self.cli(self.a, self.b).returncode, 2)
        b.unlink()
        self.put(self.b, 'bad|name')
        self.assertEqual(self.cli(self.a, self.b).returncode, 2)

    def test_root_symlink_is_rejected(self):
        self.put(self.a, 'file')
        self.put(self.b, 'file')
        link = self.base / 'link'
        link.symlink_to(self.a, target_is_directory=True)
        self.assertEqual(self.cli(link, self.b).returncode, 2)

    def test_markdown_escapes_names(self):
        self.put(self.a, 'a_[link](x)&.txt')
        run = self.cli('--markdown', self.a, self.b)
        self.assertEqual(run.returncode, 1)
        self.assertIn(r'a\_\[link\]\(x\)&amp;\.txt', run.stdout)
        self.assertNotIn(str(self.base), run.stdout)


if __name__ == '__main__':
    unittest.main()

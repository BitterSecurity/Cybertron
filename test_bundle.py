import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import bundle
from attestations import NAMESPACE, verify_plan


@unittest.skipUnless(shutil.which('ssh-keygen') and Path('/proc/self/fd').is_dir(),
                     'OpenSSH ssh-keygen and procfs are required')
class BundleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.data = self.root / 'data'
        self.data.mkdir()
        (self.data / 'sbom.json').write_text('{"components":[]}\n')
        (self.data / 'evidence.txt').write_text('release evidence\n')
        self.manifest = self.root / 'manifest.json'
        self.signature = self.root / 'manifest.sig'
        self.key = self.root / 'key'
        self.allowed = self.root / 'allowed'
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(self.key)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.allowed.write_text('release@example.com ' + self.key.with_suffix('.pub').read_text())
        self.script = Path(bundle.__file__)

    def cli(self, *args):
        result = subprocess.run([sys.executable, str(self.script), *map(str, args)],
                                text=True, capture_output=True, check=False)
        self.assertEqual(result.stderr, '')
        return result, json.loads(result.stdout)

    def create(self):
        return self.cli('create', '--root', self.data, '--sbom', 'sbom.json',
                        '--evidence', 'evidence.txt', '--manifest', self.manifest)

    def sign(self):
        return self.cli('sign', '--root', self.data, '--manifest', self.manifest,
                        '--key', self.key, '--signature', self.signature)

    def verify(self, principal='release@example.com'):
        return self.cli('verify', '--root', self.data, '--manifest', self.manifest,
                        '--signature', self.signature, '--allowed-signers', self.allowed,
                        '--principal', principal)

    def test_end_to_end_and_content_tampering(self):
        for operation in (self.create, self.sign, self.verify):
            result, report = operation()
            self.assertEqual(result.returncode, 0, report)
            self.assertEqual(report['status'], 'ok')
            self.assertEqual(report['files'], 2)
            self.assertIn('provenance-not-established', report['limitations'])
        (self.data / 'sbom.json').write_text('changed')
        result, report = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(report['status'], 'error')

    def test_trust_signature_and_namespace_are_independent(self):
        self.create()
        self.sign()
        self.assertEqual(self.verify('other@example.com')[0].returncode, 1)
        with self.assertRaises(ValueError):
            verify_plan(self.manifest.read_bytes(), self.signature, self.allowed, 'release@example.com')
        other = self.root / 'other'
        other.write_bytes(self.manifest.read_bytes())
        subprocess.run(['ssh-keygen', '-Y', 'sign', '-n', NAMESPACE, '-f', str(self.key), str(other)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.signature.write_bytes(Path(str(other) + '.sig').read_bytes())
        self.assertEqual(self.verify()[0].returncode, 1)
        self.allowed.write_text('other@example.com ' + self.key.with_suffix('.pub').read_text())
        self.assertEqual(self.verify()[0].returncode, 1)

    def test_manifest_tampering_and_noncanonical_encoding(self):
        self.create()
        self.sign()
        original = self.manifest.read_bytes()
        manifest = json.loads(original)
        manifest['files'][0]['sha256'] = '0' * 64
        self.manifest.write_bytes(bundle.encode(manifest))
        self.assertEqual(self.verify()[0].returncode, 1)
        self.manifest.write_bytes(json.dumps(json.loads(original), indent=2).encode())
        self.assertEqual(self.verify()[0].returncode, 1)
        self.manifest.write_bytes(b'{"schema":"x","schema":"y","files":[]}')
        self.assertEqual(self.verify()[0].returncode, 1)

    def test_unsafe_paths_and_ambiguous_names(self):
        for name in ('../sbom.json', '/sbom.json', './sbom.json', 'a//b', 'a\\b',
                     'NUL.txt', 'name.', 'é.txt'):
            result, _ = self.cli('create', '--root', self.data, '--sbom', name,
                                 '--manifest', self.manifest)
            self.assertEqual(result.returncode, 1, name)
        (self.data / 'SBOM.json').write_text('duplicate')
        result, _ = self.cli('create', '--root', self.data, '--sbom', 'sbom.json',
                             '--evidence', 'SBOM.json', '--manifest', self.manifest)
        self.assertEqual(result.returncode, 1)
        result, _ = self.cli('create', '--root', str(self.data) + '/.', '--sbom', 'sbom.json',
                             '--manifest', self.manifest)
        self.assertEqual(result.returncode, 1)

    def test_symlinks_nonregular_files_and_existing_outputs(self):
        (self.data / 'link').symlink_to(self.data / 'sbom.json')
        os.mkfifo(self.data / 'fifo')
        for name in ('link', 'fifo'):
            result, _ = self.cli('create', '--root', self.data, '--sbom', name,
                                 '--manifest', self.manifest)
            self.assertEqual(result.returncode, 1)
        self.assertEqual(self.create()[0].returncode, 0)
        before = self.manifest.read_bytes()
        self.assertEqual(self.create()[0].returncode, 1)
        self.assertEqual(self.manifest.read_bytes(), before)
        linked = self.root / 'linked'
        linked.symlink_to(self.data, target_is_directory=True)
        result, _ = self.cli('sign', '--root', linked, '--manifest', self.manifest,
                             '--key', self.key, '--signature', self.signature)
        self.assertEqual(result.returncode, 1)
        key_link = self.root / 'key-link'
        key_link.symlink_to(self.key)
        result, _ = self.cli('sign', '--root', self.data, '--manifest', self.manifest,
                             '--key', key_link, '--signature', self.signature)
        self.assertEqual(result.returncode, 1)

    def test_sign_never_uses_agent_or_returns_subprocess_error(self):
        with patch('bundle.subprocess.run', side_effect=FileNotFoundError('sensitive path')):
            with self.assertRaisesRegex(ValueError, '^signer unavailable$'):
                bundle.sign(b'payload', self.key)
        with patch('bundle.subprocess.run') as run:
            run.return_value.returncode = 0
            run.return_value.stdout = b'signature'
            with patch.dict(os.environ, {'SSH_AUTH_SOCK': '/sensitive/agent'}):
                self.assertEqual(bundle.sign(b'payload', self.key), b'signature')
            self.assertNotIn('SSH_AUTH_SOCK', run.call_args.kwargs['env'])
            self.assertEqual(run.call_args.kwargs['env']['SSH_ASKPASS_REQUIRE'], 'never')
            self.assertTrue(run.call_args.kwargs['start_new_session'])


if __name__ == '__main__':
    unittest.main()

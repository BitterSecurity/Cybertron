import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from attestations import NAMESPACE, verify_plan


@unittest.skipUnless(shutil.which('ssh-keygen'), 'OpenSSH ssh-keygen is required')
class AttestationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name).resolve()
        cls.key = cls.root / 'signer'
        cls.other_key = cls.root / 'other'
        for key in (cls.key, cls.other_key):
            subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.payload = json.dumps({'version': 2, 'candidates': [{
            'project': 'example', 'release': '1.0', 'platform': 'linux',
            'revision': 'a' * 40, 'artifact_sha256': 'b' * 64,
        }]}).encode('utf-8') + b'\n'
        cls.plan = cls.root / 'plan.json'
        cls.plan.write_bytes(cls.payload)
        subprocess.run(['ssh-keygen', '-Y', 'sign', '-f', str(cls.key), '-n', NAMESPACE,
                        str(cls.plan)], check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
        cls.signature = cls.plan.with_name(cls.plan.name + '.sig')

    def setUp(self):
        self.temp_case = tempfile.TemporaryDirectory(dir=self.root)
        self.addCleanup(self.temp_case.cleanup)
        self.case = Path(self.temp_case.name)
        self.allowed = self.case / 'allowed_signers'
        self.allow(self.key, 'release@example.com')

    def allow(self, key, identity):
        self.allowed.write_text(identity + ' ' + key.with_suffix('.pub').read_text(),
                                encoding='utf-8')

    def verify(self, payload=None, signature=None, allowed=None, identity='release@example.com'):
        return verify_plan(self.payload if payload is None else payload,
                           self.signature if signature is None else signature,
                           self.allowed if allowed is None else allowed, identity)

    def test_valid_signature_and_exact_bytes(self):
        self.assertIsNone(self.verify())
        for changed in (self.payload + b' ', self.payload.rstrip(b'\n'), b''):
            with self.subTest(payload=changed), self.assertRaises(ValueError):
                self.verify(payload=changed)

    def test_cli_requires_complete_trust_inputs_before_reporting(self):
        script = Path(__file__).resolve().with_name('assurance.py')
        plan = self.case / 'plan.json'
        plan.write_bytes(self.payload)
        options = ['--signer', 'release@example.com', '--signature', self.signature,
                   '--allowed-signers', self.allowed]

        def run(args):
            return subprocess.run([sys.executable, script, '--plan', plan, '--summary-json', *args],
                                  capture_output=True, text=True, cwd=self.case)

        signed = run(options)
        self.assertEqual(signed.returncode, 1, signed.stderr)  # Signed target, still no evidence.
        report = json.loads(signed.stdout)
        self.assertEqual(report['plan_signature'], 'verified')
        self.assertEqual(report['readiness']['blocked_platforms'], 1)
        self.assertNotIn('release@example.com', signed.stdout)
        for args in (options[:2], options[2:], options[:-2], ['--signer', 'other', *options[2:]]):
            result = run(args)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, '')
            self.assertNotIn(str(self.root), result.stderr)
        plan.write_bytes(self.payload + b' ')
        result = run(options)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, '')

    def test_release_policy_pins_plan_and_requires_rebuild_even_for_complete_evidence(self):
        script = Path(__file__).resolve().with_name('assurance.py')
        payload = b'example package'
        digest = hashlib.sha256(payload).hexdigest()
        for name in ('first.bin', 'second.bin'):
            (self.case / name).write_bytes(payload)
        (self.case / 'result.txt').write_bytes(b'measured')
        expected = dict(json.loads(self.payload)['candidates'][0], artifact_sha256=digest)
        actual = {k: v for k, v in expected.items() if k != 'artifact_sha256'}
        proof = dict(result='passed', revision=expected['revision'], file='result.txt',
                     sha256=hashlib.sha256(b'measured').hexdigest(), artifact_sha256=digest)
        actual.update(artifact='first.bin', checks={s: proof for s in ('source', 'package', 'install', 'rollback')})
        for required in (False, True):
            plan = self.case / f'plan-{required}.json'
            plan.write_text(json.dumps({'version': 2, 'require_rebuild': required,
                                        'candidates': [expected]}), encoding='utf-8')
            subprocess.run(['ssh-keygen', '-q', '-Y', 'sign', '-f', self.key, '-n', NAMESPACE, plan],
                           check=True)
            if required:
                actual['rebuild'] = 'second.bin'
            submission = self.case / 'results.json'
            submission.write_text(json.dumps({'version': 2, 'candidates': [actual]}), encoding='utf-8')
            command = [sys.executable, script, '--plan', plan, submission, '--enforce-policy']
            trust = ['--signature', str(plan) + '.sig', '--allowed-signers', self.allowed,
                     '--signer', 'release@example.com']
            pin = hashlib.sha256(plan.read_bytes()).hexdigest()
            for flags in ([pin], ['0' * 64, *trust]):
                rejected = subprocess.run([*command, *flags, '--summary-json'], capture_output=True)
                self.assertEqual(rejected.returncode, 2)
                self.assertEqual(rejected.stdout, b'')
            result = subprocess.run([*command, pin, *trust, '--summary-json'], capture_output=True)
            self.assertEqual(result.returncode, 0 if required else 1, result.stderr)
            policy = json.loads(result.stdout)['policy']
            self.assertEqual(policy['status'], 'pass' if required else 'fail')
            self.assertEqual(policy['reasons'], [] if required else ['rebuild-required'])
        (self.case / 'second.bin').write_bytes(b'different build')
        result = subprocess.run([*command, pin, *trust, '--markdown'], capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn('incomplete-evidence', result.stdout)

    def test_identity_and_key_must_match(self):
        with self.assertRaises(ValueError):
            self.verify(identity='other@example.com')
        self.allow(self.other_key, 'release@example.com')
        with self.assertRaises(ValueError):
            self.verify()

    def test_namespace_mismatch(self):
        plan = self.case / 'other-plan'
        plan.write_bytes(self.payload)
        subprocess.run(['ssh-keygen', '-Y', 'sign', '-f', str(self.key), '-n', 'other-namespace',
                        str(plan)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with self.assertRaises(ValueError):
            self.verify(signature=plan.with_name(plan.name + '.sig'))

    def test_rejects_invalid_identity_and_payload(self):
        for identity in ('', '*', 'user?', '!user', 'a,b', 'a b', 'a\n', '-user',
                         'a\\b', None):
            with self.subTest(identity=identity), self.assertRaises(ValueError):
                self.verify(identity=identity)
        with self.assertRaises(ValueError):
            self.verify(payload='not bytes')

    def test_rejects_missing_invalid_and_nonregular_files(self):
        missing = self.case / 'missing'
        invalid = self.case / 'invalid'
        invalid.write_bytes(b'not a signature')
        fifo = self.case / 'fifo'
        os.mkfifo(fifo)
        link = self.case / 'link'
        link.symlink_to(self.signature)
        for path in (missing, invalid, fifo, self.case, link, Path('relative'),
                     self.case / '..' / self.signature.name):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.verify(signature=path)
        signer_link = self.case / 'signers-link'
        signer_link.symlink_to(self.allowed)
        for path in (missing, fifo, self.case, signer_link):
            with self.subTest(allowed=path), self.assertRaises(ValueError):
                self.verify(allowed=path)

    def test_rejects_symlinked_parent(self):
        parent = self.case / 'linked-parent'
        parent.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.verify(signature=parent / self.signature.name)

    def test_verifier_failure_is_sanitized(self):
        failures = (FileNotFoundError('private path'),
                    subprocess.TimeoutExpired('private command', 10),
                    OSError('private details'))
        for failure in failures:
            with self.subTest(failure=failure), patch('attestations.subprocess.run', side_effect=failure):
                with self.assertRaises(ValueError) as caught:
                    self.verify()
                self.assertNotIn('private', str(caught.exception))
                self.assertIsNone(caught.exception.__cause__)


if __name__ == '__main__':
    unittest.main()

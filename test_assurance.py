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

from assurance import inventory


class InventoryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.path = self.root / 'inventory.json'
        self.record = self.root / 'results.txt'
        self.record.write_bytes(b'private log text')
        self.item = {'project': 'library', 'release': '1.0', 'platform': 'linux', 'revision': 'a' * 40}
        self.item['checks'] = {stage: {
            'result': 'passed', 'revision': self.item['revision'], 'file': self.record.name,
            'sha256': hashlib.sha256(self.record.read_bytes()).hexdigest(),
        } for stage in ('source', 'package', 'install', 'rollback')}

    def save(self, *items):
        self.path.write_text(json.dumps({'version': 1, 'candidates': items}), encoding='utf-8')

    def cli(self, *options):
        return subprocess.run([sys.executable, Path(__file__).with_name('assurance.py'), self.path,
                               *(options or ('--json',))],
                              capture_output=True, text=True, check=False)

    def test_changed_record_is_not_counted_and_contents_stay_private(self):
        self.save(self.item)
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('private log text', result.stdout)
        self.record.write_bytes(b'changed')
        result = self.cli()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)[0]['checks']['package'], 'digest-mismatch')

    def test_omitted_skipped_failed_and_stale_proofs(self):
        checks = self.item['checks']
        del checks['source']
        checks['package']['result'] = 'skipped'
        checks['install']['result'] = 'failed'
        checks['rollback']['revision'] = 'b' * 40
        self.save(self.item)
        self.assertEqual(inventory(self.path)[0]['checks'], {
            'source': 'missing', 'package': 'skipped', 'install': 'failed', 'rollback': 'wrong-revision'})

    def test_invalid_candidates(self):
        for items in ((), (self.item, self.item)):
            self.save(*items)
            with self.assertRaises(ValueError):
                inventory(self.path)
        self.item['checks']['source']['file'] = '../results.txt'
        self.save(self.item)
        self.assertEqual(self.cli().returncode, 2)

    def test_empty_or_absent_proof(self):
        self.save(self.item)
        self.record.write_bytes(b'')
        self.assertEqual(inventory(self.path)[0]['checks']['install'], 'missing-file')
        self.record.unlink()
        self.assertEqual(inventory(self.path)[0]['checks']['install'], 'missing-file')

    def test_share_formats_matrix_counts_and_privacy(self):
        self.item['notes'] = 'private candidate note'
        self.item['checks']['source']['notes'] = 'private check note'
        second = {'project': 'library', 'release': '1.0', 'platform': 'windows',
                  'revision': 'b' * 40, 'checks': {
                      'package': {'result': 'skipped', 'notes': 'private note'},
                      'install': {'result': 'unsupported'},
                      'rollback': {'result': 'failed', 'error': 'private error'},
                  }}
        self.save(self.item, second)
        result = self.cli('--summary-json')
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        self.assertEqual(report['version'], 1)
        self.assertEqual(report['counts'], {'incomplete': 1, 'skipped': 1, 'unsupported': 1, 'failed': 1})
        self.assertEqual(report['platforms'][1]['checks'], {
            'source': 'missing', 'package': 'skipped', 'install': 'unsupported', 'rollback': 'failed'})
        self.assertEqual(set(report['platforms'][0]), {'project', 'release', 'platform', 'revision', 'checks'})
        markdown = self.cli('--markdown')
        self.assertEqual(markdown.returncode, 1)
        self.assertIn('| `library` | `1.0` | `windows`', markdown.stdout)
        self.assertIn('| `missing` | `skipped` | `unsupported` | `failed` |', markdown.stdout)
        self.assertIn('- Incomplete: 1', markdown.stdout)
        for output in (result.stdout, markdown.stdout):
            for secret in ('private', str(self.root), self.record.name):
                self.assertNotIn(secret, output)

    def test_share_success_and_legacy_plain(self):
        self.save(self.item)
        for option in ('--summary-json', '--markdown'):
            self.assertEqual(self.cli(option).returncode, 0)
        plain = subprocess.run([sys.executable, Path(__file__).with_name('assurance.py'), self.path],
                               capture_output=True, text=True, check=False)
        self.assertEqual(plain.returncode, 0)
        self.assertIn('Recorded evidence is not a release approval.', plain.stdout)

    def test_duplicate_keys_and_malformed_inputs_are_sanitized(self):
        for text in ('{"version":1,"version":1,"candidates":[]}',
                     '{"version":1,"candidates":[{"project":"secret","project":"x"}]}',
                     '{"version":'):
            self.path.write_text(text, encoding='utf-8')
            for option in ('--summary-json', '--markdown'):
                result = self.cli(option)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, '')
                self.assertNotIn(str(self.path), result.stderr)
                self.assertNotIn('secret', result.stderr)
        self.path.unlink()
        result = self.cli('--summary-json')
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(str(self.path), result.stderr)

    def plan(self, *targets):
        path = self.root / 'plan.json'
        path.write_text(json.dumps({'version': 1, 'candidates': targets}), encoding='utf-8')
        return path

    def test_coverage_missing_project_and_submitted_empty_platform(self):
        target = dict(self.item, checks={})
        windows = dict(target, platform='windows')
        other = dict(target, project='another')
        plan = self.plan(other, windows, target)
        self.save(self.item, windows)
        result = self.cli('--plan', plan, '--summary-json')
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report['counts']['incomplete'], 8)
        self.assertEqual([r['submitted'] for r in report['platforms']], [False, True, True])
        self.assertEqual([(r['project'], r['expected'], r['submitted'], r['complete'])
                          for r in report['coverage']], [('another', 1, 0, 0), ('library', 2, 2, 1)])
        output = self.cli('--plan', plan, '--markdown').stdout
        self.assertIn('| `another` | `1.0` | 1 | 0 | 0 |', output)
        self.assertIn('| `no` | `missing` |', output)
        self.assertIn('| `yes` | `missing` |', output)
        plain = self.cli('--plan', plan, '--tern')
        self.assertEqual(plain.returncode, 1)
        self.assertIn('0/1 platforms submitted', plain.stdout)
        self.assertIn('linux @ aaaaaaaaaaaa (not submitted)', plain.stdout)
        for text in (result.stdout, output, plain.stdout):
            self.assertNotIn(str(self.root), text)
            self.assertNotIn('private', text)
            self.assertNotIn(self.record.name, text)

    def test_plan_without_inventories_does_not_pass_vacuously(self):
        plan = self.plan(dict(self.item, checks={}))
        result = subprocess.run([sys.executable, Path(__file__).with_name('assurance.py'),
                                 '--plan', plan, '--summary-json'], capture_output=True, text=True)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout)['counts']['incomplete'], 4)

    def test_each_submission_uses_its_own_directory(self):
        other = dict(self.item, project='second')
        plan = self.plan(dict(other, checks={}), dict(self.item, checks={}))
        self.save(self.item)
        team = self.root / 'team'
        team.mkdir()
        path = team / self.path.name
        path.write_text(json.dumps({'version': 1, 'candidates': [other]}), encoding='utf-8')
        missing = self.cli(path, '--plan', plan, '--summary-json')
        self.assertEqual(missing.returncode, 1)
        self.assertEqual(json.loads(missing.stdout)['platforms'][0]['checks']['source'], 'missing-file')
        (team / self.record.name).write_bytes(self.record.read_bytes())
        complete = self.cli(path, '--plan', plan, '--summary-json')
        self.assertEqual(complete.returncode, 0, complete.stderr)
        self.assertEqual([row['complete'] for row in json.loads(complete.stdout)['coverage']], [1, 1])

    def test_invalid_plan_or_conflicting_submission_emits_no_partial_report(self):
        target = dict(self.item, checks={})
        self.save(self.item)
        for targets, extra in [([target], [self.path]), ([self.item], []),
                               ([dict(target, revision='b' * 40)], []),
                               ([dict(target, project='secret')], []),
                               ([target, dict(target, platform='mac', revision='b' * 40)], [])]:
            plan = self.plan(*targets)
            result = self.cli(*extra, '--plan', plan, '--summary-json')
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, '')
            self.assertNotIn(str(self.root), result.stderr)
            self.assertNotIn('secret', result.stderr)

    def test_tern_redirect_falls_back_without_control_sequences(self):
        self.save(self.item)
        result = self.cli('--tern')
        self.assertEqual(result.returncode, 0)
        self.assertNotIn('\x1b', result.stdout)
        self.assertIn('Recorded evidence is not a release approval.', result.stdout)
        self.assertNotIn('private', result.stdout)
        self.path.unlink()
        error = self.cli('--tern')
        self.assertEqual(error.returncode, 2)
        self.assertNotIn(str(self.path), error.stderr)

    def artifact_plan(self):
        self.artifact = self.root / 'private-package.bin'
        self.artifact.write_bytes(b'private artifact bytes' * 4096)
        self.pin = hashlib.sha256(self.artifact.read_bytes()).hexdigest()
        self.target = dict(self.item, checks={}, artifact_sha256=self.pin)
        self.item['artifact'] = self.artifact.name
        for stage in ('package', 'install', 'rollback'):
            self.item['checks'][stage]['artifact_sha256'] = self.pin
        self.release_plan = self.root / 'pinned.json'
        self.write_v2(self.release_plan, self.target)
        self.write_v2(self.path, self.item)

    def write_v2(self, path, *items):
        path.write_text(json.dumps({'version': 2, 'candidates': items}), encoding='utf-8')

    def test_artifact_and_evidence_must_match_independent_plan(self):
        self.artifact_plan()
        result = self.cli('--plan', self.release_plan, '--summary-json')
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data['version'], 2)
        self.assertEqual(data['readiness']['blocked_releases'], 0)
        self.assertEqual(data['coverage'][0]['complete'], 1)
        self.assertEqual(data['platforms'][0]['artifact_sha256'], self.pin)
        self.artifact.write_bytes(b'other private bytes')
        for option in ('--summary-json', '--markdown', '--tern', '--json'):
            result = self.cli('--plan', self.release_plan, option)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn('digest-mismatch', result.stdout)
            self.assertNotIn('private', result.stdout)
            self.assertNotIn(str(self.root), result.stdout)
            self.assertNotIn(self.record.name, result.stdout)
            if option == '--summary-json':
                data = json.loads(result.stdout)
                self.assertEqual(data['coverage'][0]['complete'], 0)
                self.assertEqual(data['readiness']['blockers']['artifact'], 1)
                self.assertEqual(data['counts']['incomplete'], 0)
            if option == '--markdown':
                self.assertIn('1 of 1 releases blocked', result.stdout)

    def test_missing_unbound_and_stale_records_do_not_double_count_targets(self):
        self.artifact_plan()
        del self.item['checks']['install']['artifact_sha256']
        self.item['checks']['rollback']['artifact_sha256'] = '0' * 64
        self.item['checks']['package']['result'] = 'failed'
        self.write_v2(self.path, self.item)
        self.write_v2(self.release_plan, self.target, dict(self.target, platform='other'),
                      dict(self.target, project='absent'))
        result = self.cli('--plan', self.release_plan, '--summary-json')
        self.assertEqual(result.returncode, 1, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data['readiness'], {
            'releases': 2, 'blocked_releases': 2, 'blocked_platforms': 3,
            'blockers': {'artifact': 2, 'source': 2, 'package': 3, 'install': 3, 'rollback': 3}})
        self.assertEqual(data['platforms'][0]['checks'], {
            'source': 'recorded', 'package': 'failed', 'install': 'unbound', 'rollback': 'wrong-artifact'})
        self.assertEqual(data['platforms'][1]['artifact'], 'missing')

    def test_artifact_file_boundaries(self):
        self.artifact_plan()
        self.artifact.write_bytes(b'')
        for _ in range(2):
            result = self.cli('--plan', self.release_plan, '--json')
            self.assertEqual(result.returncode, 1)
            self.assertEqual(json.loads(result.stdout)[0]['artifact'], 'missing-file')
            self.artifact.unlink(missing_ok=True)
        del self.item['artifact']
        self.write_v2(self.path, self.item)
        result = self.cli('--plan', self.release_plan, '--json')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)[0]['artifact'], 'missing')

    def test_reject_mixed_versions_overrides_and_invalid_artifact_inputs(self):
        self.artifact_plan()
        self.assertEqual(self.cli('--summary-json').returncode, 2)
        self.save(self.item)
        self.assertEqual(self.cli('--plan', self.release_plan, '--summary-json').returncode, 2)
        for target, submission in [
            (self.target, dict(self.item, artifact='../private-package.bin')),
            (self.target, dict(self.item, artifact_sha256='0' * 64)),
            (dict(self.target, artifact_sha256='invalid'), self.item),
            (dict(self.target, artifact=self.artifact.name), self.item),
        ]:
            self.write_v2(self.release_plan, target)
            self.write_v2(self.path, submission)
            result = self.cli('--plan', self.release_plan, '--markdown')
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, '')
            self.assertNotIn('private', result.stderr)
            self.assertNotIn(str(self.root), result.stderr)

    def test_rebuild_is_a_separate_requirement_not_a_fifth_evidence_check(self):
        self.artifact_plan()
        plan = {'version': 2, 'require_rebuild': True, 'candidates': [self.target]}
        self.release_plan.write_text(json.dumps(plan), encoding='utf-8')
        options = ('--plan', self.release_plan)
        result = self.cli(*options, '--summary-json')
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        self.assertEqual(report['platforms'][0]['rebuild'], 'missing')
        self.assertEqual(report['readiness']['blockers']['rebuild'], 1)
        self.assertEqual(report['counts']['incomplete'], 0)
        self.assertEqual(report['plan_signature'], 'not-checked')
        self.item['rebuild'] = self.artifact.name
        self.write_v2(self.path, self.item)
        repeated = self.cli(*options, '--json')
        self.assertEqual(repeated.returncode, 1)
        self.assertEqual(json.loads(repeated.stdout)[0]['rebuild'], 'same-file')
        rebuild = self.root / 'private-rebuilt.bin'
        self.item['rebuild'] = rebuild.name
        self.write_v2(self.path, self.item)
        rebuild.write_bytes(self.artifact.read_bytes())
        complete = self.cli(*options, '--summary-json')
        self.assertEqual(complete.returncode, 0, complete.stderr)
        self.assertEqual(json.loads(complete.stdout)['coverage'][0]['complete'], 1)
        rebuild.write_bytes(b'private variant')
        for flag in ('--markdown', '--summary-json', '--tern', '--json'):
            result = self.cli(*options, flag)
            self.assertEqual(result.returncode, 1)
            self.assertIn('digest-mismatch', result.stdout)
            self.assertNotIn('private', result.stdout)

    def test_rebuild_policy_cannot_be_set_or_disabled_by_a_submission(self):
        self.artifact_plan()
        plan = {'version': 2, 'require_rebuild': True, 'candidates': [self.target]}
        self.release_plan.write_text(json.dumps(plan), encoding='utf-8')
        self.path.write_text(json.dumps({'version': 2, 'require_rebuild': False,
                                         'candidates': [self.item]}), encoding='utf-8')
        self.assertEqual(self.cli('--plan', self.release_plan, '--markdown').returncode, 2)
        self.write_v2(self.path, self.item)
        for value in ('true', 1, None):
            plan['require_rebuild'] = value
            self.release_plan.write_text(json.dumps(plan), encoding='utf-8')
            self.assertEqual(self.cli('--plan', self.release_plan, '--json').returncode, 2)

    @unittest.skipUnless(shutil.which('ssh-keygen'), 'OpenSSH ssh-keygen is required')
    def test_signed_rollback_evidence_and_enforced_policy(self):
        self.artifact_plan()
        previous = self.root / 'before.bin'
        restored = self.root / 'restored.bin'
        previous.write_bytes(b'previous release')
        restored.write_bytes(previous.read_bytes())
        prior = hashlib.sha256(previous.read_bytes()).hexdigest()
        rebuild = self.root / 'rebuilt.bin'
        rebuild.write_bytes(self.artifact.read_bytes())
        self.item['rebuild'] = rebuild.name
        check = self.item['checks']['rollback']
        check.update(previous_artifact_sha256=prior, before_file=previous.name, restored_file=restored.name)
        self.target['previous_artifact_sha256'] = prior
        plan = {'version': 2, 'require_rebuild': True, 'candidates': [self.target]}
        self.release_plan.write_text(json.dumps(plan), encoding='utf-8')
        self.write_v2(self.path, self.item)
        key = self.root / 'signing-key'
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', key],
                       check=True, capture_output=True)
        signers = self.root / 'signers'
        signers.write_text('release@example.org ' + key.with_suffix('.pub').read_text(), encoding='utf-8')
        subprocess.run(['ssh-keygen', '-Y', 'sign', '-f', key, '-n',
                        'bittersecurity-release-plan-v2', self.release_plan],
                       check=True, capture_output=True)
        digest = hashlib.sha256(self.release_plan.read_bytes()).hexdigest()
        options = ('--plan', self.release_plan, '--signature', str(self.release_plan) + '.sig',
                   '--allowed-signers', signers, '--signer', 'release@example.org',
                   '--enforce-policy', digest, '--summary-json')

        def report(expected_state, expected_status):
            result = self.cli(*options)
            self.assertEqual(result.returncode, 0 if expected_status == 'pass' else 1, result.stderr)
            data = json.loads(result.stdout)
            self.assertEqual(data['platforms'][0]['checks']['rollback'], expected_state)
            self.assertEqual(data['readiness']['blockers']['rollback'], int(expected_status != 'pass'))
            self.assertEqual(data['policy']['status'], expected_status)
            self.assertNotIn(str(self.root), result.stdout)
            self.assertNotIn('before.bin', result.stdout)
            return data

        data = report('recorded', 'pass')
        self.assertEqual(set(data['platforms'][0]),
                         {'project', 'release', 'platform', 'revision', 'checks',
                          'submitted', 'artifact', 'artifact_sha256', 'rebuild'})
        for field, bad, state in [
            ('previous_artifact_sha256', None, 'unbound'),
            ('previous_artifact_sha256', '0' * 64, 'wrong-previous-artifact'),
            ('artifact_sha256', '0' * 64, 'wrong-artifact'),
            ('revision', 'b' * 40, 'wrong-revision'),
            ('before_file', None, 'missing'),
            ('restored_file', None, 'missing'),
        ]:
            original = check.pop(field)
            if bad is not None:
                check[field] = bad
            self.write_v2(self.path, self.item)
            report(state, 'fail')
            check[field] = original
        self.write_v2(self.path, self.item)
        restored.write_bytes(b'changed')
        report('digest-mismatch', 'fail')
        restored.unlink()
        report('missing-file', 'fail')
        os.link(previous, restored)
        report('same-file', 'fail')
        restored.unlink()
        restored.write_bytes(b'previous release')
        previous.write_bytes(b'changed')
        report('digest-mismatch', 'fail')
        previous.unlink()
        report('missing-file', 'fail')

        # A submission cannot remove or replace the signed requirement.
        self.item['previous_artifact_sha256'] = prior
        self.write_v2(self.path, self.item)
        self.assertEqual(self.cli(*options).returncode, 2)
        del self.item['previous_artifact_sha256']
        self.item['require_rollback'] = False
        self.write_v2(self.path, self.item)
        self.assertEqual(self.cli(*options).returncode, 2)
        del self.item['require_rollback']
        self.write_v2(self.path, self.item)
        self.assertEqual(self.cli('--plan', self.release_plan, '--summary-json').returncode, 2)
        plan['candidates'][0].pop('previous_artifact_sha256')
        self.release_plan.write_text(json.dumps(plan), encoding='utf-8')
        self.assertEqual(self.cli(*options).returncode, 2)

    def test_rollback_plan_pin_validation(self):
        self.artifact_plan()
        with patch('attestations.verify_plan'):
            for value in (None, '', 'A' * 64, self.pin, 5):
                self.target['previous_artifact_sha256'] = value
                self.write_v2(self.release_plan, self.target)
                with self.assertRaises(ValueError):
                    inventory(self.release_plan, plan=True, attestation=('sig', 'signers', 'principal'))

    def test_unreadable_record_is_incomplete(self):
        self.save(self.item)
        with patch('reproducibility._open_regular', side_effect=PermissionError('private path')):
            self.assertEqual(inventory(self.path)[0]['checks']['source'], 'missing-file')

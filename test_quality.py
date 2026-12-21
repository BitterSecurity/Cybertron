import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from assurance import STAGES, summary
from benchmark import identity


class QualityTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        release = summary([dict(project='private-project', release='1.0', platform='linux',
                                revision='a'*40, artifact_sha256='b'*64, submitted=True,
                                artifact='recorded', rebuild='recorded', plan_signature='verified',
                                checks=dict.fromkeys(STAGES, 'recorded'))])
        release['policy'] = dict(id='signed-rebuild-v1', plan_sha256='c'*64, status='pass', reasons=[])
        self.reports = {
            'release': release,
            'sdk': dict(schema_version=1, drift=[], features={'default': []}, cases=[
                dict(id='default', status='pass', args=[]),
                dict(id='minimal', status='pass', args=['--no-default-features'])]),
            'docs': dict(schema_version=1, errors=0, status='pass'),
            'install': dict(schema_version=1, status='pass', checks=[
                dict(id=k, status='pass') for k in ('path-selection', 'running-binary', 'sqlite-memory')]),
            'benchmark': dict(schema_version=1, status='pass', tolerance=0.5, **identity(),
                              metrics=dict(median_wall_seconds=0.01, max_traced_peak_bytes=1024)),
        }

    def cli(self, fmt='--json'):
        args = [sys.executable, Path(__file__).with_name('quality.py'), fmt]
        for key, report in self.reports.items():
            path = self.root / f'{key}.json'
            path.write_text(report if isinstance(report, str) else json.dumps(report), encoding='utf-8')
            args.extend(['--' + key, path])
        return subprocess.run(args, capture_output=True, text=True)

    def test_all_pass_without_exposing_the_input_metadata(self):
        for fmt in ('--json', '--markdown'):
            result = self.cli(fmt)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('pass', result.stdout)
            self.assertNotIn('private-project', result.stdout)
            self.assertNotIn(str(self.root), result.stdout)
            self.assertNotIn('c'*64, result.stdout)

    def test_missing_and_uncompared_inputs_are_not_passes(self):
        del self.reports['docs']
        self.reports['sdk']['cases'][0]['status'] = 'untested'
        self.reports['benchmark']['status'] = 'measured'
        self.reports['install']['status'] = 'warn'
        self.reports['install']['checks'][0]['status'] = 'warn'
        result = self.cli()
        self.assertEqual(result.returncode, 1, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data['status'], 'incomplete')
        self.assertEqual({x['id']: x['status'] for x in data['checks']},
                         dict(release='pass', docs='missing', benchmark='untested', sdk='untested', install='warn'))

    def test_lost_coverage_takes_precedence_over_missing_reports(self):
        del self.reports['docs']
        self.reports['sdk']['comparison'] = {'lost_passing_coverage': [{'id': 'old'}]}
        result = self.cli()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout)['status'], 'fail')

    def test_invalid_report_rejected_without_partial_results(self):
        self.reports['release']['platforms'][0]['rebuild'] = 'digest-mismatch'
        self.assertEqual(self.cli().returncode, 2)
        del self.reports['release']
        for bad in ('{"errors":0,"errors":1}', {'status':'pass','schema_version':True,'errors':0},
                    {'status':'pass','schema_version':1,'errors':4}):
            self.reports['docs'] = bad
            result = self.cli()
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, '')
            self.assertNotIn(str(self.root), result.stderr)
        del self.reports['docs']
        self.reports['sdk']['cases'].pop()
        self.assertEqual(self.cli().returncode, 2)

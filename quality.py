"""Summarize local engineering reports. Never run producers or authorize a release."""

import argparse
import json
import math
from pathlib import Path
import re
import sys

from assurance import STAGES, _coverage, _policy, _readiness, unique_object
from benchmark import BENCHMARK, validate_baseline


def require(condition):
    if not condition:
        raise ValueError('invalid report')


def release(data):
    # Cross-check the reported policy against its platform rows. Only the original
    # assurance command has access to the signing policy and the actual files.
    rows = data['platforms']
    require(isinstance(rows, list) and rows and data['plan_signature'] == 'verified')
    identities = set()
    for row in rows:
        key = tuple(row[k] for k in ('project', 'release', 'platform'))
        require(all(isinstance(v, str) and v for v in key) and key not in identities)
        identities.add(key)
        require(type(row['submitted']) is bool and set(row['checks']) == set(STAGES))
        require(('rebuild' in row) == ('rebuild' in rows[0]))
        if not row['submitted']:
            require(row['artifact'] == 'missing' and all(v == 'missing' for v in row['checks'].values()))
    coverage = list(_coverage(rows))
    require(coverage == data['coverage'] and _readiness(rows, coverage) == data['readiness'])
    policy = data['policy']
    digest = policy['plan_sha256']
    require(re.fullmatch('[0-9a-f]{64}', digest) and _policy(data, digest) == policy)
    return policy['status'], f"Targets: {len(rows)}; blocked: {data['readiness']['blocked_platforms']}"


def sdk(data):
    features = data['features']
    cases = data['cases']
    require(isinstance(features, dict) and 'default' in features and isinstance(cases, list))
    require(isinstance(data['drift'], list))
    if data['drift']:
        return 'fail', 'Feature matrix drift'
    names = set(features) - {'default'}
    require(len(cases) == 1 + (1 << len(names)))
    ids, selections = set(), set()
    for case in cases:
        require(isinstance(case['id'], str) and case['id'] and case['id'] not in ids)
        ids.add(case['id'])
        args = case['args']
        if args == []:
            key = None
        elif args == ['--no-default-features']:
            key = frozenset()
        else:
            require(isinstance(args, list) and len(args) == 3 and args[:2] == ['--no-default-features', '--features'])
            require(isinstance(args[2], str))
            selected = args[2].split(',')
            key = frozenset(selected)
            require(len(selected) == len(key) and key <= names)
        require(key not in selections and case['status'] in ('pass', 'untested', 'fail'))
        selections.add(key)
    lost = data['comparison']['lost_passing_coverage'] if 'comparison' in data else []
    require(isinstance(lost, list))
    if lost:
        return 'fail', 'Lost passing coverage'
    passed = sum(c['status'] == 'pass' for c in cases)
    failed = sum(c['status'] == 'fail' for c in cases)
    status = 'fail' if failed else 'pass' if passed == len(cases) else 'untested'
    return status, f'{passed}/{len(cases)} configurations passed, {failed} failed'


def docs(data):
    errors = data['errors']
    require(type(errors) is int and errors >= 0 and data['status'] == ('fail' if errors else 'pass'))
    return data['status'], f'Consistency errors: {errors}'


def install(data):
    checks = data['checks']
    require(isinstance(checks, list) and checks)
    ids = {item['id'] for item in checks}
    require(len(ids) == len(checks))
    if data['status'] != 'fail':
        require({'running-binary', 'path-selection', 'sqlite-memory'} <= ids)
    levels = ('pass', 'warn', 'fail')
    worst = max(levels.index(item['status']) for item in checks)
    require(data['status'] == levels[worst])
    return data['status'], f'{len(checks)} local installation checks'


def benchmark(data):
    validate_baseline(data, {'benchmark': BENCHMARK})
    require(isinstance(data['workload'], dict) and isinstance(data['runtime'], dict))
    if data['status'] == 'measured':
        return 'untested', 'Measured without a baseline'
    tolerance = data['tolerance']
    require(type(tolerance) in (int, float) and math.isfinite(tolerance) and 0 <= tolerance <= 10)
    return data['status'], 'Compared with a baseline'


SOURCES = {
    'release': ('Signed release policy', release),
    'sdk': ('SDK feature matrix', sdk),
    'docs': ('Documentation', docs),
    'install': ('Installation', install),
    'benchmark': ('Resource benchmark', benchmark),
}


def read_check(key, path):
    if path is None:
        return 'missing', 'No report supplied'
    data = json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=unique_object)
    require(isinstance(data, dict))
    version = data['version' if key == 'release' else 'schema_version']
    require(type(version) is int and version == (2 if key == 'release' else 1))
    return SOURCES[key][1](data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key, (label, _) in SOURCES.items():
        parser.add_argument('--' + key, type=Path, metavar='FILE', help=label + ' JSON')
    output = parser.add_mutually_exclusive_group()
    output.add_argument('--markdown', action='store_true', help='Markdown table (default)')
    output.add_argument('--json', action='store_true', help='machine-readable summary')
    args = parser.parse_args()
    if not any(getattr(args, key) for key in SOURCES):
        parser.error('supply at least one report')
    checks = []
    for key in SOURCES:
        try:
            status, detail = read_check(key, getattr(args, key))
        except (ValueError, OSError, TypeError, KeyError, RecursionError, OverflowError):
            parser.error(f'invalid or unreadable {key} report')
        checks.append({'id': key, 'status': status, 'detail': detail})
    states = {item['status'] for item in checks}
    overall = 'fail' if 'fail' in states else 'pass' if states == {'pass'} else 'incomplete'
    if args.json:
        print(json.dumps({'schema_version': 1, 'status': overall, 'checks': checks}, indent=2))
    else:
        print(f'# Engineering checks: {overall}\n\nReported results only. Not a release approval.\n')
        print('| Check | Status | Result |\n| --- | --- | --- |')
        for item in checks:
            print(f"| {SOURCES[item['id']][0]} | {item['status']} | {item['detail']} |")
    return int(overall != 'pass')


if __name__ == '__main__':
    sys.exit(main())

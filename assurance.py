"""Read-only inventory of software release evidence. Never executes an artifact."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

from reproducibility import inspect_file, inspect_pair


STAGES = ('source', 'package', 'install', 'rollback')
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,127}')


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate object key')
        result[key] = value
    return result


def inventory(path, *, plan=False, pins=None, attestation=None, require_rebuild=False, plan_digest=None,
              rollback_pins=None):
    payload = path.read_bytes()
    if plan_digest is not None:
        if not plan or attestation is None or hashlib.sha256(payload).hexdigest() != plan_digest:
            raise ValueError('policy requires the expected signed release plan')
    if attestation is not None:
        from attestations import verify_plan
        # Parse exactly the signed bytes, never a second read of the plan.
        verify_plan(payload, *attestation)
    document = json.loads(payload.decode('utf-8'), object_pairs_hook=unique_object)
    del payload
    version = document.get('version') if isinstance(document, dict) else None
    if type(version) is not int or version not in (1, 2):
        raise ValueError('expected an inventory with version 1 or 2')
    if not plan and (version == 2) != (pins is not None):
        raise ValueError('version 2 requires a matching version 2 plan and inventories')
    if attestation is not None and not (plan and version == 2):
        raise ValueError('attestations require a version 2 release plan')
    if 'require_rebuild' in document:
        if not plan or version != 2 or type(document['require_rebuild']) is not bool:
            raise ValueError('require_rebuild must be a boolean on a version 2 plan')
        require_rebuild = document['require_rebuild']
    candidates = document.get('candidates')
    if not isinstance(candidates, list) or not candidates:
        raise ValueError('expected at least one candidate')
    seen = set()
    rows = []
    for index, item in enumerate(candidates, 1):
        if not isinstance(item, dict):
            raise ValueError(f'candidate {index}: expected an object')
        key = tuple(item.get(field) for field in ('project', 'release', 'platform'))
        if not all(isinstance(value, str) and NAME.fullmatch(value) for value in key):
            raise ValueError(f'candidate {index}: invalid project, release or platform')
        if key in seen:
            raise ValueError(f'candidate {index}: duplicate project, release and platform')
        seen.add(key)
        revision = item.get('revision')
        if not isinstance(revision, str) or not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', revision):
            raise ValueError(f'candidate {index}: full lowercase commit ID required')
        checks = item.get('checks', {})
        if not isinstance(checks, dict) or checks.keys() - set(STAGES):
            raise ValueError(f'candidate {index}: invalid checks')
        if plan and checks:
            raise ValueError('plans must not supply evidence')
        row = dict(project=key[0], release=key[1], platform=key[2], revision=revision)
        pin = None
        previous = None
        if 'previous_artifact_sha256' in item:
            if not plan or version != 2 or attestation is None:
                raise ValueError('previous artifact digest requires a verified version 2 plan')
            previous = item['previous_artifact_sha256']
        elif not plan and rollback_pins is not None:
            previous = rollback_pins.get(key)
        if 'require_rollback' in document or 'require_rollback' in item:
            raise ValueError('rollback verification is controlled by the plan target digest')
        if 'require_rebuild' in item or ('rebuild' in item and (plan or not require_rebuild)):
            raise ValueError('only a version 2 plan can require rebuilt artifacts')
        if version == 1 and ('artifact' in item or 'artifact_sha256' in item):
            raise ValueError('artifact verification requires a version 2 plan and inventories')
        if version == 2:
            if plan:
                pin = item.get('artifact_sha256')
                if not isinstance(pin, str) or not re.fullmatch('[0-9a-f]{64}', pin) or 'artifact' in item:
                    raise ValueError(f'candidate {index}: plan requires a lowercase artifact digest, not a file')
                if 'previous_artifact_sha256' in item and (not isinstance(previous, str)
                                                            or not re.fullmatch('[0-9a-f]{64}', previous)
                                                            or previous == pin):
                    raise ValueError(f'candidate {index}: previous artifact digest must be distinct and lowercase')
                row['plan_signature'] = 'verified' if attestation is not None else 'not-checked'
                row['artifact'] = 'missing'
                if require_rebuild:
                    row['rebuild'] = 'missing'
            else:
                if key not in pins or 'artifact_sha256' in item:
                    raise ValueError(f'candidate {index}: only the plan may specify the artifact digest and targets')
                pin = pins[key]
                if require_rebuild and 'artifact' in item and 'rebuild' in item:
                    row['artifact'], row['rebuild'] = inspect_pair(
                        _local_file(path.parent, item['artifact']), _local_file(path.parent, item['rebuild']), pin)
                else:
                    fields = ('artifact', 'rebuild') if require_rebuild else ('artifact',)
                    for field in fields:
                        row[field] = inspect_file(_local_file(path.parent, item[field]), pin) if field in item else 'missing'
            row['artifact_sha256'] = pin
        row['checks'] = {
            stage: inspect_check(path.parent, checks.get(stage), revision, None if stage == 'source' else pin)
            for stage in STAGES
        }
        if previous is not None:
            if plan:
                row['previous_artifact_sha256'] = previous
            elif row['checks']['rollback'] == 'recorded':
                row['checks']['rollback'] = inspect_rollback(path.parent, checks['rollback'], previous)
        rows.append(row)
    return rows


def inspect_check(root, check, revision, artifact_sha256=None):
    if check is None:
        return 'missing'
    if not isinstance(check, dict) or check.get('result') not in ('passed', 'failed', 'skipped', 'unsupported'):
        raise ValueError('expected passed, failed, skipped or unsupported result')
    if check['result'] != 'passed':
        return check['result']
    if check.get('revision') != revision:
        return 'wrong-revision'
    if artifact_sha256 is not None and check.get('artifact_sha256') != artifact_sha256:
        return 'wrong-artifact' if 'artifact_sha256' in check else 'unbound'
    return inspect_file(_local_file(root, check.get('file')), check.get('sha256'))


def inspect_rollback(root, check, previous):
    if check.get('previous_artifact_sha256') != previous:
        return 'wrong-previous-artifact' if 'previous_artifact_sha256' in check else 'unbound'
    if 'before_file' not in check or 'restored_file' not in check:
        return 'missing'
    before, restored = inspect_pair(_local_file(root, check['before_file']),
                                    _local_file(root, check['restored_file']), previous)
    return before if before != 'recorded' else restored


def _local_file(root, name):
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise ValueError('expected a plain filename beside the inventory')
    return root / name


def _target(row):
    return row['project'], row['release'], row['platform']


def _planned_rows(plan, paths, attestation=None, plan_digest=None):
    # Keep the plan's order and empty checks for every absent submission.
    targets = inventory(plan, plan=True, attestation=attestation, plan_digest=plan_digest)
    require_rebuild = 'rebuild' in targets[0]
    expected = {_target(row): row for row in targets}
    revisions = {}
    for (project, release, _), row in expected.items():
        if revisions.setdefault((project, release), row['revision']) != row['revision']:
            raise ValueError('a planned release must name one revision across platforms')
        row['submitted'] = False
    pins = {key: row['artifact_sha256'] for key, row in expected.items() if 'artifact_sha256' in row} or None
    rollback_pins = {key: row['previous_artifact_sha256'] for key, row in expected.items()
                     if 'previous_artifact_sha256' in row}
    for path in paths:
        for actual in inventory(path, pins=pins, require_rebuild=require_rebuild, rollback_pins=rollback_pins):
            target = expected.get(_target(actual))
            if target is None:
                raise ValueError('unplanned candidate')
            if target['submitted']:
                raise ValueError('duplicate submission across inventories')
            if target['revision'] != actual['revision']:
                raise ValueError('submission does not match planned revision')
            target.update(actual, submitted=True)
    return targets


def _releases(platforms):
    groups = {}
    for row in platforms:
        key = row['project'], row['release'], row['revision']
        groups.setdefault(key, []).append(row)
    return groups


def _complete(row):
    return (row.get('artifact', 'recorded') == 'recorded'
            and row.get('rebuild', 'recorded') == 'recorded'
            and all(s == 'recorded' for s in row['checks'].values()))


def _coverage(platforms):
    for (project, release, revision), rows in _releases(platforms).items():
        yield dict(project=project, release=release, revision=revision,
                   expected=len(rows), submitted=sum(row['submitted'] for row in rows),
                   complete=sum(map(_complete, rows)))


def summary(rows):
    counts = dict(incomplete=0, skipped=0, unsupported=0, failed=0)
    platforms = []
    for row in rows:
        checks = {stage: row['checks'][stage] for stage in STAGES}
        for state in checks.values():
            if state in ('skipped', 'unsupported', 'failed'):
                counts[state] += 1
            elif state != 'recorded':
                counts['incomplete'] += 1
        platforms.append({
            'project': row['project'], 'release': row['release'],
            'platform': row['platform'], 'revision': row['revision'], 'checks': checks,
        })
        if 'submitted' in row:
            platforms[-1]['submitted'] = row['submitted']
        if 'artifact' in row:
            platforms[-1].update(artifact=row['artifact'], artifact_sha256=row['artifact_sha256'])
            if 'rebuild' in row:
                platforms[-1]['rebuild'] = row['rebuild']
    report = {'version': 1, 'counts': counts, 'platforms': platforms}
    if platforms and 'submitted' in platforms[0]:
        report['coverage'] = list(_coverage(platforms))
        if 'artifact' in platforms[0]:
            report['version'] = 2
            report['plan_signature'] = rows[0]['plan_signature']
            report['readiness'] = _readiness(platforms, report['coverage'])
    return report


def _readiness(platforms, coverage):
    outputs = ('artifact', 'rebuild') if 'rebuild' in platforms[0] else ('artifact',)
    blockers = {stage: 0 for stage in (*outputs, *STAGES)}
    for row in platforms:
        for field in outputs:
            blockers[field] += row[field] != 'recorded'
        for stage, state in row['checks'].items():
            blockers[stage] += state != 'recorded'
    return {
        'releases': len(coverage),
        'blocked_releases': sum(item['expected'] != item['complete'] for item in coverage),
        'blocked_platforms': sum(item['expected'] - item['complete'] for item in coverage),
        'blockers': blockers,
    }


def _policy(report, digest):
    # The CLI verifies the expected digest and signature before processing any submissions.
    reasons = []
    if report.get('plan_signature') != 'verified':
        reasons.append('signature-required')
    if 'rebuild' not in report['readiness']['blockers']:
        reasons.append('rebuild-required')
    if report['readiness']['blocked_platforms']:
        reasons.append('incomplete-evidence')
    return {'id': 'signed-rebuild-v1', 'plan_sha256': digest,
            'status': 'fail' if reasons else 'pass', 'reasons': reasons}


def _policy_text(policy):
    reasons = ', '.join(policy['reasons'])
    return f"Signed rebuild policy: {policy['status']}" + (f' ({reasons})' if reasons else '')


def _signature_text(state):
    return 'Release plan signature: ' + ('verified.' if state == 'verified' else 'not checked.')


def _readiness_text(status):
    return (f"{status['blocked_releases']} of {status['releases']} releases blocked by evidence gaps "
            f"across {status['blocked_platforms']} platform targets.")


def _blocker_text(status):
    return 'Gaps by stage: ' + ', '.join(f'{k} {v}' for k, v in status['blockers'].items())


def markdown(report):
    lines = [
        '# Release evidence summary',
        '',
        'Recorded evidence is not a release approval.',
        '',
    ]
    columns = ['Project', 'Release', 'Platform', 'Revision']
    if 'policy' in report:
        lines.extend([_policy_text(report['policy']), '', f"Plan SHA-256: `{report['policy']['plan_sha256']}`", ''])
    if 'readiness' in report:
        status = report['readiness']
        lines.extend(['## Release readiness', '', _signature_text(report['plan_signature']), '',
                      _readiness_text(status), '', _blocker_text(status), ''])
    if 'coverage' in report:
        lines.extend(['## Planned coverage', '',
                      '| Project | Release | Expected | Submitted | All checks recorded |',
                      '| --- | --- | ---: | ---: | ---: |'])
        for item in report['coverage']:
            lines.append(f"| `{item['project']}` | `{item['release']}` | {item['expected']} | "
                         f"{item['submitted']} | {item['complete']} |")
        lines.extend(['', '## Platform records', ''])
        columns.append('Submitted')
    if 'readiness' in report:
        columns.extend(['Planned SHA-256', 'Artifact'])
        if 'rebuild' in report['readiness']['blockers']:
            columns.append('Rebuild')
    columns.extend(stage.capitalize() for stage in STAGES)
    lines.extend(['| ' + ' | '.join(columns) + ' |', '|' + ' --- |' * len(columns)])
    for row in report['platforms']:
        values = [row['project'], row['release'], row['platform'], row['revision']]
        if 'submitted' in row:
            values.append('yes' if row['submitted'] else 'no')
        if 'artifact' in row:
            values.extend([row['artifact_sha256'], row['artifact']])
            if 'rebuild' in row:
                values.append(row['rebuild'])
        values.extend(row['checks'][stage] for stage in STAGES)
        lines.append('| ' + ' | '.join(f'`{value}`' for value in values) + ' |')
    lines.extend(['', '## Check counts', ''])
    lines.extend(f'- {name.capitalize()}: {count}' for name, count in report['counts'].items())
    return '\n'.join(lines)


def _tern_view(ui, report, narrow):
    tones = {'recorded': 'success', 'failed': 'error', 'unsupported': 'muted', 'skipped': 'muted'}
    stats = [{'label': name.capitalize(), 'value': str(count),
              'tone': 'neutral' if not count else tones.get(name, 'warning')}
             for name, count in report['counts'].items()]
    sections = [ui.text([ui.span('Release evidence', 'title')]),
                ui.text('Recorded evidence is not a release approval.', tone='muted'),
                ui.stats(stats)]
    if 'policy' in report:
        sections.append(ui.text(_policy_text(report['policy'])))
    columns = [{'id': 'platform', 'head': 'Platform', 'grow': 1}]
    stages = STAGES
    if 'readiness' in report:
        status = report['readiness']
        sections.extend([ui.text(_signature_text(report['plan_signature'])),
                         ui.text(_readiness_text(status)), ui.text(_blocker_text(status))])
        stages = tuple(status['blockers'])
    columns.extend({'id': stage, 'head': stage.capitalize()} for stage in stages)
    coverage = {(item['project'], item['release']): item for item in report.get('coverage', [])}
    for (project, release, revision), rows in _releases(report['platforms']).items():
        body = [ui.text(revision, tone='muted', wrap='char')]
        if coverage:
            body.append(ui.text(_coverage_text(coverage[project, release])))
        table = []
        for index, row in enumerate(rows):
            label = row['platform'] if row.get('submitted', True) else row['platform'] + ' (not submitted)'
            states = ((stage, row['checks'][stage] if stage in STAGES else row[stage]) for stage in stages)
            if narrow:
                body.extend([ui.text(label, wrap='char'),
                             ui.kv([(stage.capitalize(), state) for stage, state in states])])
            else:
                cells = {'platform': label}
                for stage, state in states:
                    cells[stage] = {'text': state, 'tone': tones.get(state, 'warning')}
                table.append({'id': str(index), 'cells': cells})
        if table:
            body.append(ui.table(columns, table))
        sections.append(ui.card(*body, head=f'{project} / {release}'))
    return ui.col(*sections, gap='md')


def _show_tern(rows, report):
    if sys.version_info < (3, 11) or not sys.stdout.isatty() or not sys.stdin.isatty():
        return False
    try:
        import tern_sdk
        from tern_sdk import ui
    except ModuleNotFoundError as error:
        if error.name != 'tern_sdk':
            raise
        return False
    session = tern_sdk.connect(app='assurance', paste=False, kitty=False)
    if session is None:
        return False
    with session:
        min_cols = 100 + 22 * sum(field in rows[0] for field in ('artifact', 'rebuild'))
        narrow = (session.caps.cols or 80) < min_cols
        required = {'col', 'text', 'stats', 'card', 'kv' if narrow else 'table'}
        if not required.issubset(session.caps.kinds):
            return False
        tern_sdk.show(_tern_view(ui, report, narrow), session=session, font='sans')
    return True


def _coverage_text(item):
    return (f"{item['submitted']}/{item['expected']} platforms submitted, "
            f"{item['complete']} with all checks recorded")


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog=('For verified v2 plans, a target may pin previous_artifact_sha256 distinct from '
                'artifact_sha256. Its passed rollback check binds both digests and names before_file '
                'and restored_file beside the inventory; both must be distinct files matching the '
                'previous digest. This verifies evidence only, not a live restore.'))
    parser.add_argument('inventory', type=Path, nargs='*', help='local inventory (one without --plan)')
    parser.add_argument('--plan', type=Path, help='expected targets (v1) or artifact-pinned targets (v2)')
    parser.add_argument('--signature', type=Path, help='detached SSH signature over the version 2 plan')
    parser.add_argument('--allowed-signers', type=Path, help='independently trusted OpenSSH allowed signers')
    parser.add_argument('--signer', help='required release plan signer principal')
    parser.add_argument('--enforce-policy', metavar='SHA256',
                        help='require the externally pinned signed plan, rebuilds and complete evidence')
    output = parser.add_mutually_exclusive_group()
    output.add_argument('--json', action='store_true', help='emit metadata and check states, never file contents')
    output.add_argument('--summary-json', action='store_true', help='emit a versioned shareable JSON summary')
    output.add_argument('--markdown', action='store_true', help='emit a shareable Markdown summary')
    output.add_argument('--tern', action='store_true', help='native Tern view, plain text when unavailable')
    args = parser.parse_args()
    if args.plan is None and len(args.inventory) != 1:
        parser.error('provide one inventory or use --plan with zero or more inventories')
    attestation = (args.signature, args.allowed_signers, args.signer)
    if all(value is None for value in attestation):
        attestation = None
    elif args.plan is None or not all(attestation):
        parser.error('--plan, --signature, --allowed-signers and --signer are required together for verification')
    else:
        attestation = (args.signature.absolute(), args.allowed_signers.absolute(), args.signer)
    if args.enforce_policy is not None:
        if attestation is None or not re.fullmatch('[0-9a-f]{64}', args.enforce_policy):
            parser.error('--enforce-policy requires a lowercase plan SHA-256 and all signature options')
        if args.json:
            parser.error('use --summary-json for a machine-readable policy result')
    try:
        rows = (_planned_rows(args.plan, args.inventory, attestation, args.enforce_policy) if args.plan is not None
                else inventory(args.inventory[0]))
    except (ValueError, OSError) as error:
        shared = args.summary_json or args.markdown or args.tern
        parser.error('unable to read or validate inventory or plan' if shared else str(error))
    if args.json:
        print(json.dumps(rows, indent=2))
        return int(not all(map(_complete, rows)))
    report = summary(rows)
    if args.enforce_policy is not None:
        report['policy'] = _policy(report, args.enforce_policy)
    if args.summary_json:
        print(json.dumps(report, indent=2))
    elif args.markdown:
        print(markdown(report))
    elif not args.tern or not _show_tern(rows, report):
        if 'policy' in report:
            print(_policy_text(report['policy']))
        if args.plan:
            if 'readiness' in report:
                status = report['readiness']
                print(_signature_text(report['plan_signature']))
                print(_readiness_text(status))
                print(_blocker_text(status))
            for item in report['coverage']:
                print(f"{item['project']} {item['release']}: {_coverage_text(item)}")
        for row in rows:
            missing = '' if row.get('submitted', True) else ' (not submitted)'
            print(f"{row['project']} {row['release']} / {row['platform']} @ {row['revision'][:12]}{missing}")
            if 'artifact' in row:
                print(f"  artifact   {row['artifact']} (planned SHA-256: {row['artifact_sha256']})")
                if 'rebuild' in row:
                    print(f"  rebuild    {row['rebuild']}")
            for stage, state in row['checks'].items():
                print(f'  {stage:10} {state}')
        print('Recorded evidence is not a release approval.')
    if 'policy' in report:
        return int(report['policy']['status'] != 'pass')
    return int(not all(map(_complete, rows)))


if __name__ == '__main__':
    sys.exit(main())

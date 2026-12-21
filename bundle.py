#!/usr/bin/env python3
"""Create, sign, and verify local SBOM and release evidence manifests.

This does not execute or extract artifacts, evaluate their contents, establish
provenance, or authorize a release. Trust is supplied separately at verification.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from attestations import BUNDLE_NAMESPACE, _regular_file, verify_bundle

SCHEMA = 'bittersecurity-evidence-bundle-v1'
LIMITATIONS = ['content-not-evaluated', 'provenance-not-established', 'release-not-authorized']
_COMPONENT = re.compile(r'[A-Za-z0-9_][A-Za-z0-9._-]*\Z')
_HEX = re.compile(r'[0-9a-f]{64}\Z')
_RESERVED = re.compile(r'(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?\Z', re.I)
_MAX_MANIFEST = 8 * 1024 * 1024


def absolute(value):
    if not isinstance(value, str) or not value.startswith('/') or value.startswith('//'):
        raise ValueError('file paths must be absolute')
    if any(p in ('', '.', '..') for p in value.split('/')[1:]):
        raise ValueError('ambiguous file path')
    return Path(value)


def relative(value):
    if not isinstance(value, str) or not value or '\\' in value:
        raise ValueError('invalid bundle path')
    parts = value.split('/')
    if any(not _COMPONENT.fullmatch(p) or p.endswith('.') or _RESERVED.fullmatch(p)
           for p in parts):
        raise ValueError('invalid bundle path')
    return value


def digest(path):
    h = hashlib.sha256()
    size = 0
    with _regular_file(path) as source:
        while chunk := source.read(1024 * 1024):
            size += len(chunk)
            h.update(chunk)
    return size, h.hexdigest()


def encode(manifest):
    return (json.dumps(manifest, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n').encode('ascii')


def validate(manifest):
    if not isinstance(manifest, dict) or set(manifest) != {'schema', 'files'} or manifest['schema'] != SCHEMA:
        raise ValueError('invalid manifest')
    files = manifest['files']
    if not isinstance(files, list) or not files:
        raise ValueError('manifest must contain files')
    seen = set()
    components = {}
    previous = None
    for item in files:
        if not isinstance(item, dict) or set(item) != {'path', 'kind', 'size', 'sha256'}:
            raise ValueError('invalid manifest entry')
        path = relative(item['path'])
        if (path.casefold() in seen or (previous is not None and path <= previous) or
                item['kind'] not in ('sbom', 'evidence') or type(item['size']) is not int or
                item['size'] < 0 or not isinstance(item['sha256'], str) or
                not _HEX.fullmatch(item['sha256'])):
            raise ValueError('invalid or ambiguous manifest entry')
        seen.add(path.casefold())
        parts = path.split('/')
        for index in range(1, len(parts) + 1):
            prefix = '/'.join(parts[:index])
            folded = prefix.casefold()
            if folded in components and components[folded] != prefix:
                raise ValueError('invalid or ambiguous manifest entry')
            components[folded] = prefix
        previous = path
    return manifest


def read_manifest(path):
    with _regular_file(path) as source:
        payload = source.read(_MAX_MANIFEST + 1)
    if len(payload) > _MAX_MANIFEST:
        raise ValueError('manifest too large')
    try:
        manifest = json.loads(payload)
        validate(manifest)
        if encode(manifest) != payload:
            raise ValueError('manifest must use canonical encoding')
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise ValueError('invalid manifest') from None
    return payload, manifest


def check_content(root, manifest):
    for item in manifest['files']:
        size, checksum = digest(root / item['path'])
        if size != item['size'] or checksum != item['sha256']:
            raise ValueError('bundle content does not match manifest')


def write_new(path, data):
    # Open each parent relative to an already-open directory, never following links.
    directory = None
    fd = None
    try:
        directory = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = child
        fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=directory)
        with os.fdopen(fd, 'wb') as target:
            fd = None
            target.write(data)
    except (OSError, NotImplementedError):
        raise ValueError('cannot create output file') from None
    finally:
        if fd is not None:
            os.close(fd)
        if directory is not None:
            os.close(directory)


def create(root, sboms, evidence):
    entries = []
    for kind, paths in (('sbom', sboms), ('evidence', evidence)):
        for path in paths:
            relative(path)
            size, checksum = digest(root / path)
            entries.append({'path': path, 'kind': kind, 'size': size, 'sha256': checksum})
    manifest = {'schema': SCHEMA, 'files': sorted(entries, key=lambda item: item['path'])}
    validate(manifest)
    payload = encode(manifest)
    if len(payload) > _MAX_MANIFEST:
        raise ValueError('manifest too large')
    return payload, manifest


def sign(payload, key):
    # ssh-keygen reads the supplied key itself; this process never reads key bytes.
    # Passing the opened descriptor avoids a symlink/replacement race at the key path.
    if not os.path.isdir('/proc/self/fd'):
        raise ValueError('secure key access unavailable')
    env = os.environ.copy()
    env.pop('SSH_AUTH_SOCK', None)
    env['SSH_ASKPASS_REQUIRE'] = 'never'
    try:
        with _regular_file(key) as source:
            result = subprocess.run(
                ['ssh-keygen', '-Y', 'sign', '-n', BUNDLE_NAMESPACE,
                 '-f', '/proc/self/fd/%d' % source.fileno()],
                input=payload, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                pass_fds=(source.fileno(),), env=env, timeout=10,
                start_new_session=True, check=False)
    except subprocess.TimeoutExpired:
        raise ValueError('signing timed out') from None
    except (OSError, subprocess.SubprocessError):
        raise ValueError('signer unavailable') from None
    if result.returncode != 0 or not result.stdout:
        raise ValueError('signing failed; an unencrypted explicit key is required')
    return result.stdout


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    creation = commands.add_parser('create', help='create a manifest without signing')
    creation.add_argument('--root', required=True)
    creation.add_argument('--sbom', action='append', default=[], metavar='RELATIVE_PATH')
    creation.add_argument('--evidence', action='append', default=[], metavar='RELATIVE_PATH')
    creation.add_argument('--manifest', required=True)
    signing = commands.add_parser('sign', help='validate contents and sign a manifest')
    signing.add_argument('--root', required=True)
    signing.add_argument('--manifest', required=True)
    signing.add_argument('--key', required=True)
    signing.add_argument('--signature', required=True)
    verification = commands.add_parser('verify', help='verify signature and bundle contents')
    verification.add_argument('--root', required=True)
    verification.add_argument('--manifest', required=True)
    verification.add_argument('--signature', required=True)
    verification.add_argument('--allowed-signers', required=True)
    verification.add_argument('--principal', required=True)
    args = parser.parse_args(argv)
    try:
        root = absolute(args.root)
        manifest_path = absolute(args.manifest)
        if args.command == 'create':
            payload, manifest = create(root, args.sbom, args.evidence)
            write_new(manifest_path, payload)
        else:
            payload, manifest = read_manifest(manifest_path)
            if args.command == 'verify':
                verify_bundle(payload, absolute(args.signature), absolute(args.allowed_signers), args.principal)
            check_content(root, manifest)
            if args.command == 'sign':
                signature_path = absolute(args.signature)
                signature = sign(payload, absolute(args.key))
                write_new(signature_path, signature)
        print(json.dumps({'schema': SCHEMA, 'operation': args.command, 'status': 'ok',
                          'files': len(manifest['files']), 'limitations': LIMITATIONS}, sort_keys=True))
        return 0
    except (ValueError, OSError) as error:
        # Do not expose filesystem paths, key material, or subprocess diagnostics.
        print(json.dumps({'schema': SCHEMA, 'operation': args.command, 'status': 'error',
                          'error': str(error) if isinstance(error, ValueError) else 'file access failed',
                          'limitations': LIMITATIONS}, sort_keys=True))
        return 1


if __name__ == '__main__':
    sys.exit(main())

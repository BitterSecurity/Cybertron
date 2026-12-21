"""Verify detached OpenSSH signatures over the exact supplied release-plan bytes.

The caller must separately validate that those same bytes form a v2 release plan.
Trust comes solely from the independently supplied allowed-signers file.
"""

from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile


NAMESPACE = 'bittersecurity-release-plan-v2'
BUNDLE_NAMESPACE = 'bittersecurity-evidence-bundle-v1'
_TIMEOUT_SECONDS = 10


@contextmanager
def _regular_file(path):
    # Walk from the root without following symlinks, including in parent directories.
    if (not isinstance(path, Path) or not path.is_absolute() or
            str(path).startswith('//') or '..' in path.parts or len(path.parts) < 2):
        raise ValueError('invalid attestation file path')
    if not all(hasattr(os, flag) for flag in ('O_NOFOLLOW', 'O_DIRECTORY', 'O_NONBLOCK')):
        raise ValueError('secure attestation file access unavailable')
    directory = None
    file_fd = None
    try:
        directory = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        for part in path.parts[1:-1]:
            next_directory = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                     dir_fd=directory)
            os.close(directory)
            directory = next_directory
        file_fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                          dir_fd=directory)
        if not stat.S_ISREG(os.fstat(file_fd).st_mode):
            raise ValueError('invalid attestation file')
        source = os.fdopen(file_fd, 'rb')
        file_fd = None
    except (OSError, NotImplementedError):
        raise ValueError('invalid or unavailable attestation file') from None
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if directory is not None:
            os.close(directory)
    with source:
        yield source


def verify_plan(payload: bytes, signature: Path, allowed_signers: Path, identity: str) -> None:
    """Raise ValueError unless a trusted signer signed exactly payload in our namespace.

    Both file paths must be absolute, with no parent traversal or symlink components.
    The identity must name a single literal OpenSSH principal, not a pattern or list.
    """
    _verify(payload, signature, allowed_signers, identity, NAMESPACE)


def verify_bundle(payload: bytes, signature: Path, allowed_signers: Path, identity: str) -> None:
    """Verify exact manifest bytes in the separate evidence-bundle namespace."""
    _verify(payload, signature, allowed_signers, identity, BUNDLE_NAMESPACE)


def _verify(payload, signature, allowed_signers, identity, namespace):
    if not isinstance(payload, bytes):
        raise ValueError('invalid plan payload')
    if (not isinstance(identity, str) or not identity or identity.startswith('-') or
            any(c.isspace() or not c.isprintable() or c in '*?!,\\' for c in identity)):
        raise ValueError('invalid signer identity')
    try:
        with _regular_file(signature) as sig, _regular_file(allowed_signers) as signers:
            # Private snapshots preserve the exact files opened above across verification.
            with tempfile.TemporaryDirectory(prefix='plan-attestation-') as directory:
                sig_copy = os.path.join(directory, 'signature')
                signers_copy = os.path.join(directory, 'allowed_signers')
                with open(sig_copy, 'wb') as target:
                    shutil.copyfileobj(sig, target)
                with open(signers_copy, 'wb') as target:
                    shutil.copyfileobj(signers, target)
                env = os.environ.copy()
                env.pop('SSH_AUTH_SOCK', None)
                result = subprocess.run(
                    ['ssh-keygen', '-Y', 'verify', '-n', namespace, '-f', signers_copy,
                     '-I', identity, '-s', sig_copy],
                    input=payload, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=_TIMEOUT_SECONDS, check=False, env=env,
                )
    except subprocess.TimeoutExpired:
        raise ValueError('attestation verification timed out') from None
    except (OSError, subprocess.SubprocessError):
        raise ValueError('attestation verifier unavailable') from None
    if result.returncode != 0:
        raise ValueError('invalid or unauthorized plan signature')

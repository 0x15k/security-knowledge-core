"""Shared local POSIX snapshot publication primitives."""
from contextlib import contextmanager
import os
import tempfile
from pathlib import Path


@contextmanager
def _publication_lock(output: Path):
    """Serialize cooperating writers on local POSIX filesystems."""
    import fcntl

    output.parent.mkdir(parents=True, exist_ok=True)
    lock_path = output.with_suffix(output.suffix + ".lock")
    with lock_path.open("a+b") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _atomic_write(payload: bytes, destination: Path) -> None:
    staged = None
    try:
        with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as handle:
            staged = Path(handle.name)
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(staged, destination)
    finally:
        if staged is not None:
            staged.unlink(missing_ok=True)


def publish_locked(payload: bytes, output: Path, read_valid) -> bool:
    previous = output.with_suffix(output.suffix + ".previous")
    try:
        current = read_valid(output)
    except (FileNotFoundError, ValueError, TypeError, RecursionError):
        # Never replace a valid rollback copy with corrupt active bytes.
        current = None
    if current == payload:
        return False
    if current is not None:
        _atomic_write(current, previous)
    _atomic_write(payload, output)
    return True



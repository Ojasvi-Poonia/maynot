"""OS-independent path helpers for evaluating POSIX-style permission rules."""

from __future__ import annotations

import os
import posixpath
import re
from pathlib import Path

_WINDOWS_ABS_RE = re.compile(r"^[A-Za-z]:/")


def _is_absolute_posix(path: str) -> bool:
    return path.startswith("/") or bool(_WINDOWS_ABS_RE.match(path))


def absolute_target_path(target: str, repo: Path) -> str:
    """Return *target* as a normalized path string with forward slashes.

    POSIX-absolute targets (e.g. ``/etc/passwd``) stay absolute on every OS so
    Windows never treats them as paths inside the repository.
    """
    normalized = os.path.expanduser(target).replace("\\", "/")
    if _is_absolute_posix(normalized):
        return posixpath.normpath(normalized)
    return posixpath.normpath(posixpath.join(repo.resolve().as_posix(), normalized))

"""Durable file replacement, shared by the stores: a file is written under a name nobody can guess, synced, then
renamed over the old one, and the folder synced, so that a crash leaves the old file or the new one, never a
truncated one. Internal to `lantern`."""

from __future__ import annotations

import contextlib
import os
import secrets
import tempfile
from pathlib import Path
from typing import BinaryIO


def sync_folder(folder: Path) -> None:
    """Syncs a folder's entries (a rename's durability). Where folders cannot be opened (Windows), nothing."""
    with contextlib.suppress(OSError):
        fd = os.open(folder, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _unguessable(prefix: str, suffix: str = "") -> str:
    return f"{prefix}{secrets.token_hex(8)}{suffix}"


def create_file(folder: Path, prefix: str, suffix: str, *, private: bool) -> tuple[BinaryIO, str]:
    """A new, empty file of `folder` and its path. Private (the default of the stores): made by `mkstemp`, which
    is exclusive, never follows a link and leaves the file to its owner alone. Not private (a tree meant to be
    served): made exclusively by name (`open(..., "xb")`, which never follows a link either) with the mode the
    process' umask gives a new file, so that the system's settings decide who reads it, not this library."""
    if private:
        fd, tmp = tempfile.mkstemp(prefix=prefix, suffix=suffix, dir=folder)
        return os.fdopen(fd, "wb"), tmp
    while True:
        tmp = str(folder / _unguessable(prefix, suffix))
        try:
            return Path(tmp).open("xb"), tmp
        except FileExistsError:
            continue


def new_folder(parent: Path, prefix: str) -> Path:
    """A new, empty folder of `parent` under a name nobody can guess, with the mode the process' umask gives a
    new folder (what a served tree needs: its readers are not its owner)."""
    while True:
        folder = parent / _unguessable(prefix)
        try:
            folder.mkdir()
        except FileExistsError:
            continue
        return folder


def replace_file(target: Path, data: bytes, *, private: bool = True) -> None:
    """`data` becomes the content of `target`: written to a new file of the same folder (exclusive, never
    following a link; readable by its owner alone if `private`, else with the mode the umask gives a new file),
    synced, renamed over `target`, the folder synced."""
    target.parent.mkdir(parents=True, exist_ok=True)
    out, tmp = create_file(target.parent, f".{target.name}.", ".tmp", private=private)
    try:
        with out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, target)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    sync_folder(target.parent)


_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_BINARY = getattr(os, "O_BINARY", 0)


def open_part(part: Path, *, resume: bool, mode: int = 0o600) -> BinaryIO:
    """The part file of a download, open for writing, made readable by its owner alone. `resume` appends to what
    is there (a link, or anything but a regular file, at its name is refused: a planted link would redirect the
    write); otherwise what is there is removed (a link goes, not its target) and the name is made new."""
    if resume:
        if part.is_symlink() or (part.exists() and not part.is_file()):
            raise OSError(f"{part} is a link or not a regular file: it is not written through")
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | _NOFOLLOW | _BINARY
        return os.fdopen(os.open(part, flags, mode), "ab")
    part.unlink(missing_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _BINARY
    return os.fdopen(os.open(part, flags, mode), "wb")


def commit_part(part: Path, target: Path | str) -> None:
    """The part becomes `target`: synced first, so that a file the reader finds is the whole file after a power
    cut too, then renamed, the folder synced."""
    fd = os.open(part, os.O_WRONLY | _NOFOLLOW | _BINARY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(part, target)
    sync_folder(Path(target).parent)

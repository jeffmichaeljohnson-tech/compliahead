"""Workspace-local attribution evidence for exact asset bytes and release scope."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import fields
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import stat
from uuid import uuid4

from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors
from bootstrap.fs_file_lock import lock_fd
from bootstrap.release_assets import EvidenceIndex, EvidenceStatus, RightsEvidence


_DIRECTORY = "attribution"
_RECORDS = "attribution_library.json"
_LOCK = "attribution_library.lock"
_FIELDS = frozenset(field.name for field in fields(RightsEvidence))
_MAX_RECORDS = 2048
_MAX_BYTES = 4 * 1024 * 1024
_MAX_USES = 32


def _text(value: str, limit: int, *, multiline: bool = False) -> None:
    if (
        type(value) is not str
        or len(value) > limit
        or any(not character.isprintable() and not (multiline and character in "\r\n\t") for character in value)
    ):
        raise ValueError("Invalid attribution evidence text")


def _validate(item: RightsEvidence) -> None:
    if type(item) is not RightsEvidence or not item.asset_sha256:
        raise ValueError("Attribution evidence requires an asset digest")
    _text(item.reference, 2048)
    for value in (item.account, item.destination):
        if value is not None:
            _text(value, 256)
    if item.attribution is not None:
        _text(item.attribution, 8192, multiline=True)
    if len(item.uses) > _MAX_USES:
        raise ValueError("Too many uses in attribution evidence")
    for use in item.uses:
        _text(use, 256)
    if item.status in (EvidenceStatus.OWNERSHIP_DECLARED, EvidenceStatus.LICENSED):
        if not (item.reference.strip() and item.destination and item.account and item.uses):
            raise ValueError("Attribution evidence requires a reference, destination, account and exact use")
        if item.requires_attribution and not (item.attribution or "").strip():
            raise ValueError("Attribution wording is required")


def encode_evidence(item: RightsEvidence) -> dict:
    _validate(item)
    return {
        **{name: getattr(item, name) for name in _FIELDS},
        "status": item.status.value,
        "uses": sorted(item.uses),
        "expires_at": item.expires_at.astimezone(timezone.utc).isoformat() if item.expires_at else None,
    }


def decode_evidence(data: dict) -> RightsEvidence:
    if type(data) is not dict or data.keys() != _FIELDS:
        raise ValueError("Invalid attribution evidence fields")
    for field in ("status", "reference", "asset_sha256", "origin"):
        if type(data[field]) is not str:
            raise ValueError("Invalid attribution evidence field type")
    for field in ("attribution", "account", "destination", "expires_at"):
        if data[field] is not None and type(data[field]) is not str:
            raise ValueError("Invalid attribution evidence field type")
    for field in ("allows_modifications", "requires_attribution"):
        if type(data[field]) is not bool:
            raise ValueError("Invalid attribution evidence field type")
    uses = data["uses"]
    if (
        type(uses) is not list
        or len(uses) > _MAX_USES
        or any(type(use) is not str for use in uses)
        or len(set(uses)) != len(uses)
    ):
        raise ValueError("Invalid attribution evidence uses")
    expiry = data["expires_at"]
    if expiry is not None and len(expiry) > 64:
        raise ValueError("Invalid attribution evidence expiry")
    try:
        item = RightsEvidence(**{
            **data,
            "status": EvidenceStatus(data["status"]),
            "uses": frozenset(uses),
            "expires_at": datetime.fromisoformat(expiry) if expiry is not None else None,
        })
    except (OverflowError, TypeError, ValueError):
        raise ValueError("Invalid attribution evidence") from None
    _validate(item)
    return item


def _unique_json_keys(pairs: list[tuple[str, object]]) -> dict:
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("Duplicate keys in the attribution library")
    return data


def _check_private(info: os.stat_result) -> None:
    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise PermissionError("Attribution storage requires owner-only access")


@contextmanager
def _regular_file(directory: int | Path, name: str, flags: int, *, snapshot: bool = False):
    if isinstance(directory, Path):
        from bootstrap.windows_access import regular
        with regular(directory / name, flags) as fd:
            yield fd
        return
    flags |= os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(name, flags, 0o600, dir_fd=directory)
    except FileNotFoundError:
        if not flags & os.O_CREAT or flags & os.O_EXCL:
            raise
        # On concurrent creation, reopen the regular file created by the other writer.
        fd = os.open(name, flags & ~os.O_CREAT, dir_fd=directory)
    try:
        info = os.fstat(fd)
        # A concurrent atomic replacement can unlink an already-open snapshot.
        if not stat.S_ISREG(info.st_mode) or info.st_nlink not in ((0, 1) if snapshot else (1,)):
            raise PermissionError("Attribution storage requires single-link regular files")
        _check_private(info)
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _open_directory(parent: int, name: str, *, create: bool, private: bool):
    if create:
        try:
            os.mkdir(name, mode=0o700, dir_fd=parent)
        except FileExistsError:
            pass
        else:
            os.fsync(parent)
    directory = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        info = os.fstat(directory)
        if private:
            _check_private(info)
        elif info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise PermissionError("Attribution storage requires an owner-controlled metadata directory")
        yield directory
    finally:
        os.close(directory)


class AttributionLibrary:
    def __init__(self, root: Path) -> None:
        self._root = Path(os.path.abspath(root))

    @contextmanager
    def _directory(self, *, create: bool = False):
        if os.name == "nt":
            from bootstrap import windows_storage
            with windows_storage.metadata(self._root, create=create) as metadata:
                with windows_storage.directory(metadata / _DIRECTORY, create=create) as directory:
                    yield directory
            return
        if os.name != "posix":
            raise OSError("Unsupported attribution storage platform")
        verify_no_symlink_ancestors(self._root)
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        root = os.open(self._root, flags)
        try:
            with _open_directory(root, ".nomos42_data", create=create, private=False) as metadata:
                with _open_directory(metadata, _DIRECTORY, create=create, private=True) as directory:
                    yield directory
        finally:
            os.close(root)

    @staticmethod
    def _read(directory: int | Path) -> list[RightsEvidence]:
        try:
            with _regular_file(directory, _RECORDS, os.O_RDONLY, snapshot=True) as fd:
                with os.fdopen(fd, "rb", closefd=False) as stream:
                    payload = stream.read(_MAX_BYTES + 1)
        except FileNotFoundError:
            if isinstance(directory, Path):
                raise ValueError("Attribution snapshot disappeared during read") from None
            return []
        if len(payload) > _MAX_BYTES:
            raise ValueError("Attribution library exceeds its storage limit")
        try:
            data = json.loads(payload.decode("utf-8"), object_pairs_hook=_unique_json_keys)
        except (RecursionError, ValueError):
            raise ValueError("Invalid attribution library") from None
        if (
            type(data) is not dict
            or data.keys() != {"version", "records"}
            or type(data["version"]) is not int
            or data["version"] != 1
            or type(data["records"]) is not list
            or len(data["records"]) > _MAX_RECORDS
        ):
            raise ValueError("Invalid attribution library")
        records = [decode_evidence(record) for record in data["records"]]
        if len(set(records)) != len(records):
            raise ValueError("Duplicate records in the attribution library")
        return records

    @staticmethod
    def _write(directory: int | Path, records: list[RightsEvidence]) -> None:
        if len(records) > _MAX_RECORDS:
            raise ValueError("Attribution library has reached its record limit")
        payload = json.dumps(
            {"version": 1, "records": [encode_evidence(item) for item in records]},
            ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")
        if len(payload) > _MAX_BYTES:
            raise ValueError("Attribution library exceeds its storage limit")
        if isinstance(directory, Path):
            from bootstrap import windows_storage
            windows_storage.replace(directory, _RECORDS, payload)
            return
        temp_name = f".attribution_library.{uuid4().hex}.tmp"
        created = False
        try:
            with _regular_file(directory, temp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL) as fd:
                created = True
                with os.fdopen(fd, "wb", closefd=False) as stream:
                    stream.write(payload)
                    stream.flush()
                os.fsync(fd)
            os.replace(temp_name, _RECORDS, src_dir_fd=directory, dst_dir_fd=directory)
            created = False
            os.fsync(directory)
        finally:
            if created:
                os.unlink(temp_name, dir_fd=directory)

    def index(self) -> EvidenceIndex:
        try:
            with self._directory() as directory:
                if isinstance(directory, Path):
                    from bootstrap.windows_storage import locked
                    with locked(directory / _LOCK, directory / _RECORDS, create=False) as present:
                        return EvidenceIndex(tuple(self._read(directory)) if present else ())
                return EvidenceIndex(tuple(self._read(directory)))
        except FileNotFoundError:
            return EvidenceIndex(())

    @contextmanager
    def _locked_records(self, *, create: bool = False):
        with self._directory(create=create) as directory:
            if isinstance(directory, Path):
                from bootstrap.windows_storage import locked
                with locked(directory / _LOCK, directory / _RECORDS, create=create) as present:
                    if not present and not create:
                        raise ValueError("No matching attribution evidence")
                    yield directory, self._read(directory) if present else []
                return
            with _regular_file(directory, _LOCK, os.O_RDWR | os.O_CREAT) as fd:
                with lock_fd(fd):
                    yield directory, self._read(directory)

    def record(self, item: RightsEvidence) -> None:
        item = decode_evidence(encode_evidence(item))
        with self._locked_records(create=True) as (directory, records):
            if item not in records:
                self._write(directory, [*records, item])

    def withdraw(self, item: RightsEvidence) -> None:
        item = decode_evidence(encode_evidence(item))
        try:
            with self._locked_records() as (directory, records):
                if item not in records:
                    raise ValueError("No matching attribution evidence")
                records.remove(item)
                self._write(directory, records)
        except FileNotFoundError:
            raise ValueError("No matching attribution evidence") from None

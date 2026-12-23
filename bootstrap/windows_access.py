"""Windows handles for creator state. Keep the native API out of other platforms."""
from __future__ import annotations

from contextlib import contextmanager
import ctypes as c
from ctypes import wintypes as w
import os
from pathlib import Path
import stat

_READ_CONTROL = 0x20000
_READ_ATTRIBUTES = 0x80
_SHARE_READ_WRITE = 3  # Deliberately omit FILE_SHARE_DELETE while pinning.
_OPEN_REPARSE_POINT = 0x00200000
_BACKUP_SEMANTICS = 0x02000000
_SE_DACL_PROTECTED = 0x1000
_TRUSTED = {"S-1-5-18", "S-1-5-32-544"}  # Local System and Administrators


def _check_acl(user, owner, protected, entries, *, private):
    """Metadata can be readable by others. Private children require a protected user ACL."""
    trusted = {user} if private else {user, *_TRUSTED}
    if owner not in trusted or (private and not protected):
        raise PermissionError("Unexpected storage owner or inheritance")
    granted = False
    for kind, flags, mask, sid in entries:
        if kind not in (0, 1):
            raise PermissionError("Unsupported access entry")
        if kind == 1 or flags & 8:  # Deny or inherit-only does not grant access here.
            continue
        if sid in trusted:
            granted = True
        elif private or mask & ~0x1200A9:  # Allow only file read, execute and synchronize.
            raise PermissionError("Storage permissions are too broad")
    if not granted:
        raise PermissionError("Missing storage access entry")


class _Attributes(c.Structure):
    _fields_ = [("size", w.DWORD), ("descriptor", c.c_void_p), ("inherit", w.BOOL)]


class _Info(c.Structure):
    _fields_ = [("attributes", w.DWORD), ("created", w.FILETIME), ("accessed", w.FILETIME),
                ("written", w.FILETIME), ("volume", w.DWORD), ("high", w.DWORD),
                ("low", w.DWORD), ("links", w.DWORD), ("indexHi", w.DWORD), ("indexLo", w.DWORD)]


class _BasicInfo(c.Structure):
    _fields_ = [("created", c.c_int64), ("accessed", c.c_int64), ("written", c.c_int64),
                ("changed", c.c_int64), ("attributes", w.DWORD)]


def _bind(dll, name, result, *args):
    fn = getattr(dll, name)
    fn.restype, fn.argtypes = result, list(args)
    return fn


if os.name == "nt":
    import msvcrt

    _kernel = c.WinDLL("kernel32", use_last_error=True)
    _security = c.WinDLL("advapi32", use_last_error=True)
    _p, _d, _s, _b = c.c_void_p, w.DWORD, w.LPCWSTR, w.BOOL
    _close = _bind(_kernel, "CloseHandle", _b, _p)
    _free = _bind(_kernel, "LocalFree", _p, _p)
    _process = _bind(_kernel, "GetCurrentProcess", _p)
    _open_token = _bind(_security, "OpenProcessToken", _b, _p, _d, _p)
    _token_info = _bind(_security, "GetTokenInformation", _b, _p, _d, _p, _d, _p)
    _sid_string = _bind(_security, "ConvertSidToStringSidW", _b, _p, _p)
    _descriptor = _bind(_security, "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                        _b, _s, _d, _p, _p)
    _security_info = _bind(_security, "GetSecurityInfo", _d, _p, _d, _d, _p, _p, _p, _p, _p)
    _control = _bind(_security, "GetSecurityDescriptorControl", _b, _p, _p, _p)
    _ace = _bind(_security, "GetAce", _b, _p, _d, _p)
    _mkdir = _bind(_kernel, "CreateDirectoryW", _b, _s, _p)
    _open = _bind(_kernel, "CreateFileW", _p, _s, _d, _d, _p, _d, _d, _p)
    _info = _bind(_kernel, "GetFileInformationByHandle", _b, _p, _p)
    _basic = _bind(_kernel, "GetFileInformationByHandleEx", _b, _p, c.c_int, _p, _d)


def _require(ok):
    if not ok:
        raise c.WinError(c.get_last_error())


def _sid(pointer):
    text = c.c_void_p()
    _require(_sid_string(pointer, c.byref(text)))
    try:
        return c.wstring_at(text)
    finally:
        _free(text)


def current_user_sid() -> str:
    """Return the account SID from the current process token."""
    token = c.c_void_p()
    _require(_open_token(_process(), 8, c.byref(token)))  # TOKEN_QUERY
    try:
        size = w.DWORD()
        if _token_info(token, 1, None, 0, c.byref(size)) or c.get_last_error() != 122:
            raise OSError("Cannot determine the current token size")
        buffer = c.create_string_buffer(size.value)
        _require(_token_info(token, 1, buffer, size.value, c.byref(size)))
        return _sid(c.c_void_p.from_buffer(buffer).value)
    finally:
        _close(token)


@contextmanager
def _attributes(*, directory):
    user = current_user_sid()
    flags = "OICI" if directory else ""
    descriptor = c.c_void_p()
    _require(_descriptor(f"O:{user}D:P(A;{flags};FA;;;{user})", 1, c.byref(descriptor), None))
    try:
        attrs = _Attributes(c.sizeof(_Attributes), descriptor, False)
        yield c.byref(attrs)
    finally:
        _free(descriptor)


def _entries(acl):
    # ACL.AceCount is a WORD at offset 4. Simple allow/deny ACEs carry a
    # DWORD mask at offset 4 followed by the variable-length SID.
    for index in range(c.c_ushort.from_address(acl.value + 4).value):
        entry = c.c_void_p()
        _require(_ace(acl, index, c.byref(entry)))
        address = entry.value
        kind = c.c_ubyte.from_address(address).value
        if kind not in (0, 1):
            raise PermissionError("Unsupported Windows access entry")
        yield (kind, c.c_ubyte.from_address(address + 1).value,
               w.DWORD.from_address(address + 4).value, _sid(address + 8))


def _access(handle, *, private):
    owner, acl, descriptor = c.c_void_p(), c.c_void_p(), c.c_void_p()
    error = _security_info(handle, 1, 5, c.byref(owner), None, c.byref(acl), None, c.byref(descriptor))
    if error:
        raise c.WinError(error)
    try:
        if not acl.value or not owner.value:
            raise PermissionError("Storage requires an owner and a DACL")
        flags, revision = w.WORD(), w.DWORD()
        _require(_control(descriptor, c.byref(flags), c.byref(revision)))
        _check_acl(current_user_sid(), _sid(owner), bool(flags.value & _SE_DACL_PROTECTED),
                   _entries(acl), private=private)
    finally:
        _free(descriptor)


def make_directory(path: Path) -> None:
    with _attributes(directory=True) as attrs:
        _require(_mkdir(str(path), attrs))


def _checked(handle, *, directory, private):
    if handle == c.c_void_p(-1).value:
        raise c.WinError(c.get_last_error())
    try:
        info = _Info()
        _require(_info(handle, c.byref(info)))
        if (info.attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
                or bool(info.attributes & stat.FILE_ATTRIBUTE_DIRECTORY) != directory
                or (not directory and info.links != 1)):
            raise PermissionError("Unexpected storage object")
        if private is not None:
            _access(handle, private=private)
        return handle
    except BaseException:
        _close(handle)
        raise


@contextmanager
def pin(path: Path, *, private=None):
    access = _READ_ATTRIBUTES | (_READ_CONTROL if private is not None else 0)
    handle = _open(str(path), access, _SHARE_READ_WRITE, None, 3,
                   _OPEN_REPARSE_POINT | _BACKUP_SEMANTICS, None)
    handle = _checked(handle, directory=True, private=private)
    try:
        yield path
    finally:
        _close(handle)


def change_time(fd: int) -> int:
    """FileBasicInfo.ChangeTime tracks edits even when the write time is restored."""
    info = _BasicInfo()
    _require(_basic(msvcrt.get_osfhandle(fd), 0, c.byref(info), c.sizeof(info)))
    return info.changed


@contextmanager
def _descriptor_file(handle, flags):
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_BINARY | (flags & (os.O_WRONLY | os.O_RDWR)))
    except BaseException:
        _close(handle)
        raise
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise PermissionError("Expected a regular storage file")
        yield fd
    finally:
        os.close(fd)


@contextmanager
def source(path: Path):
    """Open a project input read-only while excluding concurrent writes and renames."""
    handle = _open(str(path), 0x80000000, 1, None, 3, _OPEN_REPARSE_POINT, None)
    handle = _checked(handle, directory=False, private=None)
    with _descriptor_file(handle, os.O_RDONLY) as fd:
        yield fd


@contextmanager
def regular(path: Path, flags: int):
    creating = bool(flags & os.O_CREAT)
    disposition = (1 if flags & os.O_EXCL else 4) if creating else 3
    access = 0xC0000000 if creating or flags & os.O_RDWR else 0x80000000
    if creating:
        with _attributes(directory=False) as attrs:
            handle = _open(str(path), access, _SHARE_READ_WRITE, attrs, disposition,
                           _OPEN_REPARSE_POINT, None)
            handle = _checked(handle, directory=False, private=True)
    else:
        handle = _open(str(path), access, _SHARE_READ_WRITE, None, disposition,
                       _OPEN_REPARSE_POINT, None)
        handle = _checked(handle, directory=False, private=True)
    with _descriptor_file(handle, flags) as fd:
        yield fd

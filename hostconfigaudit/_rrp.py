"""MS-RRP (Windows remote registry) over \\PIPE\\winreg: the read-only calls an auditor needs — open HKLM, open a key,
enumerate subkeys, read a value, close. Nothing is written; keys are opened with KEY_READ."""
from __future__ import annotations

import struct

from . import _msrpc as rpc

RRP_UUID, RRP_VER = "338cd001-2244-31f1-aaaa-900038001003", 1
KEY_READ = 0x00020019
MAXIMUM_ALLOWED = 0x02000000
REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD, REG_MULTI_SZ, REG_QWORD = 1, 2, 3, 4, 7, 11
ERROR_FILE_NOT_FOUND, ERROR_ACCESS_DENIED, ERROR_MORE_DATA = 2, 5, 234
OP_OPEN_HKLM, OP_CLOSE, OP_ENUM_KEY, OP_OPEN_KEY, OP_QUERY_VALUE = 2, 5, 9, 15, 17
ERROR_NO_MORE_ITEMS = 259


class RegError(Exception):
    def __init__(self, code: int, where: str = "") -> None:
        super().__init__("%s: %s" % (where, {2: "not found", 5: "access denied"}.get(code, "error %d" % code)))
        self.code = code


def _rrp_string(w: rpc.W, s: str) -> None:
    """RRP_UNICODE_STRING (null-terminated, lengths in bytes including the terminator) with its buffer."""
    data = (s + "\x00").encode("utf-16-le")
    w.u16(len(data)).u16(len(data)).ptr(True)
    w.u32(len(data) // 2).u32(0).u32(len(data) // 2).raw(data).align(4)


def _status(b: bytes, where: str) -> int:
    code = struct.unpack_from("<I", b, len(b) - 4)[0]
    if code:
        raise RegError(code, where)
    return code


def open_hklm(p) -> bytes:
    w = rpc.W().ptr(False).u32(MAXIMUM_ALLOWED)
    out = p.call(OP_OPEN_HKLM, w.bytes())
    _status(out, "OpenLocalMachine")
    return out[:20]


def open_key(p, parent: bytes, path: str) -> bytes:
    w = rpc.W().raw(parent)
    _rrp_string(w, path)
    w.u32(0).u32(KEY_READ)
    out = p.call(OP_OPEN_KEY, w.bytes())
    _status(out, "OpenKey %s" % path)
    return out[:20]


def query_value(p, key: bytes, name: str, size: int = 4096):
    """-> (type, raw bytes) of a value; size grows once on ERROR_MORE_DATA."""
    for _ in range(3):
        w = rpc.W().raw(key)
        _rrp_string(w, name)
        w.ptr(True).u32(0)                                        # lpType
        w.ptr(True).u32(size).u32(0).u32(0)                       # lpData: max = size, nothing sent
        w.ptr(True).u32(size)                                     # lpcbData
        w.ptr(True).u32(0)                                        # lpcbLen
        out = p.call(OP_QUERY_VALUE, w.bytes())
        code = struct.unpack_from("<I", out, len(out) - 4)[0]
        r = rpc.R(out)
        vtype = r.u32() and r.u32()
        data = b""
        if r.u32():
            _mx, _off, actual = r.u32(), r.u32(), r.u32()
            data = r.take(actual)
        cb = r.u32() and r.u32()
        if code == ERROR_MORE_DATA and cb > size:
            size = cb
            continue
        if code:
            raise RegError(code, "QueryValue %s" % name)
        return vtype, data[:cb] if cb else data
    raise RegError(ERROR_MORE_DATA, "QueryValue %s" % name)


def enum_key(p, key: bytes, index: int, size: int = 512):
    """Name of the index-th subkey, or None when there are no more (BaseRegEnumKey)."""
    w = rpc.W().raw(key).u32(index)
    w.u16(0).u16(size * 2).ptr(True).u32(size).u32(0).u32(0)    # lpNameIn: empty buffer of `size` characters
    w.ptr(True).u16(0).u16(2).ptr(True).u32(1).u32(0).u32(0)    # lpClassIn: empty, one character
    w.ptr(False)                                                # lpftLastWriteTime
    out = p.call(OP_ENUM_KEY, w.bytes())
    code = struct.unpack_from("<I", out, len(out) - 4)[0]
    if code == ERROR_NO_MORE_ITEMS:
        return None
    if code:
        raise RegError(code, "EnumKey %d" % index)
    r = rpc.R(out)
    r.u16()
    r.u16()
    if not r.u32():
        return ""
    r.u32()
    r.u32()
    n = r.u32()
    return r.take(n * 2).decode("utf-16-le", "replace").rstrip("\x00")


def close(p, key: bytes) -> None:
    try:
        p.call(OP_CLOSE, key)
    except (rpc.RPCError, OSError, ConnectionError):
        pass


def decode(vtype: int, data: bytes):
    if vtype in (REG_SZ, REG_EXPAND_SZ):
        return data.decode("utf-16-le", "replace").split("\x00")[0]
    if vtype == REG_MULTI_SZ:
        return [s for s in data.decode("utf-16-le", "replace").split("\x00") if s]
    if vtype == REG_DWORD and len(data) >= 4:
        return struct.unpack_from("<I", data)[0]
    if vtype == REG_QWORD and len(data) >= 8:
        return struct.unpack_from("<Q", data)[0]
    return data


class Registry:
    """HKLM of a remote host: reg.get(r'SYSTEM\\CurrentControlSet\\Services\\Kdc', 'Value') -> decoded value or None;
    reg.subkeys(path) -> names of the subkeys."""

    def __init__(self, c) -> None:
        self.p = rpc.Pipe(c, "winreg", RRP_UUID, RRP_VER)
        self.hklm = open_hklm(self.p)
        self.keys: dict = {}

    def key(self, path: str) -> bytes:
        if path not in self.keys:
            self.keys[path] = open_key(self.p, self.hklm, path)
        return self.keys[path]

    def get(self, path: str, name: str, default=None):
        try:
            return decode(*query_value(self.p, self.key(path), name))
        except RegError as e:
            if e.code == ERROR_FILE_NOT_FOUND:
                return default
            raise

    def subkeys(self, path: str, limit: int = 2000) -> list:
        """Names of the subkeys of path ([] when the key does not exist)."""
        try:
            k = self.key(path)
        except RegError as e:
            if e.code == ERROR_FILE_NOT_FOUND:
                return []
            raise
        out = []
        for i in range(limit):
            name = enum_key(self.p, k, i)
            if name is None:
                break
            out.append(name)
        return out

    def close(self) -> None:
        for k in self.keys.values():
            close(self.p, k)
        close(self.p, self.hklm)
        self.p.close()

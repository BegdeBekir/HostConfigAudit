"""MS-RPC over SMB named pipes: a minimal NDR codec and the read-only LSA (MS-LSAD / MS-LSAT) and SAMR (MS-SAMR)
calls an auditor needs — open policy, account domain, SID -> name lookups (RID cycling), SAM domains, user
enumeration and the domain password / lockout policy."""
from __future__ import annotations

import struct

from . import _smb as smb

LSA_UUID, LSA_VER = "12345778-1234-abcd-ef00-0123456789ab", 0
SAMR_UUID, SAMR_VER = "12345778-1234-abcd-ef00-0123456789ac", 1
STATUS_SUCCESS, STATUS_MORE_ENTRIES, STATUS_SOME_NOT_MAPPED = 0, 0x105, 0x107
STATUS_NONE_MAPPED, STATUS_ACCESS_DENIED = 0xC0000073, 0xC0000022
SID_USE = {1: "user", 2: "group", 3: "domain", 4: "alias", 5: "well-known group", 6: "deleted", 7: "invalid", 8: "unknown",
           9: "computer", 10: "label"}


class RPCError(Exception):
    def __init__(self, status: int, where: str = "") -> None:
        super().__init__("%s: 0x%08x" % (where, status))
        self.status = status


# -- NDR ------------------------------------------------------------------------------------------------------------

class W:
    def __init__(self) -> None:
        self.b = bytearray()
        self.ref = 0x20000

    def align(self, n: int) -> "W":
        self.b += b"\x00" * ((n - len(self.b) % n) % n)
        return self

    def u16(self, v: int) -> "W":
        self.align(2).b += struct.pack("<H", v)
        return self

    def u32(self, v: int) -> "W":
        self.align(4).b += struct.pack("<I", v & 0xFFFFFFFF)
        return self

    def raw(self, b: bytes) -> "W":
        self.b += b
        return self

    def ptr(self, present: bool = True) -> "W":
        if not present:
            return self.u32(0)
        self.ref += 4
        return self.u32(self.ref)

    def ustr_hdr(self, s: str) -> "W":
        n = len(s.encode("utf-16-le"))
        return self.u16(n).u16(n).ptr(True)

    def ustr_body(self, s: str) -> "W":
        data = s.encode("utf-16-le")
        self.u32(len(data) // 2).u32(0).u32(len(data) // 2).raw(data)
        return self.align(4)

    def sid(self, s: str) -> "W":
        """RPC_SID with its conformant size first."""
        parts = s.split("-")
        subs = [int(x) for x in parts[3:]]
        self.u32(len(subs))
        self.raw(struct.pack("<BB", int(parts[1]), len(subs)) + int(parts[2]).to_bytes(6, "big"))
        for x in subs:
            self.raw(struct.pack("<I", x))
        return self

    def bytes(self) -> bytes:
        return bytes(self.b)


class R:
    def __init__(self, b: bytes) -> None:
        self.b, self.p = b, 0

    def align(self, n: int) -> "R":
        self.p += (n - self.p % n) % n
        return self

    def u16(self) -> int:
        self.align(2)
        v = struct.unpack_from("<H", self.b, self.p)[0]
        self.p += 2
        return v

    def u32(self) -> int:
        self.align(4)
        v = struct.unpack_from("<I", self.b, self.p)[0]
        self.p += 4
        return v

    def i64(self) -> int:
        lo, hi = self.u32(), self.u32()
        return struct.unpack("<q", struct.pack("<Ii", lo, hi if hi < 0x80000000 else hi - (1 << 32)))[0]

    def take(self, n: int) -> bytes:
        v = self.b[self.p:self.p + n]
        self.p += n
        return v

    def ustr_hdr(self) -> tuple[int, int]:
        ln, _mx = self.u16(), self.u16()
        return ln, self.u32()

    def ustr_body(self) -> str:
        _mx, _off, actual = self.u32(), self.u32(), self.u32()
        s = self.take(actual * 2).decode("utf-16-le", "replace")
        self.align(4)
        return s

    def sid(self) -> str:
        self.u32()                                   # conformant size
        rev, n = self.take(1)[0], self.take(1)[0]
        auth = int.from_bytes(self.take(6), "big")
        subs = struct.unpack_from("<%dI" % n, self.b, self.p)
        self.p += 4 * n
        return "S-%d-%d" % (rev, auth) + "".join("-%d" % x for x in subs)

    def handle(self) -> bytes:
        return self.take(20)


# -- transport ------------------------------------------------------------------------------------------------------

class Pipe:
    """A bound DCE/RPC interface on \\PIPE\\<name> of an SMB2 session (anonymous, guest or authenticated)."""

    def __init__(self, c: "smb.SMB2", name: str, iface: str, ver: int) -> None:
        self.c = c
        self.tree = c.tree_connect("IPC$").tree_id
        self.fid = c.open_pipe(self.tree, name)
        self.call_id = 1
        ok, why = smb.bind_result(c.transceive(self.tree, self.fid, smb.dcerpc_bind(iface, ver)))
        if not ok:
            raise RPCError(0xC0000001, "bind %s: %s" % (name, why))

    def call(self, opnum: int, stub: bytes) -> bytes:
        self.call_id += 1
        data = self.c.transceive(self.tree, self.fid, smb.dcerpc_request(opnum, stub, self.call_id))
        out, p = b"", 0
        while True:
            while len(data) - p < 16:
                data += self._read()
            ptype, flags = data[p + 2], data[p + 3]
            frag_len = struct.unpack_from("<H", data, p + 8)[0]
            auth_len = struct.unpack_from("<H", data, p + 10)[0]
            while len(data) - p < frag_len:
                data += self._read()
            frag = data[p:p + frag_len]
            if ptype == 3:
                raise RPCError(struct.unpack_from("<I", frag, 24)[0], "fault opnum %d" % opnum)
            out += frag[24:frag_len - (auth_len + 8 if auth_len else 0)]
            p += frag_len
            if flags & 0x02:
                return out

    def _read(self) -> bytes:
        body = struct.pack("<HBBIQ16sIIIHHB", 49, 0x50, 0, 65536, 0, self.fid, 0, 0, 0, 0, 0, 0)
        status, hdr, rb = self.c._send(smb.READ, body, self.tree)
        if status not in (smb.STATUS_SUCCESS, smb.STATUS_BUFFER_OVERFLOW):
            raise smb.SMBError(status, "pipe read")
        off, ln = rb[2], struct.unpack("<I", rb[4:8])[0]
        chunk = (hdr + rb)[off:off + ln]
        if not chunk:
            raise smb.SMBError(0xC0000011, "pipe read: empty")
        return chunk

    def close(self) -> None:
        self.c.close_file(self.tree, self.fid)
        try:
            self.c.tree_disconnect(self.tree)
        except (smb.SMBError, OSError, ConnectionError):
            pass


def status_of(stub: bytes) -> int:
    return struct.unpack_from("<I", stub, len(stub) - 4)[0]


def _check(stub: bytes, where: str, ok=(STATUS_SUCCESS,)) -> int:
    st = status_of(stub)
    if st not in ok:
        raise RPCError(st, where)
    return st


# -- LSA ------------------------------------------------------------------------------------------------------------

def lsa_open(p: Pipe, access: int = 0x00000801) -> bytes:
    """LsarOpenPolicy2: POLICY_VIEW_LOCAL_INFORMATION | POLICY_LOOKUP_NAMES by default."""
    w = W().ptr(False).u32(24).ptr(False).ptr(False).u32(0).ptr(False).ptr(False).u32(access)
    r = p.call(44, w.bytes())
    _check(r, "LsarOpenPolicy2")
    return r[:20]


def lsa_account_domain(p: Pipe, h: bytes) -> tuple[str, str]:
    """LsarQueryInformationPolicy(PolicyAccountDomainInformation) -> (NetBIOS name, domain SID)."""
    r = p.call(7, h + struct.pack("<H", 5))
    _check(r, "LsarQueryInformationPolicy")
    rd = R(r)
    if not rd.u32():
        return "", ""
    rd.u16()                                         # union switch
    _ln, name_ptr = rd.ustr_hdr()
    sid_ptr = rd.u32()
    name = rd.ustr_body() if name_ptr else ""
    sid = rd.sid() if sid_ptr else ""
    return name, sid


def lsa_lookup_sids(p: Pipe, h: bytes, sids: list, batch: int = 100) -> dict:
    """LsarLookupSids -> {sid: (DOMAIN\\name, use)} for the SIDs that resolve. Requests stay under one 4280-byte fragment."""
    out = {}
    for i in range(0, len(sids), batch):
        out.update(_lookup_sids(p, h, sids[i:i + batch]))
    return out


def _lookup_sids(p: Pipe, h: bytes, sids: list) -> dict:
    w = W().raw(h).u32(len(sids)).ptr(True).u32(len(sids))
    for _ in sids:
        w.ptr(True)
    for s in sids:
        w.sid(s)
    w.u32(0).ptr(False).u16(1).u32(0)                # TranslatedNames {0, NULL}, LookupLevel wksta, MappedCount
    r = p.call(15, w.bytes())
    st = _check(r, "LsarLookupSids", (STATUS_SUCCESS, STATUS_SOME_NOT_MAPPED, STATUS_NONE_MAPPED))
    if st == STATUS_NONE_MAPPED:
        return {}
    rd = R(r)
    domains = []
    if rd.u32():                                     # ReferencedDomains
        n, dom_ptr, _max = rd.u32(), rd.u32(), rd.u32()
        if dom_ptr:
            rd.u32()
            hdrs = [(rd.ustr_hdr(), rd.u32()) for _ in range(n)]
            for (_, name_ptr), sid_ptr in hdrs:
                name = rd.ustr_body() if name_ptr else ""
                if sid_ptr:
                    rd.sid()
                domains.append(name)
    n, names_ptr = rd.u32(), rd.u32()
    out = {}
    if names_ptr:
        rd.u32()
        ents = []
        for _ in range(n):
            use = rd.u16()
            _ln, name_ptr = rd.ustr_hdr()
            idx = rd.u32()
            ents.append((use, name_ptr, idx))
        for sid, (use, name_ptr, idx) in zip(sids, ents):
            name = rd.ustr_body() if name_ptr else ""
            if use in (7, 8) or not name:
                continue
            dom = domains[idx] if 0 <= idx < len(domains) else ""
            out[sid] = ("%s\\%s" % (dom, name) if dom else name, SID_USE.get(use, str(use)))
    return out


def lsa_close(p: Pipe, h: bytes) -> None:
    try:
        p.call(0, h)
    except (RPCError, smb.SMBError, OSError, ConnectionError):
        pass


# -- SAMR -----------------------------------------------------------------------------------------------------------

def samr_connect(p: Pipe, access: int = 0x31) -> bytes:
    r = p.call(57, W().ptr(False).u32(access).bytes())          # SamrConnect2
    _check(r, "SamrConnect2")
    return r[:20]


def _enum_buffer(rd: R) -> list:
    out = []
    if not rd.u32():
        return out
    n, buf = rd.u32(), rd.u32()
    if not buf:
        return out
    rd.u32()
    hdrs = [(rd.u32(), rd.ustr_hdr()) for _ in range(n)]
    for rid, (_ln, ptr) in hdrs:
        out.append((rid, rd.ustr_body() if ptr else ""))
    return out


def samr_domains(p: Pipe, h: bytes) -> list:
    r = p.call(6, h + struct.pack("<II", 0, 0xFFFF))            # SamrEnumerateDomainsInSamServer
    _check(r, "SamrEnumerateDomainsInSamServer", (STATUS_SUCCESS, STATUS_MORE_ENTRIES))
    rd = R(r)
    rd.u32()                                                    # EnumerationContext
    return [name for _, name in _enum_buffer(rd)]


def samr_lookup_domain(p: Pipe, h: bytes, name: str) -> str:
    w = W().raw(h).ustr_hdr(name).ustr_body(name)
    r = p.call(5, w.bytes())
    _check(r, "SamrLookupDomainInSamServer")
    rd = R(r)
    return rd.sid() if rd.u32() else ""


def samr_open_domain(p: Pipe, h: bytes, sid: str, access: int = 0x0305) -> bytes:
    """DOMAIN_READ_PASSWORD_PARAMETERS | DOMAIN_READ_OTHER_PARAMETERS | DOMAIN_LIST_ACCOUNTS | DOMAIN_LOOKUP."""
    r = p.call(7, W().raw(h).u32(access).sid(sid).bytes())
    _check(r, "SamrOpenDomain")
    return r[:20]


def samr_users(p: Pipe, dh: bytes, limit: int = 100000) -> list:
    """SamrEnumerateUsersInDomain, in pages -> [(rid, name)]."""
    out, ctx = [], 0
    while len(out) < limit:
        r = p.call(13, dh + struct.pack("<III", ctx, 0, 4096))
        st = _check(r, "SamrEnumerateUsersInDomain", (STATUS_SUCCESS, STATUS_MORE_ENTRIES))
        rd = R(r)
        ctx = rd.u32()
        page = _enum_buffer(rd)
        out += page
        if st != STATUS_MORE_ENTRIES or not page:
            break
    return out[:limit]


def samr_password_policy(p: Pipe, dh: bytes) -> dict:
    """DomainPasswordInformation (1) and DomainLockoutInformation (12)."""
    out = {}
    r = p.call(8, dh + struct.pack("<H", 1))
    if status_of(r) == STATUS_SUCCESS:
        rd = R(r)
        if rd.u32():
            rd.u16()
            out["min_length"], out["history"] = rd.u16(), rd.u16()
            out["properties"] = rd.u32()
            out["max_age_days"] = _days(rd.i64())
            out["min_age_days"] = _days(rd.i64())
    r = p.call(8, dh + struct.pack("<H", 12))
    if status_of(r) == STATUS_SUCCESS:
        rd = R(r)
        if rd.u32():
            rd.u16()
            out["lockout_duration_min"] = _minutes(rd.i64())
            out["lockout_window_min"] = _minutes(rd.i64())
            out["lockout_threshold"] = rd.u16()
    return out


def _days(v: int):
    return None if v in (0, -(1 << 63)) else round(-v / 864000000000, 1)


def _minutes(v: int):
    return None if v in (-(1 << 63),) else round(-v / 600000000, 1)


def samr_alias_members(p: Pipe, dh: bytes, rid: int) -> list:
    """SIDs of the members of a local group (alias), e.g. rid 544 in the BUILTIN domain S-1-5-32 = Administrators."""
    r = p.call(27, dh + struct.pack("<II", 0x0004, rid))        # SamrOpenAlias, ALIAS_LIST_MEMBERS
    _check(r, "SamrOpenAlias")
    ah = r[:20]
    try:
        r = p.call(33, ah)                                      # SamrGetMembersInAlias
        _check(r, "SamrGetMembersInAlias")
        rd = R(r)
        n, ptr = rd.u32(), rd.u32()
        if not ptr or not n:
            return []
        rd.u32()
        present = [rd.u32() for _ in range(n)]
        return [rd.sid() for x in present if x]
    finally:
        samr_close(p, ah)


def samr_close(p: Pipe, h: bytes) -> None:
    try:
        p.call(1, h)
    except (RPCError, smb.SMBError, OSError, ConnectionError):
        pass


def samr_display_users(p: Pipe, dh: bytes, limit: int = 100000) -> list:
    """SamrQueryDisplayInformation (DomainDisplayUser), in pages -> [(rid, name, uac, description, full_name)]."""
    out, index = [], 0
    while len(out) < limit:
        w = W().raw(dh).u16(1).u32(index).u32(1000).u32(0xFFFF)
        r = p.call(40, w.bytes())
        st = _check(r, "SamrQueryDisplayInformation", (STATUS_SUCCESS, STATUS_MORE_ENTRIES))
        rd = R(r)
        rd.u32()
        rd.u32()                                                # TotalAvailable / TotalReturned
        rd.u16()                                                # union tag (DomainDisplayUser)
        n, ptr = rd.u32(), rd.u32()
        page = []
        if n and ptr:
            rd.u32()                                            # conformant max count
            hdrs = []
            for _ in range(n):
                idx, rid, uac = rd.u32(), rd.u32(), rd.u32()
                hdrs.append((idx, rid, uac, rd.ustr_hdr(), rd.ustr_hdr(), rd.ustr_hdr()))
            for idx, rid, uac, a, c, f in hdrs:
                name = rd.ustr_body() if a[1] else ""
                desc = rd.ustr_body() if c[1] else ""
                full = rd.ustr_body() if f[1] else ""
                page.append((rid, name, uac, desc, full))
                index = idx
        out += page
        if st != STATUS_MORE_ENTRIES or not page:
            break
    return out[:limit]

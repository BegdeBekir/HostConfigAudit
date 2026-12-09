import struct

import pytest

from hostconfigaudit import cli
from hostconfigaudit import _msrpc as rpc
from hostconfigaudit import _rrp as rrp

CV = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
DOMAIN_SID = "S-1-5-21-1111-2222-3333"


def host(values=None, services=None, admins=None, server=False):
    h = cli.Host("10.0.0.5")
    h.values = {(CV, "ProductName"): "Windows Server 2019 Standard" if server else "Windows 11 Pro", (CV, "CurrentBuild"): "22631",
                (CV, "UBR"): 3155, (CV, "InstallationType"): "Server" if server else "Client"}
    h.values.update(values or {})
    h.services = services or []
    h.admins = admins or [("S-1-5-21-1111-2222-3333-500", "CORP\\Administrator"), (DOMAIN_SID + "-512", "CORP\\Domain Admins")]
    return h


def hardened():
    return {
        (cli.LSA, "RunAsPPL"): 1, (cli.LSA, "LmCompatibilityLevel"): 5,
        (r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast"): 0,
        (r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging"): 1,
        (r"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start"): 4,
    }


def checks(h):
    row, findings = cli.judge(h)
    return row, {f.check: f for f in findings}


def test_hardened_host_is_clean():
    row, f = checks(host(hardened()))
    assert f == {}
    assert row["os"] == "Windows 11 Pro" and row["build"] == "22631.3155" and "Domain Admins" in row["admins"]


def test_credential_exposure():
    vals = hardened()
    vals.update({(r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential"): 1,
                 (cli.LSA, "RunAsPPL"): 0, (cli.LSA, "LmCompatibilityLevel"): 2, (cli.LSA, "NoLMHash"): 0,
                 (cli.WINLOGON, "DefaultPassword"): "(present)", (cli.WINLOGON, "DefaultUserName"): "kiosk",
                 (cli.WINLOGON, "AutoAdminLogon"): "1"})
    _, f = checks(host(vals))
    assert f["host-wdigest"].severity == "high"
    assert f["host-no-lsa-protection"].severity == "medium"
    assert f["host-ntlmv1"].severity == "high" and "2" in f["host-ntlmv1"].title
    assert f["host-lm-hash"].severity == "medium"
    assert f["host-autologon-password"].severity == "critical" and "kiosk" in f["host-autologon-password"].detail


def test_credential_guard_counts_as_protection():
    vals = hardened()
    vals[(cli.LSA, "RunAsPPL")] = 0
    vals[(r"SOFTWARE\Policies\Microsoft\Windows\DeviceGuard", "LsaCfgFlags")] = 1
    _, f = checks(host(vals))
    assert "host-no-lsa-protection" not in f


def test_privilege_escalation_and_lateral():
    vals = hardened()
    vals.update({(r"SOFTWARE\Policies\Microsoft\Windows\Installer", "AlwaysInstallElevated"): 1,
                 (cli.POLICIES_SYSTEM, "EnableLUA"): 0, (cli.POLICIES_SYSTEM, "LocalAccountTokenFilterPolicy"): 1,
                 (r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast"): 1,
                 (r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1"): 1,
                 (r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "RequireSecuritySignature"): 0,
                 (r"SOFTWARE\Policies\Microsoft\Windows\WinRM\Service", "AllowBasic"): 1,
                 (r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections"): 0,
                 (r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication"): 0,
                 (r"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware"): 1,
                 (r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile", "EnableFirewall"): 0})
    _, f = checks(host(vals))
    for check, sev in (("host-always-install-elevated", "high"), ("host-uac-off", "high"), ("host-remote-uac-off", "medium"),
                       ("host-llmnr", "medium"), ("host-smb1", "high"), ("host-smb-signing", "medium"), ("host-winrm-weak", "high"),
                       ("host-rdp-no-nla", "medium"), ("host-defender-off", "high"), ("host-firewall-off", "medium")):
        assert f[check].severity == sev, check
    assert "PublicProfile" in f["host-firewall-off"].title


def test_server_only_checks():
    vals = hardened()
    vals.update({(cli.WINLOGON, "CachedLogonsCount"): "10", (r"SYSTEM\CurrentControlSet\Services\Spooler", "Start"): 2})
    _, f = checks(host(vals, server=True))
    assert f["host-cached-logons"].severity == "low" and f["host-spooler"].severity == "low"
    _, f = checks(host(vals, server=False))
    assert "host-cached-logons" not in f and "host-spooler" not in f


@pytest.mark.parametrize("path,bad", [
    (r"C:\Program Files\Vendor App\svc.exe", True),
    (r"C:\Program Files\Vendor App\svc.exe -k run", True),
    (r'"C:\Program Files\Vendor App\svc.exe"', False),
    (r"C:\Windows\system32\svchost.exe -k netsvcs", False),
    (r"%SystemRoot%\System32\svchost.exe -k LocalService", False),
    (r"\SystemRoot\System32\drivers\acpi.sys", False),
    (r"C:\Tools\agent.exe --config C:\Program Files\x.ini", False),
])
def test_unquoted(path, bad):
    assert cli.unquoted(path) is bad


def test_unquoted_services_finding():
    svcs = [("VendorSvc", r"C:\Program Files\Vendor App\svc.exe", 2), ("Ok", r'"C:\Program Files\Ok\ok.exe"', 2),
            ("Disabled", r"C:\Program Files\Old App\old.exe", 4)]
    _, f = checks(host(hardened(), services=svcs))
    u = f["host-unquoted-service-path"]
    assert u.severity == "medium" and u.evidence["services"] == [{"name": "VendorSvc", "path": r"C:\Program Files\Vendor App\svc.exe"}]


def test_broad_local_admin():
    admins = [(DOMAIN_SID + "-500", "CORP\\Administrator"), (DOMAIN_SID + "-513", "CORP\\Domain Users"), ("S-1-5-11", "")]
    _, f = checks(host(hardened(), admins=admins))
    b = f["host-broad-local-admin"]
    assert b.severity == "critical" and "CORP\\Domain Users" in b.title and "Authenticated Users" in b.title


def test_non_windows_registry_skips_registry_checks():
    h = cli.Host("10.0.0.9")
    h.values = {(r"SYSTEM\CurrentControlSet\Services\Spooler", "Start"): 2}
    h.services = [("Netlogon", "/usr/lib/samba/svcctl/smbd", 2)]
    row, f = checks(h)
    assert f == {} and "not a Windows registry" in row["detail"]


def test_unreachable_host_row():
    h = cli.Host("10.0.0.9")
    h.errors = ["SMB login: access denied"]
    row, f = checks(h)
    assert f == {} and row["os"] == "?" and "access denied" in row["detail"]


def test_needs_credentials():
    with pytest.raises(SystemExit):
        cli.main(["10.0.0.1", "-q"])


# --------------------------------------------------------------------------- NDR with a fake pipe

class FakePipe:
    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = []

    def call(self, opnum, stub):
        self.calls.append((opnum, stub))
        return self.replies.pop(0)


def enum_reply(name):
    data = (name + "\x00").encode("utf-16-le")
    n = len(data) // 2
    body = struct.pack("<HHI", len(data), 1024, 0x20000) + struct.pack("<III", 512, 0, n) + data
    body += b"\x00" * (-len(body) % 4)
    body += struct.pack("<I", 0) + struct.pack("<I", 0)          # lplpClassOut NULL, lpftLastWriteTime NULL
    return body + struct.pack("<I", 0)


def test_enum_key_parses_name_and_end():
    p = FakePipe([enum_reply("Spooler"), b"\x00" * 16 + struct.pack("<I", rrp.ERROR_NO_MORE_ITEMS)])
    key = b"\x01" * 20
    assert rrp.enum_key(p, key, 0) == "Spooler"
    assert rrp.enum_key(p, key, 1) is None
    op, stub = p.calls[0]
    assert op == rrp.OP_ENUM_KEY and stub[:20] == key and struct.unpack_from("<I", stub, 20)[0] == 0


def test_enum_key_error():
    p = FakePipe([b"\x00" * 16 + struct.pack("<I", rrp.ERROR_ACCESS_DENIED)])
    with pytest.raises(rrp.RegError):
        rrp.enum_key(p, b"\x00" * 20, 0)


def sid_bytes(sid):
    parts = sid.split("-")
    subs = [int(x) for x in parts[3:]]
    return struct.pack("<I", len(subs)) + bytes([int(parts[1]), len(subs)]) + int(parts[2]).to_bytes(6, "big") + \
        struct.pack("<%dI" % len(subs), *subs)


def test_alias_members():
    sids = [DOMAIN_SID + "-512", "S-1-5-11"]
    members = struct.pack("<III", len(sids), 0x20000, len(sids)) + struct.pack("<II", 0x20004, 0x20008) + b"".join(sid_bytes(s) for s in sids)
    p = FakePipe([b"\x02" * 20 + struct.pack("<I", 0), members + struct.pack("<I", 0), b"\x00" * 20 + struct.pack("<I", 0)])
    assert rpc.samr_alias_members(p, b"\x03" * 20, 544) == sids
    assert [c[0] for c in p.calls] == [27, 33, 1]
    assert struct.unpack_from("<II", p.calls[0][1], 20) == (0x0004, 544)

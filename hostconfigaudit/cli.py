"""HostConfigAudit — credentialed, read-only review of Windows host hardening.

With a domain account that is a local administrator on the targets (the usual credentialed-scan account), it reads the
registry over the Remote Registry service and the local Administrators group over SAMR — the settings an attacker
checks after landing on a host:

* credential exposure: WDigest clear-text caching, LSA protection (RunAsPPL), Credential Guard, LM hashes, NTLMv1
  (LmCompatibilityLevel), cached domain logons, an autologon password stored in the registry
* local privilege escalation: AlwaysInstallElevated, unquoted service paths, UAC off, remote UAC filtering off
  (LocalAccountTokenFilterPolicy — local admin hashes usable over the network)
* lateral movement aids: LLMNR / NetBIOS name resolution, SMBv1, WinRM Basic / unencrypted, RDP without NLA
* defence: Defender disabled by policy, firewall profiles off, PowerShell script-block logging off
* who is local administrator: broad groups (Domain Users, Authenticated Users, Everyone) are critical

Only reads: registry keys are opened with KEY_READ, SAMR / LSA with list / lookup rights. Values of secrets (the
autologon password) are never read into the output — only their presence."""
from __future__ import annotations

import asyncio

from . import __version__
from . import _core as core
from . import _ldap as L
from . import _msrpc as rpc
from . import _rrp as rrp
from . import _smb as smb

COLUMNS = [("host", "HOST"), ("os", "OS"), ("build", "BUILD"), ("admins", "LOCAL ADMINS"), ("issues", "ISSUES"), ("detail", "DETAIL")]
LSA = r"SYSTEM\CurrentControlSet\Control\Lsa"
WINLOGON = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
POLICIES_SYSTEM = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
BROAD = {"S-1-1-0": "Everyone", "S-1-5-11": "Authenticated Users", "S-1-5-4": "INTERACTIVE", "S-1-5-32-545": "BUILTIN\\Users"}
BROAD_RIDS = {513: "Domain Users", 515: "Domain Computers", 514: "Domain Guests"}
SAFE_DIRS = ("c:\\windows\\", "%systemroot%", "\\systemroot\\", "system32\\", "\\??\\c:\\windows\\")


class Host:
    """What was read from one host."""

    def __init__(self, host: str):
        self.host = host
        self.values: dict = {}
        self.services: list = []                                   # (name, image path, start)
        self.admins: list = []                                     # (sid, name)
        self.errors: list = []

    def v(self, path: str, name: str, default=None):
        return self.values.get((path, name), default)


# value table: (registry path, value name)
READ = [
    (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductName"), (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuild"),
    (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "UBR"), (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "DisplayVersion"),
    (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "InstallationType"),
    (r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential"),
    (LSA, "RunAsPPL"), (LSA, "LsaCfgFlags"), (LSA, "LmCompatibilityLevel"), (LSA, "NoLMHash"), (LSA, "DisableRestrictedAdmin"),
    (r"SYSTEM\CurrentControlSet\Control\DeviceGuard", "EnableVirtualizationBasedSecurity"),
    (r"SOFTWARE\Policies\Microsoft\Windows\DeviceGuard", "LsaCfgFlags"),
    (WINLOGON, "CachedLogonsCount"), (WINLOGON, "AutoAdminLogon"), (WINLOGON, "DefaultUserName"), (WINLOGON, "DefaultDomainName"),
    (r"SOFTWARE\Policies\Microsoft\Windows\Installer", "AlwaysInstallElevated"),
    (POLICIES_SYSTEM, "EnableLUA"), (POLICIES_SYSTEM, "LocalAccountTokenFilterPolicy"), (POLICIES_SYSTEM, "FilterAdministratorToken"),
    (POLICIES_SYSTEM, "ConsentPromptBehaviorAdmin"),
    (r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast"),
    (r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1"),
    (r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "RequireSecuritySignature"),
    (r"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start"),
    (r"SOFTWARE\Policies\Microsoft\Windows\WinRM\Service", "AllowBasic"),
    (r"SOFTWARE\Policies\Microsoft\Windows\WinRM\Service", "AllowUnencryptedTraffic"),
    (r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections"),
    (r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication"),
    (r"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware"),
    (r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring"),
    (r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging"),
    (r"SYSTEM\CurrentControlSet\Services\Spooler", "Start"),
] + [(r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\%s" % p, "EnableFirewall")
     for p in ("DomainProfile", "StandardProfile", "PublicProfile")] + [
    (r"SOFTWARE\Policies\Microsoft\WindowsFirewall\%s" % p, "EnableFirewall") for p in ("DomainProfile", "PrivateProfile", "PublicProfile")]
PRESENCE_ONLY = {(WINLOGON, "DefaultPassword")}                    # secrets: only whether they exist


def connect(host: str, args):
    cr = L.creds_from_args(args)
    c = smb.SMB2(host, 445, args.timeout)
    c.negotiate((0x0202, 0x0210, 0x0300, 0x0302, 0x0311))
    c.login(cr.user, cr.password, cr.domain, cr.nthash)
    c.enable_signing()
    return c


def read_host(host: str, args) -> Host:
    h = Host(host)
    try:
        c = connect(host, args)
    except (OSError, ConnectionError, ValueError, smb.SMBError) as e:
        h.errors.append("SMB login: %s" % e)
        return h
    try:
        try:
            reg = rrp.Registry(c)
        except (OSError, ConnectionError, smb.SMBError, rpc.RPCError, rrp.RegError) as e:
            h.errors.append("remote registry: %s" % e)
            reg = None
        if reg:
            try:
                for path, name in READ:
                    try:
                        val = reg.get(path, name)
                    except rrp.RegError as e:
                        if e.code != rrp.ERROR_FILE_NOT_FOUND:
                            h.errors.append("%s\\%s: %s" % (path, name, e))
                        continue
                    if val is not None:
                        h.values[(path, name)] = val
                for path, name in PRESENCE_ONLY:
                    try:
                        val = reg.get(path, name)
                        if val:
                            h.values[(path, name)] = "(present)"
                    except rrp.RegError:
                        pass
                if not args.no_services:
                    base = r"SYSTEM\CurrentControlSet\Services"
                    for svc in reg.subkeys(base, args.max_services):
                        try:
                            img = reg.get(base + "\\" + svc, "ImagePath")
                            start = reg.get(base + "\\" + svc, "Start")
                        except rrp.RegError:
                            continue
                        if isinstance(img, str) and img:
                            h.services.append((svc, img, start))
            except (OSError, ConnectionError, smb.SMBError, rpc.RPCError) as e:
                h.errors.append("registry: %s" % e)
            finally:
                try:
                    reg.close()
                except Exception:
                    pass
        try:
            h.admins = local_admins(c)
        except (OSError, ConnectionError, smb.SMBError, rpc.RPCError, ValueError, IndexError) as e:
            h.errors.append("local administrators (SAMR): %s" % e)
    finally:
        c.close()
    return h


def local_admins(c) -> list:
    p = rpc.Pipe(c, "samr", "12345778-1234-abcd-ef00-0123456789ac", 1)
    try:
        sh = rpc.samr_connect(p)
        dh = rpc.samr_open_domain(p, sh, "S-1-5-32", 0x0200)
        sids = rpc.samr_alias_members(p, dh, 544)
        rpc.samr_close(p, dh)
        rpc.samr_close(p, sh)
    finally:
        p.close()
    names = {}
    if sids:
        lp = rpc.Pipe(c, "lsarpc", "12345778-1234-abcd-ef00-0123456789ab", 0)
        try:
            lh = rpc.lsa_open(lp)
            names = rpc.lsa_lookup_sids(lp, lh, sids)
            rpc.lsa_close(lp, lh)
        finally:
            lp.close()
    return [(s, names.get(s, ("", ""))[0]) for s in sids]


# --------------------------------------------------------------------------- judging

def unquoted(path: str) -> bool:
    """An ImagePath with a space before the executable, not quoted, outside the Windows directory."""
    p = path.strip()
    if not p or p.startswith('"'):
        return False
    low = p.lower()
    if any(low.startswith(d) for d in SAFE_DIRS):
        return False
    exe = low.find(".exe")
    head = p[:exe + 4] if exe > 0 else p.split(" -")[0].split(" /")[0]
    return " " in head


def judge(h: Host) -> tuple[dict, list]:
    out = []
    name = h.host

    def add(check, title, sev, detail, ev, fix):
        out.append(core.Finding(name, 445, check, title, sev, detail, ev, fix))

    v = h.v
    os_name = v(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductName", "")
    build = v(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuild", "")
    ubr = v(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "UBR")
    server = "server" in (v(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "InstallationType", "") or os_name).lower()
    windows = bool(os_name)          # a Windows registry was read (Samba and other SMB servers have no ProductName)

    if v(r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential") == 1:
        add("host-wdigest", "WDigest keeps clear-text passwords in memory", "high",
            "UseLogonCredential = 1: LSASS stores the clear-text password of every interactive logon; anyone who dumps LSASS "
            "on this host gets passwords, not just hashes.", {"UseLogonCredential": 1},
            "Set HKLM\\...\\WDigest\\UseLogonCredential to 0 (GPO: MS Security Guide 'WDigest Authentication' disabled).")
    ppl = v(LSA, "RunAsPPL")
    cg = v(LSA, "LsaCfgFlags") or v(r"SOFTWARE\Policies\Microsoft\Windows\DeviceGuard", "LsaCfgFlags")
    if windows and ppl not in (1, 2) and not cg:
        add("host-no-lsa-protection", "LSASS runs without protection (no RunAsPPL, no Credential Guard)", "medium",
            "Neither LSA protection nor Credential Guard is configured: with local administrator rights any tool can read "
            "LSASS memory and the credentials of everyone who logged on.", {"RunAsPPL": ppl, "LsaCfgFlags": cg},
            "Enable LSA protection (RunAsPPL = 1) and Credential Guard where the hardware supports it.")
    lm = v(LSA, "LmCompatibilityLevel")
    if lm is not None and lm < 3:
        add("host-ntlmv1", "NTLMv1 / LM allowed (LmCompatibilityLevel %d)" % lm, "high",
            "The host sends LM / NTLMv1 responses, which are cracked to the NT hash regardless of password strength.",
            {"LmCompatibilityLevel": lm}, "LmCompatibilityLevel = 5 (send NTLMv2 only, refuse LM & NTLM).")
    if v(LSA, "NoLMHash") == 0:
        add("host-lm-hash", "LM hashes are stored", "medium", "NoLMHash = 0: passwords set from now on keep a LM hash in the SAM.",
            {"NoLMHash": 0}, "NoLMHash = 1, then change the passwords.")
    cached = v(WINLOGON, "CachedLogonsCount")
    try:
        cached_n = int(cached) if cached is not None else None
    except (TypeError, ValueError):
        cached_n = None
    if cached_n is not None and cached_n > 4 and server:
        add("host-cached-logons", "%d cached domain logons on a server" % cached_n, "low",
            "Cached domain credentials (DCC2) of the last %d users are kept; they are cracked offline after a compromise." % cached_n,
            {"CachedLogonsCount": cached_n}, "On servers set CachedLogonsCount to 0-2.")
    if v(WINLOGON, "DefaultPassword"):
        add("host-autologon-password", "Autologon password stored in the registry", "critical",
            "Winlogon\\DefaultPassword exists (user %s\\%s, AutoAdminLogon %s): the password is readable in clear text by any "
            "administrator and by anyone with remote registry access. Its value was not read." % (
                v(WINLOGON, "DefaultDomainName", ""), v(WINLOGON, "DefaultUserName", ""), v(WINLOGON, "AutoAdminLogon", "?")),
            {"DefaultUserName": v(WINLOGON, "DefaultUserName", ""), "AutoAdminLogon": v(WINLOGON, "AutoAdminLogon", "")},
            "Remove DefaultPassword; if autologon is required use Sysinternals Autologon (LSA secret) with a low-privilege account.")
    if v(r"SOFTWARE\Policies\Microsoft\Windows\Installer", "AlwaysInstallElevated") == 1:
        add("host-always-install-elevated", "AlwaysInstallElevated is enabled (machine policy)", "high",
            "Any user who also has the user-side policy set installs MSI packages as SYSTEM — a one-step privilege escalation.",
            {"AlwaysInstallElevated": 1}, "Disable 'Always install with elevated privileges' in both computer and user policy.")
    if v(POLICIES_SYSTEM, "EnableLUA") == 0:
        add("host-uac-off", "UAC is disabled", "high", "EnableLUA = 0: every administrator process runs fully elevated.",
            {"EnableLUA": 0}, "EnableLUA = 1.")
    if v(POLICIES_SYSTEM, "LocalAccountTokenFilterPolicy") == 1:
        add("host-remote-uac-off", "Remote UAC filtering disabled (LocalAccountTokenFilterPolicy = 1)", "medium",
            "Local administrator accounts get full rights over the network: a local admin hash reused on several hosts gives "
            "remote code execution on all of them (pass-the-hash).", {"LocalAccountTokenFilterPolicy": 1},
            "Set it to 0, deploy LAPS, deny network logon to local accounts (S-1-5-113).")
    if windows and v(r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast") != 0:
        add("host-llmnr", "LLMNR is not disabled by policy", "medium",
            "Without the 'Turn off multicast name resolution' policy the host answers spoofed LLMNR replies and sends its "
            "credentials to whoever answers.", {"EnableMulticast": v(r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast")},
            "GPO: Computer Configuration > DNS Client > Turn off multicast name resolution = Enabled.")
    smb1 = v(r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1")
    mrx = v(r"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start")
    if smb1 == 1 or (mrx is not None and mrx != 4):
        add("host-smb1", "SMBv1 enabled", "high", "SMBv1 server (SMB1 = %s) or client driver (mrxsmb10 start %s) is enabled." % (smb1, mrx),
            {"SMB1": smb1, "mrxsmb10_start": mrx}, "Remove the SMB 1.0/CIFS feature.")
    if v(r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "RequireSecuritySignature") == 0 and not \
            any(x in os_name for x in ("Domain Controller",)):
        add("host-smb-signing", "SMB signing not required", "medium",
            "RequireSecuritySignature = 0: NTLM authentication to this host can be relayed.", {"RequireSecuritySignature": 0},
            "Microsoft network server: Digitally sign communications (always) = Enabled.")
    if v(r"SOFTWARE\Policies\Microsoft\Windows\WinRM\Service", "AllowBasic") == 1 or \
            v(r"SOFTWARE\Policies\Microsoft\Windows\WinRM\Service", "AllowUnencryptedTraffic") == 1:
        add("host-winrm-weak", "WinRM allows Basic authentication or unencrypted traffic", "high",
            "Credentials and commands can cross the network in clear text.", {}, "Disable Basic and unencrypted WinRM.")
    if v(r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections") == 0 and \
            v(r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication") == 0:
        add("host-rdp-no-nla", "RDP enabled without Network Level Authentication", "medium",
            "The logon screen is reachable before authentication (pre-auth RDP vulnerabilities, user enumeration).",
            {"UserAuthentication": 0}, "Require NLA.")
    if v(r"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware") == 1 or \
            v(r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring") == 1:
        add("host-defender-off", "Microsoft Defender disabled by policy", "high",
            "Defender (or its real-time protection) is turned off by policy; check that another EDR covers the host.",
            {}, "Remove the policy or confirm third-party protection.")
    off = [p.split("\\")[-1] for p, n in [(k[0], k[1]) for k in h.values] if n == "EnableFirewall" and h.values[(p, n)] == 0]
    if off:
        add("host-firewall-off", "Windows Firewall off: %s" % ", ".join(sorted(set(off))), "medium",
            "The firewall profile(s) %s are disabled." % ", ".join(sorted(set(off))), {"profiles": sorted(set(off))},
            "Enable all profiles; manage exceptions by GPO.")
    if windows and v(r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging") != 1:
        add("host-no-ps-logging", "PowerShell script-block logging not enabled", "low",
            "Malicious PowerShell leaves no script content in the event log.", {}, "Enable script-block logging by GPO.")
    if server and v(r"SYSTEM\CurrentControlSet\Services\Spooler", "Start") == 2:
        add("host-spooler", "Print Spooler set to start automatically on a server", "low",
            "The spooler enables authentication coercion (PrinterBug) and has a long CVE history.", {"Start": 2},
            "Disable the spooler on servers that do not print (especially domain controllers).")
    uq = [(s, img) for s, img, start in h.services if unquoted(img) and start in (0, 1, 2, 3)]
    if uq:
        add("host-unquoted-service-path", "%d service(s) with an unquoted path containing spaces" % len(uq), "medium",
            "Unquoted image paths (%s): if a user can write to a parent folder, the service runs their program as its account." % (
                "; ".join("%s: %s" % x for x in uq[:5])), {"services": [{"name": s, "path": p} for s, p in uq[:50]]},
            "Quote the ImagePath of each service and check the folder permissions.")
    broad = []
    for sid, nm in h.admins:
        rid = int(sid.rsplit("-", 1)[1]) if sid.count("-") > 3 else 0
        if sid in BROAD or (sid.startswith("S-1-5-21-") and rid in BROAD_RIDS):
            broad.append(nm or BROAD.get(sid) or BROAD_RIDS.get(rid) or sid)
    if broad:
        add("host-broad-local-admin", "Broad group(s) in the local Administrators group: %s" % ", ".join(broad), "critical",
            "%s are local administrators: every member can take the host over and read the credentials logged on to it." % ", ".join(broad),
            {"administrators": [{"sid": s, "name": n} for s, n in h.admins]}, "Remove them; use a dedicated admin group per tier.")
    row = {"host": h.host, "os": os_name or ("?" if h.errors else ""), "build": "%s%s" % (build, ".%s" % ubr if ubr is not None else ""),
           "admins": ", ".join(n or s for s, n in h.admins[:6]) + (" …" if len(h.admins) > 6 else ""),
           "issues": len(out), "detail": "; ".join(h.errors[:2]) if h.errors else
           ("" if windows or not h.values and not h.services else "not a Windows registry (Samba / NAS): registry checks skipped")}
    return row, out


async def run(args) -> int:
    if not args.user:
        raise core.TargetError("HostConfigAudit needs credentials of an account that is local administrator on the targets (-u)")
    report = core.Report("hostconfigaudit", __version__)
    targets = core.build_targets(args, services=("microsoft-ds", "smb"), ports=(445,))
    report.targets = len(targets)
    sem = asyncio.Semaphore(min(args.concurrency, 16))

    async def one(t):
        async with sem:
            return judge(await asyncio.to_thread(read_host, t.host, args))

    for coro in asyncio.as_completed([one(t) for t in targets]):
        row, findings = await coro
        report.results.append(row)
        report.findings += findings
    report.results.sort(key=lambda r: r["host"])
    core.write_report(report, args, COLUMNS)
    return 0


def parser():
    p = core.base_parser("hostconfigaudit", "Credentialed, read-only review of Windows host hardening over Remote Registry and SAMR: "
                         "WDigest, LSA protection, NTLMv1, autologon passwords, AlwaysInstallElevated, unquoted service paths, "
                         "UAC, LLMNR, SMBv1, WinRM, RDP NLA, Defender, firewall, local administrators.", __version__,
                         epilog="examples:\n  hostconfigaudit --from scan.json -u auditor -p '...' -d corp.local\n"
                                "  hostconfigaudit 10.0.0.20-40 -u auditor -H <nthash> -d corp -o hosts.json")
    from . import _ad
    _ad.add_auth_args(p)
    g = p.add_argument_group("options")
    g.add_argument("--no-services", action="store_true", help="skip the service enumeration (unquoted paths)")
    g.add_argument("--max-services", type=int, default=1500, metavar="N", help="services read at most per host (default %(default)s)")
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)

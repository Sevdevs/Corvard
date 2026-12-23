"""Memory findings: well-established Windows triage heuristics (the kind
taught as "know normal, find evil"), each explained in plain language so a
reviewer can see why it was raised and weigh it.

Tiers mirror Elucetic Offense: P1 investigate now, P2 investigate soon, P3 review,
P4 note. These are leads for an examiner, not verdicts.
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import ipaddress
import re

_EPOCH = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)

TIER_LABEL = {"P1": "Investigate now", "P2": "Investigate soon", "P3": "Review", "P4": "Note"}

SYSTEM_BINARIES = {
    "svchost.exe", "lsass.exe", "services.exe", "csrss.exe", "smss.exe", "wininit.exe", "winlogon.exe",
    "spoolsv.exe", "taskhostw.exe", "lsaiso.exe", "dllhost.exe", "conhost.exe", "runtimebroker.exe",
}
IMITATED = SYSTEM_BINARIES | {"explorer.exe", "rundll32.exe", "userinit.exe", "dwm.exe", "msmpeng.exe"}
# Real Windows names that sit one character from another (e.g. Windows 7's
# taskhost.exe vs taskhostw.exe): never flagged as imitations.
LEGIT_NEAR_MISSES = {"taskhost.exe", "taskhostex.exe", "lsm.exe"}
EXPECTED_PARENT = {
    "lsass.exe": {"wininit.exe"},
    "lsaiso.exe": {"wininit.exe"},
    "services.exe": {"wininit.exe"},
    "svchost.exe": {"services.exe"},
    "spoolsv.exe": {"services.exe"},
    "taskhostw.exe": {"svchost.exe"},
    "runtimebroker.exe": {"svchost.exe"},
    "smss.exe": {"system", "smss.exe"},
}
SINGLETONS = {"lsass.exe", "services.exe", "wininit.exe", "lsaiso.exe"}
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "mspub.exe",
          "onenote.exe", "visio.exe", "acrord32.exe", "acrobat.exe"}
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
          "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "wmic.exe", "msbuild.exe", "installutil.exe"}
LOLBINS = SHELLS | {"regasm.exe", "regsvcs.exe", "msiexec.exe", "odbcconf.exe", "forfiles.exe"}
JIT_HOSTS = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "msmpeng.exe",
             "msedgewebview2.exe", "teams.exe", "ms-teams.exe", "msteams.exe", "slack.exe", "discord.exe", "code.exe",
             "node.exe", "electron.exe", "java.exe", "javaw.exe", "w3wp.exe", "dotnet.exe", "steamwebhelper.exe",
             "spotify.exe", "searchhost.exe", "widgets.exe"}
# .NET hosts that are also favourite shellcode loaders: reported with that caveat.
DOTNET_SHELLS = {"powershell.exe", "pwsh.exe", "powershell_ise.exe"}
# Injected shellcode is a handful of regions; hundreds are a runtime compiler
# (.NET, JavaScript) at work.
JIT_REGION_PATTERN = 50
USER_WRITABLE = ("\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\users\\public\\", "\\$recycle.bin\\",
                 "\\downloads\\", "\\perflogs\\")

_ENC = re.compile(r"(?i)(?:^|\s)[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedcommand)\s+([A-Za-z0-9+/=]{16,})")
_PS_MARKERS = [
    (re.compile(r"(?i)[-/]w(?:indowstyle)?\s+h(?:idden)?\b"), "runs with a hidden window"),
    (re.compile(r"(?i)[-/]nop(?:rofile)?\b"), "skips the user's PowerShell profile"),
    (re.compile(r"(?i)[-/]ex(?:ecutionpolicy)?\s+bypass\b"), "bypasses the execution policy"),
    (re.compile(r"(?i)\b(?:iex|invoke-expression)\b"), "executes a string as code (Invoke-Expression)"),
    (re.compile(r"(?i)downloadstring|downloadfile|invoke-webrequest|net\.webclient|\biwr\b"), "downloads content from the network"),
    (re.compile(r"(?i)frombase64string"), "decodes Base64 at runtime"),
]


def _lname(p) -> str:
    return (p.get("name") or "").lower()


def _norm_path(path: str) -> str:
    p = (path or "").lower().replace("/", "\\")
    p = p.replace("\\??\\", "").replace("\\systemroot\\", "c:\\windows\\")
    if p.startswith("\\device\\harddiskvolume"):
        p = "c:" + p[p.find("\\", len("\\device\\")) :]
    return p


def _is_global(addr: str) -> bool:
    try:
        return ipaddress.ip_address((addr or "").strip("[]")).is_global
    except ValueError:
        return False


def _osa(a: str, b: str) -> int:
    """Optimal string alignment distance (Levenshtein + adjacent swaps)."""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[len(a)][len(b)]


def _plausible(p) -> bool:
    """psscan can surface garbage from freed pool memory; drop rows that cannot
    be a real process (Windows PIDs are multiples of 4, names are printable)."""
    name = p.get("name") or ""
    pid = p.get("pid")
    return (isinstance(pid, int) and 0 < pid < (1 << 24) and pid % 4 == 0
            and bool(name) and name.isprintable() and len(name) <= 64)


def _decode_ps(b64: str) -> str:
    try:
        raw = base64.b64decode(b64 + "=" * (-len(b64) % 4), validate=False)
    except (binascii.Error, ValueError):
        return ""
    for enc in ("utf-16-le", "utf-8"):
        try:
            txt = raw.decode(enc)
            if txt and sum(ch.isprintable() or ch in "\r\n\t" for ch in txt) / len(txt) > 0.9:
                return txt[:600]
        except UnicodeDecodeError:
            continue
    return ""


def _f(rule, tier, score, severity, title, description, reasons, proc=None, **details):
    out = {"rule": rule, "tier": tier, "score": score, "severity": severity, "title": title,
           "description": description, "reasons": reasons, "details": details, "pid": None}
    if proc is not None:
        out["pid"] = proc.get("pid")
        out["details"] = {"process": proc.get("name"), "pid": proc.get("pid"), "ppid": proc.get("ppid"),
                          "path": proc.get("path") or "", "cmdline": proc.get("cmdline") or "", **details}
    return out


_SMEAR_GRACE = dt.timedelta(minutes=2)


def _is(name: str, names: set[str]) -> bool:
    """Process name in a set, allowing for Volatility's 14-character names."""
    n = (name or "").lower()
    return n in names or (len(n) >= 14 and any(h.startswith(n) for h in names))


def _iso(t) -> str:
    return t.strftime("%Y-%m-%d %H:%M:%S UTC") if hasattr(t, "strftime") else str(t)


def evaluate(processes: list[dict], connections: list[dict], injections: list[dict],
             capture_start: dt.datetime | None = None, capture_end: dt.datetime | None = None) -> list[dict]:
    """capture_start: the system clock in the image (KUSER_SHARED_DATA), copied
    as the capture ran; capture_end: when the acquisition tool finished."""
    findings: list[dict] = []
    procs = [p for p in processes if _plausible(p)]
    active = [p for p in procs if p.get("in_pslist") and not p.get("exit_time")]
    by_pid: dict[int, list[dict]] = {}
    for p in procs:
        by_pid.setdefault(p["pid"], []).append(p)

    def parent_of(child):
        """The parent process, guarding against PID reuse: a candidate created
        after the child cannot be its parent."""
        ppid = child.get("ppid")
        if ppid is None:
            return None
        cands = [c for c in by_pid.get(ppid, []) if c is not child]
        ct = child.get("create_time")
        if ct:
            cands = [c for c in cands if not c.get("create_time") or c["create_time"] <= ct]
        return max(cands, key=lambda c: (c.get("create_time") is not None, c.get("create_time") or _EPOCH)) if cands else None

    ext_conns: dict[int, list[dict]] = {}
    for c in connections:
        if c.get("pid") is not None and _is_global(c.get("foreign_addr")):
            ext_conns.setdefault(c["pid"], []).append(c)

    # 1. Hidden processes (DKOM): found by pool scanning, absent from the active list, still running.
    #    A live capture copies memory over minutes: a process started after the
    #    copy began can be missing from the (already copied) active list while
    #    its process record is copied later. That is memory smear, not hiding.
    for p in procs:
        if p.get("in_psscan") and not p.get("in_pslist") and not p.get("exit_time"):
            ct = p.get("create_time")
            if capture_start and ct and ct >= capture_start and (capture_end is None or ct <= capture_end + _SMEAR_GRACE):
                findings.append(_f(
                    "started_during_capture", "P4", 20, "low", f"Process started while memory was being captured: {p['name']}",
                    "This process appears only in the memory scan because it started after the capture had begun.",
                    [f"Created {_iso(ct)}, after the capture started at {_iso(capture_start)}"
                     + (f" and before it finished at {_iso(capture_end)}" if capture_end else ""),
                     "A live capture copies memory over several minutes, so the active process list was copied before "
                     "this process existed (memory smear); this is not a sign of hiding"], p))
                continue
            findings.append(_f(
                "hidden_process", "P1", 95, "high", f"Process hidden from the active process list: {p['name']}",
                "This process exists in memory but is missing from the list Windows uses to track running processes.",
                ["Found by scanning raw memory (psscan) but absent from the kernel's active process list (pslist)",
                 "Unlinking a process from that list (DKOM) is a rootkit technique for hiding it",
                 "It has no exit time, so it was still running when memory was captured"], p))

    # 2. Injected code (malfind), one finding per process.
    inj_by_pid: dict[int, list[dict]] = {}
    for inj in injections:
        inj_by_pid.setdefault(inj["pid"], []).append(inj)
    for pid, regions in inj_by_pid.items():
        name = regions[0].get("process") or ""
        proc = next((p for p in active if p["pid"] == pid), None) or {"pid": pid, "name": name}
        mz = [r for r in regions if r.get("has_mz")]
        jit = _is(name, JIT_HOSTS)
        dotnet_shell = _is(name, DOTNET_SHELLS)
        where = ", ".join(r['start'] for r in regions[:5] if r.get('start'))
        if mz:
            findings.append(_f(
                "injected_pe", "P1", 92, "critical", f"Executable injected into {name} (PID {pid})",
                "Private memory in this process holds a Windows executable that was not loaded from a file on disk.",
                [f"{len(mz)} region(s) are executable and writable, and start with an 'MZ' executable header",
                 "Legitimate programs are loaded from files on disk; executables living only in private memory are a hallmark of process injection or reflective loading",
                 f"Regions: {where}"], proc, regions=len(regions)))
        elif dotnet_shell:
            findings.append(_f(
                "injected_code_dotnet", "P3", 50, "medium", f"Executable private memory in {name} (PID {pid})",
                "PowerShell runs on .NET, which compiles code at runtime and creates writable, executable memory.",
                [f"{len(regions)} region(s) are writable and executable",
                 "Normal for PowerShell, but PowerShell is also a common way to load shellcode: check its command line, "
                 "parent process and the PowerShell history",
                 f"Command line: {proc.get('cmdline') or 'not recorded'}"], proc, regions=len(regions)))
        elif len(regions) >= JIT_REGION_PATTERN:
            findings.append(_f(
                "injected_code_jit", "P3", 45, "medium", f"Executable private memory in {name} (PID {pid})",
                "Malfind flagged many writable and executable regions, the pattern of a runtime compiler.",
                [f"{len(regions)} region(s) are writable and executable, none with an executable header",
                 "Injected shellcode is usually a handful of regions; hundreds are typical of .NET or JavaScript "
                 "runtimes compiling code, so this is often benign",
                 "Review the disassembly before drawing conclusions"], proc, regions=len(regions)))
        elif jit:
            findings.append(_f(
                "injected_code_jit", "P3", 45, "medium", f"Executable private memory in {name} (PID {pid})",
                "Malfind flagged memory that is both writable and executable in a process that compiles code at runtime.",
                [f"{len(regions)} region(s) are writable and executable",
                 "This process uses a just-in-time (JIT) compiler, which legitimately creates such memory, so this is often benign",
                 "Review the disassembly before drawing conclusions"], proc, regions=len(regions)))
        else:
            findings.append(_f(
                "injected_code", "P2", 75, "high", f"Suspicious executable memory in {name} (PID {pid})",
                "Malfind flagged private memory that is both writable and executable, a common sign of injected shellcode.",
                [f"{len(regions)} region(s) are writable and executable with no file on disk behind them",
                 "Shellcode injected by malware typically lives in exactly this kind of memory",
                 f"Regions: {where}"], proc, regions=len(regions)))

    # 3. Singleton system processes running more than once.
    for name in SINGLETONS:
        inst = [p for p in active if _lname(p) == name]
        if len(inst) > 1:
            pids = ", ".join(str(p["pid"]) for p in inst)
            findings.append(_f(
                "multiple_singleton", "P1", 96, "critical", f"{len(inst)} copies of {name} running (PIDs {pids})",
                f"Windows runs exactly one {name}. Extra copies are a classic way to hide malware in plain sight.",
                [f"Expected one instance of {name}, found {len(inst)}",
                 "Check each copy's parent process and file path to tell the real one from the impostor"],
                inst[-1], pids=[p["pid"] for p in inst]))

    for p in active:
        name, parent = _lname(p), parent_of(p)
        path = _norm_path(p.get("path") or "")

        # 4. Unexpected parent for a core system process.
        if name in EXPECTED_PARENT and parent is not None and _lname(parent) not in EXPECTED_PARENT[name]:
            exp = " or ".join(sorted(EXPECTED_PARENT[name]))
            findings.append(_f(
                "unexpected_parent", "P2", 78, "high", f"{p['name']} started by an unexpected parent ({parent['name']})",
                f"On a healthy system {p['name']} is always started by {exp}.",
                [f"Parent is {parent['name']} (PID {parent['pid']}); expected {exp}",
                 "Malware often names itself after a system process but cannot fake who started it"],
                p, parent=parent["name"]))

        # 5. Name imitating a system binary.
        if name and name not in IMITATED and name not in LEGIT_NEAR_MISSES:
            target = next((t for t in sorted(IMITATED) if abs(len(t) - len(name)) <= 1 and _osa(name, t) == 1), None)
            if target:
                findings.append(_f(
                    "masquerade_name", "P1", 94, "high", f"{p['name']} imitates the name {target}",
                    f"The process name is one character away from the Windows process {target}.",
                    [f"'{p['name']}' differs from '{target}' by a single character",
                     "Look-alike names are a common trick to blend in with legitimate system processes"],
                    p, imitates=target))

        # 6. System binary running from the wrong folder.
        if name in SYSTEM_BINARIES and path and "\\windows\\system32\\" not in path and "\\windows\\syswow64\\" not in path:
            findings.append(_f(
                "system_binary_wrong_path", "P1", 93, "high", f"{p['name']} running from an unexpected location",
                f"{p['name']} is a Windows system file that only ever runs from C:\\Windows\\System32.",
                [f"Running from {p.get('path')}",
                 "A system process name in any other folder is almost always an impostor"], p))

        # 7. Office or PDF reader spawning a shell or script host.
        if name in SHELLS and parent is not None and _lname(parent) in OFFICE:
            net = ext_conns.get(p["pid"], [])
            reasons = [f"{parent['name']} (PID {parent['pid']}) started {p['name']}",
                       "Documents launching command interpreters is the typical first step of a malicious macro or exploit"]
            if net:
                reasons.append(f"The child also connects to {net[0]['foreign_addr']}:{net[0]['foreign_port']}")
            findings.append(_f(
                "office_spawned_shell", "P1" if net else "P2", 90 if net else 82, "high",
                f"{parent['name']} started {p['name']}",
                "A document application launched a command interpreter or script host.", reasons,
                p, parent=parent["name"]))

        # 8. Encoded or evasive PowerShell.
        cmd = p.get("cmdline") or ""
        if name in ("powershell.exe", "pwsh.exe") and cmd:
            reasons, decoded = [], ""
            m = _ENC.search(cmd)
            if m:
                reasons.append("passes its command Base64-encoded (-EncodedCommand), hiding what it runs")
                decoded = _decode_ps(m.group(1))
            reasons += [why for rx, why in _PS_MARKERS if rx.search(cmd) or (decoded and rx.search(decoded))]
            if m or len(reasons) >= 2:
                findings.append(_f(
                    "suspicious_powershell", "P2", 80, "high", f"PowerShell launched with an obfuscated command (PID {p['pid']})",
                    "PowerShell was started in a way commonly used to hide what it is doing.",
                    ["It " + r for r in reasons], p, decoded=decoded))

        # 9. Living-off-the-land binary talking to the internet.
        if name in LOLBINS and ext_conns.get(p["pid"]):
            c = ext_conns[p["pid"]][0]
            findings.append(_f(
                "lolbin_network", "P2", 72, "high",
                f"{p['name']} connected to {c['foreign_addr']}:{c['foreign_port']}",
                f"{p['name']} is a built-in Windows tool that attackers abuse to download or run code; here it has an internet connection.",
                [f"{len(ext_conns[p['pid']])} connection(s) to public addresses",
                 f"First: {c.get('proto', '')} {c['foreign_addr']}:{c['foreign_port']} ({c.get('state') or 'no state'})"],
                p, remote=f"{c['foreign_addr']}:{c['foreign_port']}"))

        # 10. Running out of a temporary or public folder.
        if path and any(seg in path for seg in USER_WRITABLE):
            findings.append(_f(
                "user_writable_path", "P3", 50, "medium", f"{p['name']} running from a temporary or public folder",
                "Programs rarely run from these folders; malware often does, because any user can write there.",
                [f"Path: {p.get('path')}"], p))

    findings.sort(key=lambda f: (-f["score"], f["title"]))
    return findings

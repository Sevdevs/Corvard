"""Windows artefacts from disk images and triage collections: which Dissect
functions Elucetic runs, how each record becomes one row, and the rules that
turn artefacts into ranked findings."""

from __future__ import annotations

import datetime as dt
import ipaddress
import re
from collections import defaultdict
from urllib.parse import urlparse

from .rules import IMITATED, LEGIT_NEAR_MISSES, _osa

# (Dissect function, category). Order is the order they run in.
PLUGINS = [
    ("runkeys", "persistence"),
    ("services", "persistence"),
    ("tasks", "persistence"),
    ("cim.consumerbindings", "persistence"),
    ("prefetch", "execution"),
    ("amcache.files", "execution"),
    ("amcache.application_files", "execution"),
    ("shimcache", "execution"),
    ("bam", "execution"),
    ("userassist", "execution"),
    ("powershell_history", "user_activity"),
    ("browser.history", "user_activity"),
    ("browser.downloads", "user_activity"),
    ("lnk", "user_activity"),
    ("recyclebin", "user_activity"),
    ("usb", "devices"),
    ("users", "accounts"),
    ("defender.quarantine", "security"),
    ("defender.exclusions", "security"),
    ("remoteaccess.logs", "remote_access"),
]
CATEGORY_LABEL = {
    "persistence": "Persistence", "execution": "Program execution", "user_activity": "User activity",
    "devices": "Devices", "accounts": "Accounts", "security": "Security tools", "remote_access": "Remote access",
}
ROW_CAP = 50000  # per function; beyond this the raw output file keeps the rest

_EPOCH_FLOOR = dt.datetime(1980, 1, 1, tzinfo=dt.timezone.utc)


def _ts(v) -> dt.datetime | None:
    if not v:
        return None
    try:
        t = dt.datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    t = t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)
    return None if t < _EPOCH_FLOOR else t  # 1601/1970 "zero" timestamps mean "unknown"


def _s(v) -> str:
    if v is None:
        return ""
    if isinstance(v, dict) and "executable" in v:  # Dissect "command" type
        args = v.get("args") or []
        return " ".join([str(v.get("executable") or "")] + [str(a) for a in args]).strip()
    return str(v)


def _user(r: dict) -> str:
    return str(r.get("username") or "")


def _row(kind, category, ts, summary, *, path="", user="", details=None):
    return {"kind": kind, "category": category, "ts": ts, "summary": str(summary)[:500], "path": str(path or "")[:1000],
            "user": str(user or "")[:120], "details": details or {}}


def normalise(function: str, category: str, records: list[dict]) -> list[dict]:
    """Dissect records -> artefact rows (kind, category, ts, summary, path, user, details)."""
    out: list[dict] = []
    if function == "tasks":
        tasks, actions = {}, defaultdict(list)
        for r in records:
            if r["_rtype"] == "filesystem/windows/task":
                tasks[r.get("uri")] = r
            elif r["_rtype"] == "filesystem/windows/task/action":
                actions[r.get("uri")].append(r)
        for uri, t in tasks.items():
            cmds = [(_s(a.get("command")) + " " + _s(a.get("arguments"))).strip() for a in actions.get(uri, [])
                    if a.get("command")]
            command = "; ".join(cmds) or "(no command action)"
            out.append(_row("task", category, _ts(t.get("date")), f"Scheduled task {uri}: {command}",
                            path=(actions.get(uri) or [{}])[0].get("command") or "", user=t.get("author") or "",
                            details={"uri": uri, "command": command, "author": t.get("author"), "enabled": t.get("enabled"),
                                     "hidden": t.get("hidden"), "run_level": t.get("run_level"), "run_as": t.get("user_id"),
                                     "last_run": t.get("last_run_date"), "task_file": t.get("task_path")}))
        return out
    if function == "prefetch":
        seen = set()
        for r in records:  # one record per loaded file per run: keep one per run
            key = (r.get("prefetch"), r.get("ts"))
            if key in seen:
                continue
            seen.add(key)
            out.append(_row("prefetch", category, _ts(r.get("ts")),
                            f"{r.get('filename')} ran (run count {r.get('runcount')})", path=r.get("filename"),
                            details={"prefetch_file": r.get("prefetch"), "run_count": r.get("runcount")}))
        return out
    for r in records:
        u = _user(r)
        if function == "runkeys":
            cmd = _s(r.get("command"))
            out.append(_row("run_key", category, _ts(r.get("ts")), f"Run key {r.get('name')}: {cmd}",
                            path=(r.get("command") or {}).get("executable") if isinstance(r.get("command"), dict) else cmd,
                            user=u, details={"name": r.get("name"), "command": cmd, "key": r.get("key")}))
        elif function == "services":
            img = _s(r.get("imagepath"))
            cmd = (img + " " + _s(r.get("imagepath_args"))).strip()
            out.append(_row("service", category, _ts(r.get("ts")), f"Service {r.get('name')}: {cmd or _s(r.get('servicedll'))}"
                            f" ({r.get('start') or 'start unknown'})", path=img,
                            details={"name": r.get("name"), "display_name": r.get("displayname"), "command": cmd,
                                     "service_dll": r.get("servicedll"), "start": r.get("start"), "type": r.get("type"),
                                     "account": r.get("objectname")}))
        elif function == "cim.consumerbindings":
            out.append(_row("wmi_consumer", category, _ts(r.get("ts")), f"WMI event consumer: {_s(r.get('commandlinetemplate') or r.get('scripttext') or r.get('consumer'))[:300]}",
                            details={k: _s(v) for k, v in r.items() if not k.startswith("_") and v not in (None, "")}))
        elif function in ("amcache.files", "amcache.application_files"):
            path = _s(r.get("path") or r.get("lower_case_long_path"))
            if not path:
                continue
            digest = r.get("digest") or {}
            out.append(_row("amcache", category, _ts(r.get("last_modified_store_timestamp") or r.get("mtime_regf")),
                            f"Amcache: {path}", path=path,
                            details={"sha1": digest.get("sha1") if isinstance(digest, dict) else None,
                                     "first_seen_registry": r.get("mtime_regf")}))
        elif function == "shimcache":
            path = _s(r.get("path"))
            if not path or path == ".":
                continue
            out.append(_row("shimcache", category, _ts(r.get("last_modified")), f"Shimcache: {path}", path=path,
                            details={"position": r.get("index")}))
        elif function == "bam":
            out.append(_row("bam", category, _ts(r.get("ts")), f"BAM: {_s(r.get('path'))}", path=_s(r.get("path")), user=u))
        elif function == "userassist":
            out.append(_row("userassist", category, _ts(r.get("ts")),
                            f"{u or 'User'} opened {_s(r.get('path'))} ({r.get('number_of_executions')} times)",
                            path=_s(r.get("path")), user=u, details={"executions": r.get("number_of_executions")}))
        elif function == "powershell_history":
            out.append(_row("powershell", category, None, f"PowerShell ({u}): {r.get('command')}", user=u,
                            details={"command": r.get("command"), "order": r.get("order"),
                                     "history_file_modified": r.get("mtime"), "source": _s(r.get("source"))}))
        elif function == "browser.history":
            out.append(_row("web_visit", category, _ts(r.get("ts")), f"{r.get('browser')}: {r.get('url')}"
                            + (f" ({r.get('title')})" if r.get("title") else ""), path=r.get("url"), user=u,
                            details={"browser": r.get("browser"), "title": r.get("title"), "visits": r.get("visit_count"),
                                     "from_url": r.get("from_url")}))
        elif function == "browser.downloads":
            out.append(_row("download", category, _ts(r.get("ts_start")),
                            f"{r.get('browser')} downloaded {_s(r.get('path'))} from {r.get('url')}", path=_s(r.get("path")),
                            user=u, details={"url": r.get("url"), "tab_url": r.get("tab_url"), "size": r.get("size"),
                                             "state": r.get("state"), "mime_type": r.get("mime_type")}))
        elif function == "lnk":
            target = _s(r.get("local_base_path") or r.get("lnk_full_path"))
            out.append(_row("lnk", category, _ts(r.get("target_mtime") or r.get("lnk_mtime")), f"Shortcut to {target}",
                            path=target, details={"lnk_file": _s(r.get("lnk_path")), "arguments": r.get("lnk_arguments"),
                                                  "machine_id": r.get("machine_id")}))
        elif function == "recyclebin":
            out.append(_row("recycled", category, _ts(r.get("ts")), f"Deleted: {_s(r.get('deleted_path'))}",
                            path=_s(r.get("deleted_path")), user=u, details={"size": r.get("filesize")}))
        elif function == "usb":
            name = r.get("friendly_name") or f"{r.get('vendor') or ''} {r.get('product') or ''}".strip()
            vols = r.get("volumes") or []
            out.append(_row("usb", category, _ts(r.get("last_insert") or r.get("first_insert")),
                            f"USB {r.get('type') or 'device'}: {name}" + (f" (volume {', '.join(vols)})" if vols else ""),
                            details={"serial": r.get("serial"), "vendor": r.get("vendor"), "product": r.get("product"),
                                     "volumes": vols, "drive_letters": [m for m in (r.get("mounts") or []) if len(m) == 2],
                                     "first_insert": r.get("first_insert"), "last_insert": r.get("last_insert"),
                                     "last_removal": r.get("last_removal")}))
        elif function == "users":
            out.append(_row("user_account", category, None, f"Account {r.get('name')} ({r.get('sid')})",
                            path=_s(r.get("home")), user=r.get("name"), details={"sid": r.get("sid")}))
        else:  # defender.*, remoteaccess.*: keep every field
            fields = {k: _s(v) for k, v in r.items() if not k.startswith("_") and v not in (None, "", [])}
            ts = next((_ts(r.get(k)) for k in ("ts", "ts_start", "timestamp", "last_modified") if r.get(k)), None)
            label = {"defender.quarantine": "Defender quarantine", "defender.exclusions": "Defender exclusion",
                     "remoteaccess.logs": "Remote access log"}.get(function, function)
            body = fields.get("detection_name") or fields.get("value") or fields.get("message") or fields.get("path") or ""
            out.append(_row(function.replace(".", "_"), category, ts, f"{label}: {body}"[:500],
                            path=fields.get("path", ""), user=u, details=fields))
    return out


# ---- rules ---------------------------------------------------------------------

# Attacker and dual-use tools, by executable name: (label, tier, score).
TOOLS = {
    **{n: ("credential theft tool", "P1", 95) for n in (
        "mimikatz.exe", "mimilib.dll", "mimidrv.sys", "nanodump.exe", "outflank-dumpert.exe", "dumpert.exe",
        "lsassy.exe", "pwdump.exe", "pwdump7.exe", "wce.exe", "gsecdump.exe", "lazagne.exe", "rubeus.exe",
        "kekeo.exe", "safetykatz.exe", "sharpkatz.exe", "sharpdump.exe", "pypykatz.exe")},
    **{n: ("Active Directory reconnaissance tool", "P1", 88) for n in (
        "sharphound.exe", "bloodhound.exe", "adfind.exe", "kerbrute.exe", "seatbelt.exe", "winpeas.exe",
        "winpeasx64.exe", "sharpup.exe", "adrecon.exe")},
    **{n: ("tunnelling or C2 tool", "P1", 90) for n in (
        "chisel.exe", "ngrok.exe", "frpc.exe", "ligolo.exe", "agent.exe.ligolo", "nc.exe", "nc64.exe",
        "ncat.exe", "netcat.exe", "socat.exe", "cobaltstrike.exe", "beacon.exe", "sliver.exe", "meterpreter.exe")},
    **{n: ("data exfiltration tool", "P1", 86) for n in ("rclone.exe", "megasync.exe", "megacmd.exe", "megatools.exe")},
    **{n: ("remote execution tool", "P2", 76) for n in (
        "psexec.exe", "psexec64.exe", "psexesvc.exe", "paexec.exe", "remcom.exe", "wmiexec.exe", "smbexec.exe",
        "crackmapexec.exe", "cme.exe")},
    **{n: ("credential dumping utility", "P2", 74) for n in ("procdump.exe", "procdump64.exe")},
    **{n: ("tunnelling utility", "P2", 70) for n in ("plink.exe",)},
    **{n: ("remote access software", "P3", 52) for n in (
        "anydesk.exe", "teamviewer.exe", "screenconnect.clientservice.exe", "connectwisecontrol.client.exe",
        "atera_agent.exe", "splashtop.exe", "ammyy_admin.exe", "aa_v3.exe", "rustdesk.exe")},
}
# Where malware drops itself. HIGH_RISK places are rarely used by legitimate
# software; the wider set also holds legitimate per-user installs (OneDrive,
# Teams, Chocolatey), so it is reported as a lower-priority summary.
_HIGH_RISK = re.compile(r"(\\(temp|tmp|downloads|users\\public|perflogs|\$recycle\.bin|windows\\tasks|"
                        r"windows\\debug|intel|recovery)\\|^[a-z]:\\[^\\]+\.(exe|scr|com|bat|ps1)$)", re.I)
_WRITABLE = re.compile(r"(\\(users\\[^\\]+\\(appdata|desktop|documents|music|pictures|videos)|programdata)\\)|"
                       + _HIGH_RISK.pattern, re.I)
# Installers and updaters unpack themselves into Temp and run from there, in
# folders named by their framework (NSIS nsXXXX.tmp, Inno is-XXXXX.tmp, WiX
# {GUID}\.cr, 7-Zip self-extractors, Edge's EUxxxx.tmp, WinGet, DirectX).
_INSTALLER_NAME = re.compile(r"(setup|install|uninst|updat|redist|bootstrap|chainer|_web\.exe$|-web\.exe$)", re.I)
_INSTALLER_DIR = re.compile(
    r"\\(ns[a-z][0-9a-f]{3,4}\.tmp|is-[a-z0-9]{5}\.tmp|dx[0-9a-f]{3,4}\.tmp|7z[0-9a-f]{6,8}|eu[0-9a-f]{3,4}\.tmp|"
    r"\.(cr|be)|winget|dockerdesktopinstallers|vscode-stable-user-[a-z0-9-]+|"
    r"\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\})\\", re.I)
# Locations where legitimate software normally lives even though users can
# write there: Defender's own platform folder and per-user program installs.
_KNOWN_GOOD_DIR = re.compile(r"\\programdata\\microsoft\\windows defender\\platform\\", re.I)
_USER_INSTALL_DIR = re.compile(r"\\users\\[^\\]+\\appdata\\local\\programs\\", re.I)
# Anonymous file sharing and paste sites often used to deliver payloads.
_SHARE_HOSTS = re.compile(r"(^|\.)(transfer\.sh|anonfiles\.com|file\.io|gofile\.io|mega\.nz|mediafire\.com|pastebin\.com|"
                          r"paste\.ee|ngrok(-free)?\.(io|app)|trycloudflare\.com|cdn\.discordapp\.com|"
                          r"raw\.githubusercontent\.com|temp\.sh|catbox\.moe|0x0\.st)$", re.I)


def _installer(path: str) -> bool:
    return bool(_INSTALLER_NAME.search(_base(path)) or _INSTALLER_DIR.search(path))


def _host(url: str) -> str:
    m = re.match(r"[a-z][a-z0-9+.-]*://([^/:?#]+)", url or "", re.I)
    return (m.group(1) if m else "").lower()


_SUSP_CMD = re.compile(
    r"(-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}|frombase64string|downloadstring|downloadfile|invoke-expression|\biex\b|"
    r"mshta(\.exe)?\s|rundll32(\.exe)?\s.*(javascript|http)|regsvr32(\.exe)?\s.*(/i:http|scrobj)|"
    r"certutil(\.exe)?\s.*-urlcache|bitsadmin(\.exe)?\s.*/transfer|-w(indowstyle)?\s+hidden|"
    r"(wscript|cscript)(\.exe)?\s.*\.(js|jse|vbs|vbe)\b)", re.I)
_SERVICE_SHELL = re.compile(r"(%comspec%|cmd(\.exe)?\s+/[cq]|powershell(\.exe)?\s)", re.I)
_PS_RULES = [
    (re.compile(r"(sekurlsa|invoke-mimikatz|mimikatz|lsadump::|kerberos::|invoke-kerberoast|dcsync)", re.I),
     "credential theft", "P1", 94),
    (re.compile(r"(downloadstring|downloadfile|invoke-webrequest|\biwr\b|start-bitstransfer|net\.webclient)", re.I),
     "download from the internet", "P1", 90),
    (re.compile(r"(-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}|frombase64string)", re.I), "encoded command", "P2", 80),
    (re.compile(r"(rclone|mega(cmd|sync)?\b|compress-archive|7z(a)?\s|\bscp\b|ftp\s)", re.I), "possible data staging or exfiltration", "P2", 78),
    (re.compile(r"(net\s+(group|user|localgroup)\b.*(/domain|admins)|get-ad(user|computer|group)|nltest|whoami\s+/all|"
                r"get-netdomain|invoke-sharefinder)", re.I), "domain reconnaissance", "P3", 55),
    (re.compile(r"(set-mppreference|add-mppreference.*exclusion|disablerealtimemonitoring)", re.I),
     "security tooling tampering", "P1", 92),
]
_RISKY_EXT = {".exe", ".scr", ".msi", ".ps1", ".hta", ".js", ".jse", ".vbs", ".vbe", ".bat", ".cmd", ".lnk", ".iso",
              ".img", ".dll", ".jar", ".wsf"}


def _base(path: str) -> str:
    return re.split(r"[\\/]", path or "")[-1].lower()


def _where(path: str) -> str:
    p = (path or "").lower()
    for needle, label in (("\\$recycle.bin\\", "the Recycle Bin"), ("\\users\\public\\", "the Public folder"),
                          ("\\downloads\\", "a Downloads folder"), ("\\temp\\", "a Temp folder"),
                          ("\\tmp\\", "a Temp folder"), ("\\perflogs\\", "PerfLogs"), ("\\appdata\\", "AppData"),
                          ("\\programdata\\", "ProgramData")):
        if needle in p:
            return label
    if re.match(r"^[a-z]:\\[^\\]+$", p):
        return "the root of the drive"
    return "a user-writable folder"


def _ip_host(url: str) -> bool:
    try:
        ipaddress.ip_address(urlparse(url).hostname or "")
        return True
    except ValueError:
        return False


def _f(rule, title, tier, score, reasons, details, description=""):
    return {"rule": rule[:80], "title": title[:300], "severity": {"P1": "critical", "P2": "high", "P3": "medium"}.get(tier, "low"),
            "tier": tier, "score": score, "description": description, "reasons": reasons, "details": details, "pid": None}


def evaluate(rows: list[dict]) -> list[dict]:
    out: list[dict] = []
    by_kind = defaultdict(list)
    for r in rows:
        by_kind[r["kind"]].append(r)
    executed = [r for k in ("prefetch", "amcache", "shimcache", "bam", "userassist") for r in by_kind[k] if r["path"]]

    # Attacker tools seen in any execution artefact, one finding per tool.
    tools = defaultdict(list)
    for r in executed:
        name = _base(r["path"])
        if name in TOOLS:
            tools[name].append(r)
    for name, hits in tools.items():
        label, tier, score = TOOLS[name]
        kinds = sorted({h["kind"] for h in hits})
        stamps = sorted(h["ts"] for h in hits if h["ts"])
        out.append(_f(f"tool_executed:{name}", f"{name} ({label}) was present or executed", tier, score,
                      [f"{name} is a known {label}", f"Recorded in: {', '.join(kinds)}"]
                      + ([f"Earliest evidence {stamps[0]:%Y-%m-%d %H:%M:%S} UTC"] if stamps else []),
                      {"tool": name, "paths": sorted({h['path'] for h in hits})[:10], "sources": kinds,
                       "users": sorted({h['user'] for h in hits if h['user']})}))

    # Executables named one character away from a Windows system binary.
    for name, hits in _group(executed, lambda r: _base(r["path"])).items():
        if not name.endswith(".exe") or name in IMITATED or name in LEGIT_NEAR_MISSES:
            continue
        target = next((t for t in IMITATED if _osa(name, t) == 1), None)
        if target:
            out.append(_f(f"masquerade:{name}", f"{name} imitates the Windows binary {target}", "P1", 93,
                          [f"'{name}' differs from '{target}' by a single character",
                           "Malware commonly uses look-alike names to blend in"],
                          {"imitates": target, "paths": sorted({h['path'] for h in hits})[:10]}))

    # Persistence: Run keys, services and scheduled tasks.
    user_installs: list[str] = []
    for r in by_kind["run_key"] + by_kind["service"] + by_kind["task"]:
        cmd = r["details"].get("command") or r["path"]
        what = {"run_key": "Run key", "service": "Service", "task": "Scheduled task"}[r["kind"]]
        name = r["details"].get("name") or r["details"].get("uri") or ""
        hidden = r["kind"] == "task" and r["details"].get("hidden")
        if r["kind"] == "service" and _SERVICE_SHELL.search(cmd):
            out.append(_f(f"service_shell:{name}", f"Service {name} runs a command shell", "P1", 93,
                          ["Services that launch cmd.exe or PowerShell are how PsExec, Impacket and Cobalt Strike run "
                           "commands remotely", f"Command: {cmd}"], {"name": name, "command": cmd}))
        elif _SUSP_CMD.search(cmd):
            out.append(_f(f"persistence_suspicious:{name}", f"{what} {name} launches a suspicious command", "P1", 92,
                          [f"The {what.lower()} command uses techniques common to malware (encoded or hidden PowerShell, "
                           "script hosts, download utilities)", f"Command: {cmd}"]
                          + (["The task is marked hidden"] if hidden else []), {"kind": r["kind"], "name": name, "command": cmd}))
        elif _KNOWN_GOOD_DIR.search(r["path"] or cmd):
            continue
        elif _USER_INSTALL_DIR.search(r["path"] or cmd) and not _HIGH_RISK.search(r["path"] or cmd) and not hidden:
            user_installs.append(f"{what} {name}: {cmd}")
        elif _WRITABLE.search(r["path"] or cmd):
            risky = bool(_HIGH_RISK.search(r["path"] or cmd)) or bool(hidden)
            out.append(_f(f"persistence_writable:{name}", f"{what} {name} starts a program from {_where(r['path'] or cmd)}",
                          "P2" if risky else "P3", 78 if risky else 54,
                          [f"Command: {cmd}", "Legitimate software is normally installed under Program Files or Windows"
                           + ("" if risky else "; per-user apps such as OneDrive and Teams are an exception")]
                          + (["The task is marked hidden"] if hidden else []), {"kind": r["kind"], "name": name, "command": cmd}))
    if user_installs:
        out.append(_f("persistence_user_installs", f"{len(user_installs)} startup entr{'y' if len(user_installs) == 1 else 'ies'} "
                      "for per-user installed programs", "P4", 26,
                      ["Programs installed for one user (AppData\\Local\\Programs) that start with Windows; normal for apps "
                       "like Discord, Spotify or VS Code, but review the list"] + user_installs[:5],
                      {"entries": user_installs[:100]}))
    for r in by_kind["wmi_consumer"]:
        out.append(_f("wmi_persistence", "WMI event subscription that runs code", "P1", 90,
                      ["WMI event consumers bound to filters run code on a trigger; rare in normal use and a known "
                       "stealthy persistence technique", r["summary"]], r["details"]))

    # PowerShell history.
    for (label, tier, score), hits in _group(
            [(r, rule) for r in by_kind["powershell"] for rule in _PS_RULES if rule[0].search(r["details"].get("command") or "")],
            lambda pair: pair[1][1:]).items():
        cmds = [h[0]["details"]["command"] for h in hits]
        users = sorted({h[0]["user"] for h in hits if h[0]["user"]})
        out.append(_f(f"powershell:{label}", f"PowerShell history shows {label}", tier, score,
                      [f"{len(cmds)} command(s) typed by {', '.join(users) or 'a user'}"] + [f"> {c}" for c in cmds[:3]],
                      {"commands": cmds[:20], "users": users}))

    # Risky downloads. Executables from named sites over HTTPS are everyday
    # software installs: one summary. Bare IPs, plain HTTP and anonymous file
    # sharing or paste sites are how payloads are usually delivered.
    routine: list[str] = []
    for r in by_kind["download"]:
        url = r["details"].get("url") or ""
        ext = "." + _base(r["path"]).rsplit(".", 1)[-1] if "." in _base(r["path"]) else ""
        if ext not in _RISKY_EXT:
            continue
        risky_src = _ip_host(url) or url.lower().startswith("http://")
        shared = bool(_SHARE_HOSTS.search(_host(url)))
        if not risky_src and not shared:
            routine.append(f"{_base(r['path'])} from {_host(url) or url[:80]}")
            continue
        why = ("Served from a bare IP address or plain HTTP, typical of malware delivery" if risky_src
               else f"Served from {_host(url)}, an anonymous file-sharing or paste site often used to deliver payloads")
        out.append(_f(f"download:{_base(r['path'])}", f"Executable content downloaded: {_base(r['path'])}",
                      "P2" if risky_src else "P3", 80 if risky_src else 58,
                      [f"{r['details'].get('mime_type') or ext} file downloaded by {r['user'] or 'a user'}", f"From {url}", why],
                      {"url": url, "path": r["path"], "tab_url": r["details"].get("tab_url"), "user": r["user"]}))
    if routine:
        routine = sorted(set(routine), key=str.lower)
        out.append(_f("downloads_routine", f"{len(routine)} executable file(s) downloaded over HTTPS from named sites", "P4", 24,
                      ["Typical of installing software; check the list for anything you don't recognise"] + routine[:5],
                      {"downloads": routine[:200]}))

    # Programs run from user-writable folders (not already flagged above).
    flagged = {p.lower() for f in out for p in f["details"].get("paths", [])}
    runnable = (".exe", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta")
    candidates = [r for r in executed if r["path"].lower() not in flagged and _base(r["path"]).endswith(runnable)]
    high = [r for r in candidates if _HIGH_RISK.search(r["path"])]
    installers = sorted({_base(r["path"]) for r in high if _installer(r["path"])})
    # One finding per program, however many temporary folders it ran from.
    for name, hits in _group([r for r in high if not _installer(r["path"])],
                             lambda r: _base(r["path"]).replace("%20", " ")).items():
        paths = sorted({h["path"] for h in hits}, key=str.lower)
        out.append(_f(f"exec_high_risk:{name}", f"Program run from {_where(paths[0])}: {name}",
                      "P3", 56, [f"Path: {paths[0]}" + (f" (and {len(paths) - 1} other location(s))" if len(paths) > 1 else ""),
                                 f"Recorded in: {', '.join(sorted({h['kind'] for h in hits}))}",
                                 "Legitimate software rarely runs from here; malware and attacker tools often do"],
                      {"paths": paths[:20], "users": sorted({h["user"] for h in hits if h["user"]})}))
    if installers:
        out.append(_f("exec_installers", f"{len(installers)} installer(s) or updater(s) ran from Downloads or Temp", "P4", 25,
                      ["Installers and updaters unpack into Temp and run from there (NSIS, Inno Setup, MSI/WiX, 7-Zip, WinGet); "
                       "this is normal, but check the list for anything you don't recognise"] + installers[:5],
                      {"programs": installers[:300],
                       "paths": sorted({r["path"] for r in high if _installer(r["path"])}, key=str.lower)[:300]}))
    other = sorted({r["path"] for r in candidates if _WRITABLE.search(r["path"]) and not _HIGH_RISK.search(r["path"])},
                   key=str.lower)
    if other:
        out.append(_f("exec_user_folders", f"{len(other)} program(s) ran from per-user or ProgramData folders", "P4", 28,
                      ["Common for per-user installs (OneDrive, Teams, package managers) but also where malware hides; "
                       "review the list for anything unexpected"] + other[:5],
                      {"paths": other[:200]}))

    # Security tooling and devices.
    for r in by_kind["defender_exclusions"]:
        out.append(_f("defender_exclusion", f"Microsoft Defender exclusion: {r['summary'].split(': ', 1)[-1][:120]}", "P2", 76,
                      ["Attackers add Defender exclusions so their tools are not scanned", r["summary"]], r["details"]))
    if by_kind["defender_quarantine"]:
        out.append(_f("defender_quarantine", f"Microsoft Defender quarantined {len(by_kind['defender_quarantine'])} item(s)",
                      "P2", 74, ["Malware reached this system and was caught"] + [r["summary"] for r in by_kind["defender_quarantine"][:3]],
                      {"items": [r["details"] for r in by_kind["defender_quarantine"][:10]]}))
    disks = [r for r in by_kind["usb"] if "disk" in r["summary"].lower()]
    if disks:
        out.append(_f("usb_storage", f"{len(disks)} USB storage device(s) connected", "P4", 30,
                      ["Removable storage is a common route for data theft"] + [r["summary"] for r in disks[:5]],
                      {"devices": [r["details"] for r in disks[:20]]}))
    if by_kind["remoteaccess_logs"]:
        out.append(_f("remote_access_logs", "Remote access software was used", "P3", 52,
                      [f"{len(by_kind['remoteaccess_logs'])} remote access log entries (AnyDesk, TeamViewer, etc.)"],
                      {"examples": [r["summary"] for r in by_kind["remoteaccess_logs"][:5]]}))
    out.sort(key=lambda f: (["P1", "P2", "P3", "P4"].index(f["tier"]), -f["score"], f["title"]))
    return out


def _group(items, key):
    g = defaultdict(list)
    for i in items:
        g[key(i)].append(i)
    return g


def timeline(rows: list[dict]) -> list[dict]:
    ev = []
    for r in rows:
        if r["ts"] and r["kind"] not in ("user_account",):
            ev.append({"ts": r["ts"], "source": f"disk:{r['kind']}", "kind": "artefact",
                       "summary": r["summary"][:500], "details": {"category": r["category"], "artefact": r["kind"],
                                                                 "user": r["user"]}})
    return ev

"""subfinder, httpx and Nuclei (all ProjectDiscovery tools, JSON-lines output)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from ..scope import target_port
from .base import AssetData, Engine, EngineContext, EngineResult, FindingData, cvss_bucket

_LIST_RE = re.compile(r"^[a-z0-9_\-]+(,[a-z0-9_\-]+)*$")


def _read_jsonl(path: Path) -> list[dict]:
    rows: list[dict] = []
    if not path.is_file():
        return rows
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            rows.append(obj)
    return rows


def _as_list(value) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


class SubfinderEngine(Engine):
    id = "subfinder"
    name = "subfinder"
    binary = "subfinder"
    category = "Recon"
    description = "Passive subdomain discovery from dozens of public sources. Sends no traffic to the target."
    homepage = "https://github.com/projectdiscovery/subfinder/releases"
    stage = 1
    domain_only = True
    signature = re.compile(r"Current Version", re.I)

    def __init__(self):
        self._found = 0

    def validate_options(self, options: dict) -> dict:
        return {"all_sources": bool(options.get("all_sources", False))}

    def build_command(self, ctx: EngineContext, exe: Path) -> list[str]:
        self._found = 0
        o = self.validate_options(ctx.options)
        cmd = [str(exe), "-d", ctx.host, "-oJ", "-o", str(ctx.workdir / "subfinder.jsonl"),
               "-silent", "-nc", "-duc"]
        if o["all_sources"]:
            cmd.append("-all")
        return cmd

    def parse_progress(self, line: str):
        if line.startswith("{") and '"host"' in line:
            self._found += 1
            return None, f"{self._found} subdomain{'s' if self._found != 1 else ''} found"
        return None

    def parse_results(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        hosts = sorted({
            str(r.get("host", "")).strip().lower().rstrip(".")
            for r in _read_jsonl(ctx.workdir / "subfinder.jsonl")
            if r.get("host")
        })
        for h in hosts:
            result.assets.append(AssetData(h, "domain", "subfinder"))
        if hosts:
            result.findings.append(
                FindingData(
                    title=f"{len(hosts)} subdomain{'s' if len(hosts) != 1 else ''} discovered",
                    severity="info",
                    target=ctx.host,
                    check_id="subdomains",
                    category="recon",
                    description=(
                        "Subdomains found through passive sources. They are added to Assets. "
                        "Each one still needs to be covered by an engagement before it can be scanned."
                    ),
                    evidence="\n".join(hosts[:500]),
                    matched_at=ctx.host,
                    severity_source="Informational",
                )
            )
        result.outputs["subdomains"] = hosts
        return result


class HttpxEngine(Engine):
    id = "httpx"
    name = "httpx"
    binary = "httpx"
    category = "Web probing"
    description = "Finds live web services and fingerprints status, title, server and technologies."
    homepage = "https://github.com/projectdiscovery/httpx/releases"
    stage = 1
    signature = re.compile(r"Current Version", re.I)

    def __init__(self):
        self._live = 0

    def validate_options(self, options: dict) -> dict:
        ports = str(options.get("ports") or "80,443,8000,8080,8443").replace(" ", "")
        if not re.match(r"^[0-9]{1,5}(,[0-9]{1,5})*$", ports):
            raise ValueError("httpx ports must be a comma-separated list such as 80,443,8080.")
        return {"ports": ports}

    def build_command(self, ctx: EngineContext, exe: Path) -> list[str]:
        self._live = 0
        ports = self.validate_options(ctx.options)["ports"].split(",")
        typed = target_port(ctx.target)
        if typed and str(typed) not in ports:
            ports.insert(0, str(typed))  # http://host:9000 means: test port 9000
        if ctx.is_ip or "." in ctx.host:
            where = ["-u", ctx.host, "-ports", ",".join(ports)]
        else:
            # httpx takes a one-word name (intranet, nas) for a path when it
            # comes with -ports, and finds nothing; name:port works.
            where = ["-u", ",".join(f"{ctx.host}:{p}" for p in ports)]
        return [
            str(exe), *where,
            "-json", "-o", str(ctx.workdir / "httpx.jsonl"),
            "-title", "-status-code", "-web-server", "-tech-detect", "-follow-redirects",
            "-timeout", "10", "-silent", "-nc", "-duc",
            *ctx.header_args(),
        ]

    def parse_progress(self, line: str):
        if line.startswith("{") and '"url"' in line:
            self._live += 1
            return None, f"{self._live} live web service{'s' if self._live != 1 else ''}"
        return None

    def parse_results(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        live: list[str] = []
        for r in _read_jsonl(ctx.workdir / "httpx.jsonl"):
            url = str(r.get("url") or "")
            if not url:
                continue
            parts = urlsplit(url)
            root = f"{parts.scheme}://{parts.netloc}"
            if root not in live:
                live.append(root)
            status = r.get("status_code") or r.get("status-code") or ""
            title = str(r.get("title") or "").strip()
            server = str(r.get("webserver") or "").strip()
            tech = [str(t) for t in _as_list(r.get("tech"))]
            heading = f"Web service {root} [{status}]" + (f": {title[:120]}" if title else "")
            evidence = "\n".join(
                x for x in (
                    f"Status: {status}",
                    f"Server: {server}" if server else "",
                    f"Technologies: {', '.join(tech)}" if tech else "",
                    f"Final URL: {r.get('final_url')}" if r.get("final_url") else "",
                ) if x
            )
            result.findings.append(
                FindingData(
                    title=heading,
                    severity="info",
                    target=parts.hostname or ctx.host,
                    check_id=f"web:{root}",
                    category="web",
                    description="Live web service discovered and fingerprinted by httpx.",
                    evidence=evidence,
                    matched_at=url,
                    severity_source="Informational",
                )
            )
            result.assets.append(
                AssetData(root, "url", "httpx", service=", ".join([server, *tech]).strip(", ") or None)
            )
        result.outputs["live_urls"] = live
        return result


class NucleiEngine(Engine):
    id = "nuclei"
    name = "Nuclei"
    binary = "nuclei"
    category = "Vulnerabilities"
    description = "Runs community vulnerability templates (CVEs, misconfigurations, exposures) against live web services."
    homepage = "https://github.com/projectdiscovery/nuclei/releases"
    stage = 3
    needs_web = True
    signature = re.compile(r"Nuclei Engine Version", re.I)

    SEVERITIES = ("critical", "high", "medium", "low", "info")
    # Excluded unless the operator explicitly opts in.
    UNSAFE_TAGS = "dos,fuzz,intrusive,bruteforce"
    # katana can crawl 1000+ URLs on a real app; firing every template at
    # each one runs to millions of requests. Nuclei's full suite is ~18k
    # requests PER target, so even a modest number of crawled paths is hours
    # of traffic. By default Nuclei therefore runs against the live host
    # root(s) only — full host/CVE/misconfig/header/TLS/SSH coverage at a few
    # tens of thousands of requests. Per-path testing of the crawl is a
    # deliberate opt-in (scan_crawled), capped at max_targets distinct paths;
    # the full crawl is always recorded as assets regardless.
    DEFAULT_MAX_TARGETS = 150

    def validate_options(self, options: dict) -> dict:
        sev = [s for s in _as_list(options.get("severities") or list(self.SEVERITIES)) if s in self.SEVERITIES]
        if not sev:
            raise ValueError("Select at least one Nuclei severity.")
        # Trim around commas only; a space inside a tag is rejected, not
        # silently joined into something else.
        tags = ",".join(t.strip() for t in str(options.get("tags") or "").lower().split(",") if t.strip())
        if tags and not _LIST_RE.match(tags):
            raise ValueError("Nuclei tags must be a comma-separated list such as cve,exposure.")
        try:
            rate = int(options.get("rate_limit") or 150)
        except (TypeError, ValueError):
            rate = 150
        try:
            conc = int(options.get("concurrency") or 50)
        except (TypeError, ValueError):
            conc = 50
        try:
            max_targets = int(options.get("max_targets") or self.DEFAULT_MAX_TARGETS)
        except (TypeError, ValueError):
            max_targets = self.DEFAULT_MAX_TARGETS
        return {
            "severities": sev,
            "tags": tags,
            "rate_limit": max(1, min(1000, rate)),
            "concurrency": max(1, min(200, conc)),
            "include_intrusive": bool(options.get("include_intrusive", False)),
            "max_targets": max(1, min(2000, max_targets)),
            "scan_crawled": bool(options.get("scan_crawled", False)),
        }

    def build_command(self, ctx: EngineContext, exe: Path) -> list[str]:
        o = self.validate_options(ctx.options)
        cmd = [str(exe)]
        # By default, test the live host root(s) only: the full template suite
        # is ~18k requests per target, so fanning out across a crawl of a real
        # app runs to millions of requests and hours of traffic. The operator
        # opts in to per-path testing (scan_crawled), still capped at
        # max_targets distinct paths (query-string variants collapsed).
        if o["scan_crawled"]:
            targets = ctx.web_targets(limit=o["max_targets"], by_path=True)
        else:
            targets = ctx.base_urls()
        if len(targets) > 10:
            targets_file = ctx.workdir / "nuclei-targets.txt"
            targets_file.write_text("\n".join(targets) + "\n", encoding="utf-8")
            cmd += ["-l", str(targets_file)]
        else:
            for url in targets:
                cmd += ["-u", url]
        cmd += [
            "-jsonl", "-o", str(ctx.workdir / "nuclei.jsonl"),
            "-severity", ",".join(o["severities"]),
            "-rl", str(o["rate_limit"]),
            # Template concurrency, so the rate limit above is the real ceiling
            # rather than the default 25 templates in flight. Together with the
            # per-request bound below this is what keeps a scan from crawling
            # along at ~99% for minutes on the slow tail of the suite.
            "-c", str(o["concurrency"]),
            # Bound each request and allow a single retry: a handful of
            # templates that hang on an unresponsive endpoint otherwise sit on
            # the default 10s timeout and stretch the end of every scan.
            "-timeout", "5", "-retries", "1",
            # No -silent: it can suppress the stats lines progress is read from.
            "-stats", "-sj", "-si", "3",
            "-nc", "-duc",
        ]
        if ctx.upstream.get("live_urls"):
            # httpx has just confirmed the service is up, so don't let Nuclei
            # abandon it over a handful of errors (e.g. a redirect to a name
            # its DNS client can't resolve), which ended a lab scan at 28%.
            cmd.append("-nmhe")
        if o["tags"]:
            cmd += ["-tags", o["tags"]]
        if not o["include_intrusive"]:
            cmd += ["-etags", self.UNSAFE_TAGS]
        cmd += ctx.header_args()
        return cmd

    def parse_progress(self, line: str):
        if not line.startswith("{") or '"percent"' not in line:
            return None
        try:
            stats = json.loads(line)
        except json.JSONDecodeError:
            return None
        try:
            pct = int(float(stats.get("percent", 0)))
        except (TypeError, ValueError):
            return None
        req, total = stats.get("requests"), stats.get("total")
        matched = stats.get("matched", "0")
        label = f"{pct}%"
        if req and total:
            label += f" · {req}/{total} requests"
        label += f" · {matched} matched"
        return max(0, min(100, pct)), label

    def parse_results(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        for r in _read_jsonl(ctx.workdir / "nuclei.jsonl"):
            info = r.get("info") or {}
            template = str(r.get("template-id") or r.get("templateID") or "unknown")
            severity = str(info.get("severity") or "info").lower()
            if severity not in self.SEVERITIES:
                severity = "info"
            cls = info.get("classification") or {}
            cvss = None
            try:
                if cls.get("cvss-score") not in (None, ""):
                    cvss = float(cls.get("cvss-score"))
            except (TypeError, ValueError):
                cvss = None
            source = "Nuclei template rating"
            if severity == "info" and cvss:
                severity, source = cvss_bucket(cvss), f"CVSS {cvss:g}"
            cves = [str(c).upper() for c in _as_list(cls.get("cve-id")) if c]
            matcher = r.get("matcher-name") or ""
            name = str(info.get("name") or template)
            title = name + (f" ({matcher})" if matcher else "")
            matched_at = str(r.get("matched-at") or r.get("host") or "")
            extracted = _as_list(r.get("extracted-results"))
            evidence_parts = [f"Template: {template}", f"Matched at: {matched_at}"]
            if extracted:
                evidence_parts.append("Extracted: " + ", ".join(str(x) for x in extracted[:20]))
            if r.get("curl-command"):
                evidence_parts.append(f"Reproduce: {r['curl-command']}")
            host = urlsplit(matched_at).hostname if "://" in matched_at else (r.get("host") or ctx.host)
            result.findings.append(
                FindingData(
                    title=title[:480],
                    severity=severity,
                    target=str(host or ctx.host),
                    check_id=f"{template}:{matcher}",
                    category=", ".join(_as_list(info.get("tags")))[:60] if isinstance(info.get("tags"), list) else str(info.get("tags") or "")[:60],
                    description=str(info.get("description") or "").strip(),
                    evidence="\n".join(evidence_parts),
                    matched_at=matched_at,
                    cvss=cvss,
                    cve=", ".join(cves),
                    references=[str(x) for x in _as_list(info.get("reference")) if x][:20],
                    severity_source=source,
                )
            )
        return result


class DnsxEngine(Engine):
    id = "dnsx"
    name = "dnsx"
    binary = "dnsx"
    category = "Recon"
    description = "Resolves the subdomains subfinder found, so you can tell live hosts from dead DNS records."
    homepage = "https://github.com/projectdiscovery/dnsx/releases"
    stage = 2
    signature = re.compile(r"Current Version", re.I)

    def __init__(self):
        self._n = 0

    def build_command(self, ctx: EngineContext, exe: Path) -> list[str]:
        from .base import EngineSkip

        self._n = 0
        subs = [s for s in (ctx.upstream.get("subdomains") or []) if s]
        if not subs:
            raise EngineSkip("No subdomains to resolve (run subfinder first, and use a domain target).")
        infile = ctx.workdir / "dnsx-in.txt"
        infile.write_text("\n".join(subs) + "\n", encoding="utf-8")
        return [
            str(exe), "-l", str(infile), "-json", "-o", str(ctx.workdir / "dnsx.jsonl"),
            "-a", "-resp", "-silent", "-nc", "-duc",
        ]

    def parse_progress(self, line: str):
        if line.startswith("{") and '"host"' in line:
            self._n += 1
            return None, f"{self._n} resolved"
        return None

    def parse_results(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        resolved = 0
        for r in _read_jsonl(ctx.workdir / "dnsx.jsonl"):
            host = str(r.get("host") or "").strip().lower().rstrip(".")
            if not host:
                continue
            a = [str(x) for x in _as_list(r.get("a"))]
            if a:
                resolved += 1
                result.assets.append(AssetData(host, "domain", "dnsx", service="A: " + ", ".join(a[:5])))
                for ip in a:
                    result.assets.append(AssetData(ip, "ip", "dnsx"))
        if resolved:
            result.findings.append(
                FindingData(
                    title=f"{resolved} subdomain{'s' if resolved != 1 else ''} resolve to live DNS records",
                    severity="info", target=ctx.host, check_id="dns-resolved", category="recon",
                    description="These subdomains have A records. The Assets page shows each with its IP(s). "
                                "They still need an engagement before any of them can be scanned.",
                    evidence="\n".join(sorted({
                        str(r.get("host", "")).rstrip(".") for r in _read_jsonl(ctx.workdir / "dnsx.jsonl")
                        if r.get("a")
                    })[:500]),
                    matched_at=ctx.host, severity_source="Informational",
                )
            )
        return result


class KatanaEngine(Engine):
    id = "katana"
    name = "katana"
    binary = "katana"
    category = "Web crawling"
    description = "Crawls the live site (links and JavaScript) so Nuclei and ffuf test real pages and parameters, not just the home page."
    homepage = "https://github.com/projectdiscovery/katana/releases"
    stage = 2
    needs_web = True
    signature = re.compile(r"Current Version|Projectdiscovery", re.I)

    def __init__(self):
        self._n = 0

    def validate_options(self, options: dict) -> dict:
        try:
            depth = int(options.get("depth") or 3)
        except (TypeError, ValueError):
            depth = 3
        return {"depth": max(1, min(5, depth)), "js_crawl": bool(options.get("js_crawl", True))}

    def build_command(self, ctx: EngineContext, exe: Path) -> list[str]:
        self._n = 0
        o = self.validate_options(ctx.options)
        cmd = [str(exe)]
        for url in ctx.base_urls()[:10]:
            cmd += ["-u", url]
        cmd += [
            "-jsonl", "-o", str(ctx.workdir / "katana.jsonl"),
            "-d", str(o["depth"]), "-c", "10", "-timeout", "10",
            "-fs", "fqdn",  # stay on the same host; never wander off-scope
            "-silent", "-nc", "-duc",
        ]
        if o["js_crawl"]:
            cmd += ["-jc"]
        cmd += ctx.header_args()
        return cmd

    @staticmethod
    def _endpoint(row: dict) -> str:
        req = row.get("request")
        if isinstance(req, dict) and req.get("endpoint"):
            return str(req["endpoint"])
        return str(row.get("endpoint") or row.get("url") or "")

    def parse_progress(self, line: str):
        if line.startswith("{") and "endpoint" in line:
            self._n += 1
            return None, f"{self._n} URL{'s' if self._n != 1 else ''} crawled"
        return None

    def parse_results(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        urls: list[str] = []
        for r in _read_jsonl(ctx.workdir / "katana.jsonl"):
            u = self._endpoint(r)
            if u.startswith("http") and _same_host_url(u, ctx.host) and u not in urls:
                urls.append(u)
        result.outputs["crawled_urls"] = urls
        if urls:
            result.findings.append(
                FindingData(
                    title=f"{len(urls)} URL{'s' if len(urls) != 1 else ''} crawled",
                    severity="info", target=ctx.host, check_id="crawl", category="recon",
                    description="Pages and endpoints discovered by crawling the live site. Nuclei now tests these too, "
                                "which is where parameterised checks (injection, XSS, open redirect) find things.",
                    evidence="\n".join(urls[:500]), matched_at=ctx.host, severity_source="Informational",
                )
            )
        return result


def _same_host_url(url: str, host: str) -> bool:
    return (urlsplit(url).hostname or "").lower() == host.lower()

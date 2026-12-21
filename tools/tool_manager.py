"""Tool Manager — auto-detect, install, and interface with external pentesting tools."""

from __future__ import annotations

import asyncio
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class ToolInfo:
    name: str
    description: str
    categories: list[str] = field(default_factory=list)
    install_cmd: str = ""
    min_version: str = ""
    available: bool = False
    version: str = ""
    path: str = ""
    # Binary on PATH when it differs from the definition name
    # (e.g. kiterunner ships as `kr`). scan() resolves this, not name.
    binary: str = ""


SCOUT = "brew"


TOOL_DEFINITIONS: list[ToolInfo] = [
    # Web application scanners
    ToolInfo("nuclei", "Fast vulnerability scanner based on YAML templates",
             categories=["web", "cve", "vuln-scan"],
             install_cmd=f"{SCOUT} install nuclei" if SCOUT == "brew" else "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"),
    ToolInfo("httpx", "HTTP probing toolkit",
             categories=["web", "probe"],
             install_cmd=f"{SCOUT} install httpx" if SCOUT == "brew" else "go install github.com/projectdiscovery/httpx/cmd/httpx@latest"),
    ToolInfo("ffuf", "Fast web fuzzer",
             categories=["web", "fuzzing"],
             install_cmd=f"{SCOUT} install ffuf" if SCOUT == "brew" else "go install github.com/ffuf/ffuf/v2@latest"),
    ToolInfo("dalfox", "XSS scanning and parameter analysis (v3, Rust)",
             categories=["web", "xss"],
             install_cmd="download the v3 release from https://github.com/hahwul/dalfox/releases"),
    ToolInfo("kiterunner", "Contextual API content discovery (assetnote wordlists)",
              categories=["web", "api", "fuzzing"],
              install_cmd="download kr from https://github.com/assetnote/kiterunner/releases",
              binary="kr"),
    ToolInfo("semgrep", "Static analysis (SAST) over JS/TS bundles",
             categories=["web", "sast", "js"],
             install_cmd="pipx install semgrep"),
    ToolInfo("katana", "Web crawler and spider",
             categories=["web", "crawl"],
             install_cmd="go install github.com/projectdiscovery/katana/cmd/katana@latest"),
    ToolInfo("gau", "Get All URLs — fetch known URLs from AlienVault, WayBack, etc.",
             categories=["web", "recon"],
             install_cmd="go install github.com/lc/gau/v2/cmd/gau@latest"),
    ToolInfo("hakrawler", "Fast web crawler",
             categories=["web", "crawl"],
             install_cmd="go install github.com/hakluke/hakrawler@latest"),
    ToolInfo("arjun", "HTTP parameter discovery",
             categories=["web", "param"],
             install_cmd="pipx install arjun"),
    ToolInfo("paramspider", "Parameter discovery from archives",
             categories=["web", "param"],
             install_cmd="pipx install git+https://github.com/devanshbatham/ParamSpider"),
    ToolInfo("wpscan", "WordPress vulnerability scanner",
             categories=["web", "cms", "wordpress"],
             install_cmd=f"{SCOUT} install wpscan" if SCOUT == "brew" else "gem install wpscan"),
    ToolInfo("whatweb", "Web technology fingerprinting",
             categories=["web", "fingerprint"],
             install_cmd=f"{SCOUT} install whatweb" if SCOUT == "brew" else "gem install whatweb"),
    ToolInfo("nikto", "Web server scanner",
             categories=["web", "vuln-scan"],
             install_cmd=f"{SCOUT} install nikto" if SCOUT == "brew" else "git clone https://github.com/sullo/nikto"),
    ToolInfo("smuggler", "HTTP request smuggling tool",
             categories=["web", "smuggling"],
             install_cmd="pipx install smuggler"),
    ToolInfo("smugglex", "HTTP request smuggling scanner — H2/h2c/TE breadth",
             categories=["web", "smuggling"],
             install_cmd="brew install hahwul/smugglex/smugglex or download the release from https://github.com/hahwul/smugglex/releases"),
    ToolInfo("corsy", "CORS misconfiguration scanner",
             categories=["web", "cors"],
             install_cmd="pipx install corsy"),
    ToolInfo("openredirex", "Open redirect scanner",
             categories=["web", "redirect"],
             install_cmd="go install github.com/theblackturtle/openredirex@latest"),
    ToolInfo("wcvs", "Web cache poisoning and deception scanner (candidate generator)",
             categories=["web", "cache"],
             install_cmd="download the wcvs release from https://github.com/Hackmanit/Web-Cache-Vulnerability-Scanner/releases"),
    ToolInfo("clairvoyance", "GraphQL schema enumeration with introspection disabled",
             categories=["web", "api", "graphql"],
             install_cmd="pipx install clairvoyance"),
    ToolInfo("grpcurl", "gRPC reflection and method enumeration",
             categories=["api", "grpc"],
             install_cmd="go install github.com/fullstorydev/grpcurl/cmd/grpcurl@latest"),
    ToolInfo("dnsreaper", "Subdomain takeover signature scanner (AGPL-3.0 CLI)",
             categories=["dns", "takeover"],
             install_cmd="git clone https://github.com/punk-security/dnsReaper; pip install -r requirements.txt; run main.py via a dnsreaper wrapper"),
    ToolInfo("phpggc", "PHP gadget-chain payload generator (offline)",
             categories=["web", "deserialization"],
             install_cmd="git clone https://github.com/ambionics/phpggc (requires php-cli); wrap as phpggc"),
    ToolInfo("ysoserial.net", ".NET deserialization payload generator (offline, mono)",
             categories=["web", "deserialization"],
             install_cmd="download a ysoserial.net release and wrap it as `ysoserial` (mono ysoserial.exe)", binary="ysoserial"),
    ToolInfo("prowler", "Cloud security posture scanning (supplied credentials)",
             categories=["cloud", "posture"],
             install_cmd="pipx install prowler"),
    ToolInfo("trivy", "Supplied repo/image/lockfile/SBOM vulnerability scanner",
             categories=["cloud", "container", "sbom"],
             install_cmd="download the trivy release from https://github.com/aquasecurity/trivy/releases"),
    ToolInfo("grype", "Supplied path/image/SBOM vulnerability matcher with EPSS/KEV risk",
             categories=["cloud", "container", "sbom", "cve"],
             install_cmd="download the grype release from https://github.com/anchore/grype/releases"),
    ToolInfo("osv-scanner", "OSV.dev dependency/lockfile/SBOM/image vulnerability scanner",
             categories=["cloud", "container", "sbom", "cve"],
             install_cmd="download the osv-scanner release from https://github.com/google/osv-scanner/releases"),
    ToolInfo("syft", "SBOM generator for paths, images and archives",
             categories=["cloud", "container", "sbom"],
             install_cmd="download the syft release from https://github.com/anchore/syft/releases"),
    ToolInfo("checkov", "Infrastructure-as-code misconfiguration scanner",
             categories=["cloud", "iac"],
             install_cmd="pipx install checkov"),
    # SQL / Injection
    ToolInfo("sqlmap", "Automatic SQL injection and database takeover tool",
             categories=["web", "sqli", "database"],
             install_cmd=f"{SCOUT} install sqlmap" if SCOUT == "brew" else "pipx install sqlmap"),
    ToolInfo("commix", "Command injection exploitation tool",
             categories=["web", "cmd-injection"],
             install_cmd="pipx install commix"),
    # DNS / Network
    ToolInfo("subfinder", "Passive subdomain discovery",
             categories=["dns", "subdomain"],
             install_cmd=f"{SCOUT} install subfinder" if SCOUT == "brew" else "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"),
    ToolInfo("dnsx", "DNS probing toolkit",
             categories=["dns", "probe"],
             install_cmd="go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest"),
    ToolInfo("naabu", "Fast port scanner",
             categories=["network", "port-scan"],
             install_cmd=f"{SCOUT} install naabu" if SCOUT == "brew" else "go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"),
    ToolInfo("nmap", "Network discovery and security scanning",
             categories=["network", "port-scan"],
             install_cmd=f"{SCOUT} install nmap"),
    ToolInfo("masscan", "Mass IP port scanner",
             categories=["network", "port-scan"],
             install_cmd=f"{SCOUT} install masscan"),
    # Recon
    ToolInfo("amass", "In-depth subdomain discovery and enumeration",
             categories=["recon", "subdomain"],
             install_cmd=f"{SCOUT} install amass"),
    ToolInfo("gowitness", "Web screenshot utility",
             categories=["recon", "visual"],
             install_cmd=f"{SCOUT} install gowitness" if SCOUT == "brew" else "go install github.com/sensepost/gowitness@latest"),
    ToolInfo("gitleaks", "Git repository secret scanning",
             categories=["recon", "secrets"],
             install_cmd=f"{SCOUT} install gitleaks" if SCOUT == "brew" else "go install github.com/gitleaks/gitleaks/v8@latest"),
    ToolInfo("trufflehog", "Secret discovery across sources",
             categories=["recon", "secrets"],
             install_cmd=f"{SCOUT} install trufflehog" if SCOUT == "brew" else "pipx install trufflehog"),
    ToolInfo("theHarvester", "Email, subdomain, and name enumeration",
             categories=["recon", "osint"],
             install_cmd="pipx install theHarvester"),
    ToolInfo("maigret", "Username search across social networks",
             categories=["recon", "osint"],
             install_cmd="pipx install maigret"),
    ToolInfo("holehe", "Email account registration check",
             categories=["recon", "email"],
             install_cmd="pipx install holehe"),
    # TLS / Crypto
    ToolInfo("testssl.sh", "TLS/SSL security testing",
             categories=["tls", "crypto"],
             install_cmd=f"{SCOUT} install testssl" if SCOUT == "brew" else "git clone https://github.com/drwetter/testssl.sh.git"),
    # CMS
    ToolInfo("joomscan", "Joomla vulnerability scanner",
             categories=["web", "cms", "joomla"],
             install_cmd="git clone https://github.com/OWASP/joomscan.git"),
    ToolInfo("droopescan", "Drupal/Joomla/WordPress scanner",
             categories=["web", "cms"],
             install_cmd="pipx install droopescan"),
    ToolInfo("cmseek", "CMS detection and vulnerability scanner",
             categories=["web", "cms"],
             install_cmd="pipx install cmseek"),
    # Exploit
    ToolInfo("searchsploit", "Exploit-DB command-line search",
             categories=["exploit", "reference"],
             install_cmd=f"{SCOUT} install exploit-db" if SCOUT == "brew" else "git clone https://github.com/offensive-security/exploitdb.git /opt/exploitdb"),
]

# macOS default install — check for brew
if shutil.which("brew"):
    INSTALLER = "brew"
else:
    INSTALLER = "go"


class ToolManager:
    """Detect, install, and manage external pentesting tools."""

    def __init__(self, config: dict | None = None):
        self.tools: dict[str, ToolInfo] = {}
        self._scanned = False
        self.config = config or {}
        self.backend_note = ""
        self.backend_warning = ""

    def scan(self) -> dict[str, ToolInfo]:
        """Scan for available tools.

        Under tools.backend=docker this probes the toolchain image (one
        container, not one per tool): local PATH is meaningless there,
        and reporting it made --tools claim tools were missing that the
        pipeline resolves fine. Falls back to the host scan with a
        warning when the daemon or image is unreachable.
        """
        from tools.external import (
            configure_tool_backend, tool_backend, _docker_ready, _BACKEND,
        )
        if self.config:
            configure_tool_backend(self.config)
        if self.config and tool_backend() == "docker":
            if _docker_ready():
                self.backend_note = (
                    f" — via docker image {_BACKEND['image']}")
                return self.scan_docker(_BACKEND["image"])
            self.backend_warning = (
                f"tools.backend=docker but {_BACKEND['image']} is "
                "unreachable — showing host binaries; pipeline modules "
                "will skip until the daemon is back")
            self.backend_note = " — host binaries (docker backend down)"
        else:
            self.backend_note = " — host binaries"
        return self.scan_local()

    def scan_local(self) -> dict[str, ToolInfo]:
        """Scan for available tools on the host PATH."""
        for tool in TOOL_DEFINITIONS:
            resolved = tool.binary or tool.name
            path = shutil.which(resolved)
            tool.available = path is not None
            tool.path = path or ""
            if path:
                tool.version = self._get_version(resolved)
            self.tools[tool.name] = tool
        self._scanned = True
        return self.tools

    def scan_docker(self, image: str) -> dict[str, ToolInfo]:
        """Probe binary presence inside the toolchain image.

        One `docker run` for all tools: each definition maps to its
        binary (binary or name, e.g. kiterunner ships as `kr`).
        """
        import shlex as _shlex
        by_binary: dict[str, list] = {}
        for tool in TOOL_DEFINITIONS:
            by_binary.setdefault(tool.binary or tool.name, []).append(tool)
        script = ("for t in "
                  + " ".join(_shlex.quote(b) for b in sorted(by_binary))
                  + '; do command -v "$t" >/dev/null '
                    '&& echo "OK $t" || echo "MISS $t"; done')
        try:
            proc = subprocess.run(
                ["docker", "run", "--rm", image, "sh", "-c", script],
                capture_output=True, text=True, timeout=120,
            )
            found = {line[3:] for line in proc.stdout.splitlines()
                     if line.startswith("OK ")}
        except Exception:
            found = set()
        for binary, tools in by_binary.items():
            for tool in tools:
                tool.available = binary in found
                tool.path = binary if tool.available else ""
                tool.version = ""
                self.tools[tool.name] = tool
        self._scanned = True
        return self.tools

    def available_tools(self, category: Optional[str] = None) -> list[ToolInfo]:
        if not self._scanned:
            self.scan()
        tools = list(self.tools.values())
        if category:
            tools = [t for t in tools if category in t.categories]
        return [t for t in tools if t.available]

    def missing_tools(self, category: Optional[str] = None) -> list[ToolInfo]:
        if not self._scanned:
            self.scan()
        tools = list(self.tools.values())
        if category:
            tools = [t for t in tools if category in t.categories]
        return [t for t in tools if not t.available]

    async def install_tool(self, name: str) -> dict:
        """Attempt to install a tool."""
        tool = self.tools.get(name)
        if not tool:
            return {"success": False, "error": f"Unknown tool: {name}"}
        if tool.available:
            return {"success": True, "message": f"{name} already installed"}

        install_cmd = tool.install_cmd
        if not install_cmd:
            return {"success": False, "error": f"No install command for {name}"}

        try:
            process = await asyncio.create_subprocess_shell(
                install_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=300)
            success = process.returncode == 0
            tool.available = success
            return {
                "success": success,
                "message": f"Installed {name}" if success else f"Failed: {stderr.decode()[:200]}",
            }
        except asyncio.TimeoutError:
            return {"success": False, "error": f"Installation timed out for {name}"}

    async def install_missing(self, category: Optional[str] = None) -> list[dict]:
        """Install all missing tools, optionally filtered by category."""
        missing = self.missing_tools(category)
        results = []
        for tool in missing:
            result = await self.install_tool(tool.name)
            results.append(result)
        return results

    def summary(self) -> dict:
        if not self._scanned:
            self.scan()
        available = [t for t in self.tools.values() if t.available]
        missing = [t for t in self.tools.values() if not t.available]
        return {
            "total": len(self.tools),
            "available": len(available),
            "missing": len(missing),
            "available_tools": [t.name for t in available],
            "missing_tools": [t.name for t in missing],
            "installer": INSTALLER,
        }

    def _get_version(self, name: str) -> str:
        try:
            result = subprocess.run(
                [name, "--version"],
                capture_output=True, text=True, timeout=5,
            )
            return result.stdout.strip()[:100] or result.stderr.strip()[:100]
        except Exception:
            return ""

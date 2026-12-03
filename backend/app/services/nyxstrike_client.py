"""
NyxStrike AI HTTP Client — Dynamic Tool Discovery & Individual Tool Execution

Connects to the NyxStrike Community container (service name: nyxstrike, port 8888).
- GET  /health               discover available tools + categories
- POST /api/tools/{tool}     call a specific tool with structured parameters
- POST /api/command          fallback: arbitrary shell command execution

Tool list is refreshed at startup and every TOOL_REFRESH_INTERVAL seconds.
"""

import asyncio
import os
import time
from typing import Any, Dict, List, Optional, Tuple

import httpx
from loguru import logger

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

NYXSTRIKE_BASE_URL: str = os.environ.get("NYXSTRIKE_SERVER_URL", "http://kali:8888")
TOOL_REFRESH_INTERVAL: int = 300  # seconds between background refreshes

# ---------------------------------------------------------------------------
# Tool catalog: maps logical tool names (endpoint, description, param schema)
# Extracted from nyxstrike_mcp.py / nyxstrike_server.py endpoint listing.
# Only the most security-relevant tools are described in detail;
# the rest fall back to /api/command execution.
# ---------------------------------------------------------------------------

# Each entry: endpoint (relative), description, {param: (default, description)}
TOOL_CATALOG: Dict[str, Dict[str, Any]] = {
    # ── Network scanning ──────────────────────────────────────────────────────
    "nmap_scan": {
        "endpoint": "api/tools/nmap",
        "description": "Network port scanner — service, version, OS detection",
        "params": {
            "target":          ("",    "IP address, hostname, or CIDR range"),
            "scan_type":       ("-sV", "Nmap flags: -sV, -sS, -sC, -A, -O, -T4 …"),
            "ports":           ("",    "Comma-separated ports/ranges, e.g. 22,80,443,8000-9000"),
            "additional_args": ("",    "Extra nmap arguments"),
        },
        "required": ["target"],
    },
    "nmap_advanced_scan": {
        "endpoint": "api/tools/nmap-advanced",
        "description": "Advanced nmap scan (scripts, evasion, timing control)",
        "params": {
            "target":          ("",    "Target IP/hostname/CIDR"),
            "scan_type":       ("-sS", "Scan type flag"),
            "ports":           ("",    "Port specification"),
            "scripts":         ("",    "NSE scripts, e.g. vuln,exploit"),
            "timing":          ("T4",  "Timing template T0-T5"),
            "additional_args": ("",    "Extra nmap arguments"),
        },
        "required": ["target"],
    },
    "rustscan_fast_scan": {
        "endpoint": "api/tools/rustscan",
        "description": "Ultra-fast port scanner that feeds results into nmap",
        "params": {
            "target":          ("",    "IP address or CIDR"),
            "ports":           ("",    "Port range, e.g. 1-65535"),
            "ulimit":          (5000,  "Open files limit for speed"),
            "additional_args": ("",    "Extra rustscan/nmap args"),
        },
        "required": ["target"],
    },
    "masscan_high_speed": {
        "endpoint": "api/tools/masscan",
        "description": "High-speed port scanner for large address spaces",
        "params": {
            "target":          ("",    "Target IP/CIDR"),
            "ports":           ("1-65535", "Port range"),
            "rate":            (1000,  "Packets per second"),
            "additional_args": ("",    "Extra masscan args"),
        },
        "required": ["target"],
    },
    "arp_scan_discovery": {
        "endpoint": "api/tools/arp-scan",
        "description": "LAN host discovery using ARP (finds MAC addresses)",
        "params": {
            "target":        ("",     "Target IP/CIDR, or leave empty for local network"),
            "interface":     ("",     "Network interface, e.g. eth0"),
            "local_network": (False,  "Scan local network with --localnet"),
            "additional_args": ("",   "Extra arp-scan args"),
        },
        "required": [],
    },
    "autorecon_comprehensive": {
        "endpoint": "api/tools/autorecon",
        "description": "Comprehensive automated recon (runs multiple tools in parallel)",
        "params": {
            "target":     ("",           "Target IP/hostname"),
            "output_dir": ("/tmp/autorecon", "Output directory"),  # nosec B108 — /tmp inside isolated Kali container
            "additional_args": ("",      "Extra autorecon args"),
        },
        "required": ["target"],
    },
    # ── Web scanning ──────────────────────────────────────────────────────────
    "nikto_scan": {
        "endpoint": "api/tools/nikto",
        "description": "Web server vulnerability scanner",
        "params": {
            "target":          ("", "Target URL or IP, e.g. http://10.0.0.1:80"),
            "additional_args": ("", "Extra nikto args, e.g. -maxtime 60"),
        },
        "required": ["target"],
    },
    "gobuster_scan": {
        "endpoint": "api/tools/gobuster",
        "description": "Directory/file/DNS brute-force scanner",
        "params": {
            "url":             ("",  "Target URL"),
            "mode":            ("dir", "Mode: dir, dns, fuzz, vhost"),
            "wordlist":        ("/usr/share/wordlists/dirb/common.txt", "Wordlist path"),
            "additional_args": ("",  "Extra gobuster args"),
        },
        "required": ["url"],
    },
    "feroxbuster_scan": {
        "endpoint": "api/tools/feroxbuster",
        "description": "Fast recursive web content discovery",
        "params": {
            "url":             ("", "Target URL"),
            "wordlist":        ("", "Custom wordlist path (optional)"),
            "additional_args": ("", "Extra feroxbuster args"),
        },
        "required": ["url"],
    },
    "ffuf_scan": {
        "endpoint": "api/tools/ffuf",
        "description": "Web fuzzer for directories, parameters, and vhosts",
        "params": {
            "url":             ("", "Target URL (use FUZZ as placeholder)"),
            "wordlist":        ("/usr/share/wordlists/dirb/common.txt", "Wordlist path"),
            "mode":            ("directory", "Mode: directory, parameter, vhost"),
            "match_codes":     ("200,204,301,302,307,401,403", "HTTP status codes to match"),
            "additional_args": ("", "Extra ffuf args"),
        },
        "required": ["url"],
    },
    "dirb_scan": {
        "endpoint": "api/tools/dirb",
        "description": "Web directory brute-forcer",
        "params": {
            "url":             ("", "Target URL"),
            "wordlist":        ("/usr/share/wordlists/dirb/common.txt", "Wordlist path"),
            "additional_args": ("", "Extra dirb args"),
        },
        "required": ["url"],
    },
    "nuclei_scan": {
        "endpoint": "api/tools/nuclei",
        "description": "Vulnerability scanner using community templates",
        "params": {
            "target":          ("", "Target URL or IP"),
            "severity":        ("", "Severity filter: critical,high,medium,low,info"),
            "tags":            ("", "Template tags to filter"),
            "template":        ("", "Specific template path"),
            "additional_args": ("", "Extra nuclei args"),
        },
        "required": ["target"],
    },
    "wpscan_analyze": {
        "endpoint": "api/tools/wpscan",
        "description": "WordPress vulnerability scanner",
        "params": {
            "url":             ("", "WordPress site URL"),
            "additional_args": ("", "Extra wpscan args"),
        },
        "required": ["url"],
    },
    "wafw00f_scan": {
        "endpoint": "api/tools/wafw00f",
        "description": "Web Application Firewall detection",
        "params": {
            "url":             ("", "Target URL"),
            "additional_args": ("", "Extra wafw00f args"),
        },
        "required": ["url"],
    },
    "dalfox_scan": {
        "endpoint": "api/tools/dalfox",
        "description": "XSS parameter analysis and scanning",
        "params": {
            "url":             ("", "Target URL"),
            "additional_args": ("", "Extra dalfox args"),
        },
        "required": ["url"],
    },
    "sqlmap_scan": {
        "endpoint": "api/tools/sqlmap",
        "description": "Automated SQL injection detection and exploitation",
        "params": {
            "url":             ("", "Target URL"),
            "data":            ("", "POST data string"),
            "additional_args": ("", "Extra sqlmap args, e.g. --batch --level=3"),
        },
        "required": ["url"],
    },
    "katana_crawl": {
        "endpoint": "api/tools/katana",
        "description": "Next-gen web crawler for URL discovery",
        "params": {
            "url":             ("", "Target URL"),
            "additional_args": ("", "Extra katana args"),
        },
        "required": ["url"],
    },
    "hakrawler_crawl": {
        "endpoint": "api/tools/hakrawler",
        "description": "Web crawler for URLs, forms, and endpoints",
        "params": {
            "url":             ("", "Target URL"),
            "additional_args": ("", "Extra hakrawler args"),
        },
        "required": ["url"],
    },
    "httpx_probe": {
        "endpoint": "api/tools/httpx",
        "description": "HTTP toolkit for probing web servers",
        "params": {
            "targets":         ("", "Newline-separated list of targets or single URL"),
            "additional_args": ("", "Extra httpx args"),
        },
        "required": ["targets"],
    },
    # ── Password attacks ───────────────────────────────────────────────────────
    "hydra_attack": {
        "endpoint": "api/tools/hydra",
        "description": "Network logon cracker (FTP/SSH/HTTP/SMB/RDP/etc.)",
        "params": {
            "target":         ("", "Target IP/hostname"),
            "service":        ("", "Protocol: ssh, ftp, http-get, smb, rdp, telnet …"),
            "username":       ("", "Single username"),
            "password":       ("", "Single password"),
            "username_file":  ("", "Username wordlist path"),
            "password_file":  ("", "Password wordlist path"),
            "additional_args": ("", "Extra hydra args"),
        },
        "required": ["target", "service"],
    },
    "john_crack": {
        "endpoint": "api/tools/john",
        "description": "CPU-based password cracker (hash cracking)",
        "params": {
            "hash_file":      ("", "Path to file containing hashes"),
            "format":         ("", "Hash format, e.g. md5crypt, sha512crypt, NT"),
            "wordlist":       ("/usr/share/wordlists/rockyou.txt", "Wordlist path"),
            "additional_args": ("", "Extra john args"),
        },
        "required": ["hash_file"],
    },
    "hashcat_crack": {
        "endpoint": "api/tools/hashcat",
        "description": "GPU-accelerated password recovery",
        "params": {
            "hash_file":      ("", "Path to hash file"),
            "hash_type":      ("", "Hashcat hash type code, e.g. 0=MD5, 1000=NTLM"),
            "attack_mode":    ("0", "Attack mode: 0=wordlist, 3=brute-force"),
            "wordlist":       ("/usr/share/wordlists/rockyou.txt", "Wordlist path"),
            "mask":           ("", "Mask for brute-force mode"),
            "additional_args": ("", "Extra hashcat args"),
        },
        "required": ["hash_file", "hash_type"],
    },
    # ── Exploitation ───────────────────────────────────────────────────────────
    "metasploit_run": {
        "endpoint": "api/tools/metasploit",
        "description": "Metasploit Framework module execution",
        "params": {
            "module":  ("", "Module path, e.g. exploit/multi/handler"),
            "options": ({},  "Dict of module options, e.g. {RHOSTS: '10.0.0.1', RPORT: '445'}"),
        },
        "required": ["module"],
    },
    "msfvenom_payload": {
        "endpoint": "api/tools/msfvenom",
        "description": "Metasploit payload generator",
        "params": {
            "payload":         ("", "Payload type, e.g. linux/x86/shell_reverse_tcp"),
            "lhost":           ("", "Local host for reverse connection"),
            "lport":           ("4444", "Local port"),
            "format":          ("elf", "Output format: elf, exe, py, rb …"),
            "additional_args": ("", "Extra msfvenom args"),
        },
        "required": ["payload"],
    },
    "searchsploit_search": {
        "endpoint": "api/command",
        "description": "ExploitDB offline search",
        "params": {
            "query": ("", "Search term, e.g. 'Apache 2.4' or 'CVE-2021-41773'"),
        },
        "required": ["query"],
        "_command_template": "searchsploit --json {query}",
    },
    # ── Windows / SMB enumeration ──────────────────────────────────────────────
    "enum4linux_scan": {
        "endpoint": "api/tools/enum4linux",
        "description": "Windows/Samba share and user enumeration",
        "params": {
            "target":          ("", "Target IP"),
            "additional_args": ("-a", "Extra enum4linux args"),
        },
        "required": ["target"],
    },
    "enum4linux_ng_advanced": {
        "endpoint": "api/tools/enum4linux-ng",
        "description": "Modern Windows/Samba enumeration (enum4linux-ng)",
        "params": {
            "target":          ("", "Target IP"),
            "username":        ("", "Username (optional)"),
            "password":        ("", "Password (optional)"),
            "additional_args": ("", "Extra args"),
        },
        "required": ["target"],
    },
    "smbmap_scan": {
        "endpoint": "api/tools/smbmap",
        "description": "SMB share enumeration and access checking",
        "params": {
            "target":          ("", "Target IP"),
            "username":        ("", "Username"),
            "password":        ("", "Password"),
            "domain":          ("", "Domain"),
            "additional_args": ("", "Extra smbmap args"),
        },
        "required": ["target"],
    },
    "netexec_scan": {
        "endpoint": "api/tools/netexec",
        "description": "Network authentication tester (formerly CrackMapExec)",
        "params": {
            "target":          ("", "Target IP/range"),
            "protocol":        ("smb", "Protocol: smb, ssh, winrm, ldap, rdp …"),
            "username":        ("", "Username"),
            "password":        ("", "Password"),
            "hash_value":      ("", "NTLM hash for pass-the-hash"),
            "module":          ("", "Module to run"),
            "additional_args": ("", "Extra args"),
        },
        "required": ["target"],
    },
    "rpcclient_enumeration": {
        "endpoint": "api/tools/rpcclient",
        "description": "Samba RPC client for Windows enumeration",
        "params": {
            "target":          ("", "Target IP"),
            "username":        ("", "Username"),
            "password":        ("", "Password"),
            "additional_args": ("", "Extra rpcclient args"),
        },
        "required": ["target"],
    },
    "nbtscan_netbios": {
        "endpoint": "api/tools/nbtscan",
        "description": "NetBIOS name scanner",
        "params": {
            "target":    ("", "Target IP/range"),
            "verbose":   (False, "Enable verbose output"),
            "timeout":   (2,     "Timeout per host (seconds)"),
            "additional_args": ("", "Extra args"),
        },
        "required": ["target"],
    },
    # ── OSINT / recon ──────────────────────────────────────────────────────────
    "subfinder_scan": {
        "endpoint": "api/tools/subfinder",
        "description": "Passive subdomain discovery",
        "params": {
            "domain":          ("", "Target domain"),
            "all_sources":     (False, "Use all sources (slower)"),
            "additional_args": ("", "Extra subfinder args"),
        },
        "required": ["domain"],
    },
    "amass_scan": {
        "endpoint": "api/tools/amass",
        "description": "DNS enumeration and OSINT subdomain discovery",
        "params": {
            "domain":          ("", "Target domain"),
            "mode":            ("enum", "Mode: enum, intel, viz, track, db"),
            "additional_args": ("", "Extra amass args"),
        },
        "required": ["domain"],
    },
    "dnsenum_scan": {
        "endpoint": "api/tools/dnsenum",
        "description": "DNS enumeration tool",
        "params": {
            "domain":          ("", "Target domain"),
            "additional_args": ("", "Extra dnsenum args"),
        },
        "required": ["domain"],
    },
    "fierce_scan": {
        "endpoint": "api/tools/fierce",
        "description": "DNS reconnaissance and subdomain discovery",
        "params": {
            "domain":          ("", "Target domain"),
            "additional_args": ("", "Extra fierce args"),
        },
        "required": ["domain"],
    },
    "gau_urls": {
        "endpoint": "api/tools/gau",
        "description": "Fetch known URLs from AlienVault OTX, Wayback, URLScan",
        "params": {
            "domain":          ("", "Target domain"),
            "additional_args": ("", "Extra gau args"),
        },
        "required": ["domain"],
    },
    "waybackurls_fetch": {
        "endpoint": "api/tools/waybackurls",
        "description": "Fetch URLs from the Wayback Machine",
        "params": {
            "domain":          ("", "Target domain"),
            "additional_args": ("", "Extra args"),
        },
        "required": ["domain"],
    },
    # ── Forensics / binary analysis ───────────────────────────────────────────
    "binwalk_analysis": {
        "endpoint": "api/tools/binwalk",
        "description": "Firmware analysis and file extraction",
        "params": {
            "file":            ("", "Path to binary/firmware file"),
            "additional_args": ("", "Extra binwalk args"),
        },
        "required": ["file"],
    },
    "volatility3_memory": {
        "endpoint": "api/tools/volatility3",
        "description": "Memory forensics framework",
        "params": {
            "image":           ("", "Path to memory image"),
            "plugin":          ("", "Plugin to run, e.g. windows.pslist"),
            "additional_args": ("", "Extra volatility args"),
        },
        "required": ["image", "plugin"],
    },
    "radare2_analysis": {
        "endpoint": "api/tools/radare2",
        "description": "Reverse engineering framework",
        "params": {
            "file":            ("", "Path to binary"),
            "commands":        ("aaa;afl", "Radare2 commands to execute"),
            "additional_args": ("", "Extra r2 args"),
        },
        "required": ["file"],
    },
    "checksec_binary": {
        "endpoint": "api/tools/checksec",
        "description": "Check binary security properties (NX, PIE, canary, RELRO)",
        "params": {
            "file":            ("", "Path to binary"),
            "additional_args": ("", "Extra checksec args"),
        },
        "required": ["file"],
    },
    # ── Generic fallback ──────────────────────────────────────────────────────
    "execute_command": {
        "endpoint": "api/command",
        "description": "Execute an arbitrary shell command on the Kali system",
        "params": {
            "command": ("", "Shell command to run"),
        },
        "required": ["command"],
        "_is_command": True,
    },
}


def _build_command_from_template(tool_name: str, params: Dict[str, Any]) -> str:
    """Build a shell command for tools that use _command_template."""
    entry = TOOL_CATALOG.get(tool_name, {})
    template = entry.get("_command_template", "")
    if template:
        try:
            return template.format(**params)
        except KeyError:
            pass
    return params.get("command", f"echo 'No command for {tool_name}'")


# ---------------------------------------------------------------------------
# NyxStrikeClient singleton
# ---------------------------------------------------------------------------

class NyxStrikeClient:
    """Async client for NyxStrike AI server.

    Discovers tools dynamically from /health and calls them via /api/tools/{tool}.
    Falls back to /api/command for arbitrary shell execution.
    """

    def __init__(self, base_url: str = NYXSTRIKE_BASE_URL):
        self._base_url = base_url.rstrip("/")
        self._tools_status: Dict[str, bool] = {}       # name ’ available
        self._category_stats: Dict[str, Any] = {}
        self._version: str = "unknown"
        self._last_refresh: float = 0.0
        self._refresh_task: Optional[asyncio.Task] = None

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def start(self) -> None:
        """Initial tool refresh + start background loop."""
        await self.refresh_tools()
        self._refresh_task = asyncio.create_task(self._refresh_loop())
        logger.info(f"NyxStrikeClient started — {self._base_url}")

    def stop(self) -> None:
        if self._refresh_task and not self._refresh_task.done():
            self._refresh_task.cancel()

    async def _refresh_loop(self) -> None:
        while True:
            await asyncio.sleep(TOOL_REFRESH_INTERVAL)
            try:
                await self.refresh_tools()
            except Exception as e:
                logger.warning(f"NyxStrike background refresh failed: {e}")

    # ------------------------------------------------------------------
    # Tool discovery
    # ------------------------------------------------------------------

    async def refresh_tools(self) -> None:
        """Fetch /health and update internal tool availability map."""
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.get(f"{self._base_url}/health")
                resp.raise_for_status()
                data = resp.json()

            self._tools_status = data.get("tools_status", {})
            self._category_stats = data.get("category_stats", {})
            self._version = data.get("version", "unknown")
            self._last_refresh = time.time()

            available_count = sum(1 for v in self._tools_status.values() if v)
            total = len(self._tools_status)
            logger.info(
                f"NyxStrike tools refreshed: {available_count}/{total} available "
                f"(v{self._version})"
            )
        except Exception as e:
            logger.warning(f"NyxStrike /health unreachable: {e}")

    def is_healthy(self) -> bool:
        """True if we have a recent tool list."""
        return bool(self._tools_status) and (time.time() - self._last_refresh) < TOOL_REFRESH_INTERVAL * 3

    def available_tool_names(self) -> List[str]:
        """Binary tool names that NyxStrike reports as available."""
        return [name for name, avail in self._tools_status.items() if avail]

    def available_catalog_tools(self) -> List[Tuple[str, Dict[str, Any]]]:
        """Catalog entries whose underlying binary is available in NyxStrike."""
        result = []
        for tool_name, entry in TOOL_CATALOG.items():
            # execute_command is always available
            if entry.get("_is_command"):
                result.append((tool_name, entry))
                continue
            # Map catalog tool to binary name(s)
            binary = _catalog_tool_to_binary(tool_name)
            if binary is None or self._tools_status.get(binary, True):
                result.append((tool_name, entry))
        return result

    def get_tool_params_schema(self, tool_name: str) -> Optional[Dict[str, Any]]:
        """Return the param schema for a catalog tool, or None if unknown."""
        return TOOL_CATALOG.get(tool_name)

    # ------------------------------------------------------------------
    # Execution
    # ------------------------------------------------------------------

    async def execute_tool(
        self,
        tool_name: str,
        params: Dict[str, Any],
        timeout: int = 300,
    ) -> Dict[str, Any]:
        """
        Call a specific NyxStrike tool by catalog name.

        Routes to /api/tools/{endpoint} with structured params.
        Falls back to /api/command for tools with _command_template.
        """
        entry = TOOL_CATALOG.get(tool_name)
        if not entry:
            # Unknown tool — try generic shell command
            return await self.execute_command(
                params.get("command", f"echo 'Unknown tool: {tool_name}'"),
                timeout=timeout,
            )

        if entry.get("_is_command"):
            cmd = params.get("command", "")
            return await self.execute_command(cmd, timeout=timeout)

        if entry.get("_command_template"):
            cmd = _build_command_from_template(tool_name, params)
            return await self.execute_command(cmd, timeout=timeout)

        endpoint = entry["endpoint"]
        # Merge defaults with caller-supplied params
        payload: Dict[str, Any] = {}
        for pname, (default, _desc) in entry.get("params", {}).items():
            payload[pname] = params.get(pname, default)
        payload["use_recovery"] = True

        url = f"{self._base_url}/{endpoint}"
        try:
            async with httpx.AsyncClient(timeout=float(timeout + 15)) as client:
                resp = await client.post(url, json=payload)
                resp.raise_for_status()
                data = resp.json()
        except Exception as e:
            logger.warning(f"NyxStrike tool {tool_name} failed ({e}), falling back to /api/command")
            # Best-effort command fallback
            cmd = _build_fallback_command(tool_name, params)
            return await self.execute_command(cmd, timeout=timeout)

        return _parse_nyxstrike_response(data, tool_name)

    async def execute_command(self, command: str, timeout: Optional[int] = None) -> Dict[str, Any]:
        """Execute an arbitrary shell command via POST /api/command."""
        url = f"{self._base_url}/api/command"
        httpx_timeout = None if timeout is None else float(timeout + 15)
        try:
            async with httpx.AsyncClient(timeout=httpx_timeout) as client:
                resp = await client.post(url, json={"command": command, "use_cache": False})
                resp.raise_for_status()
                data = resp.json()
            return _parse_nyxstrike_response(data, "command")
        except Exception as e:
            raise RuntimeError(f"NyxStrike /api/command failed: {e}") from e

    # Sync wrapper for LabAgent (which runs in a sync context)
    def execute_tool_sync(
        self,
        tool_name: str,
        params: Dict[str, Any],
        timeout: int = 120,
    ) -> Optional[Dict[str, Any]]:
        """Synchronous wrapper — runs the async coroutine in the current event loop or a new one."""
        import httpx as _httpx

        entry = TOOL_CATALOG.get(tool_name)
        if not entry:
            command = params.get("command", f"echo 'Unknown tool: {tool_name}'")
            return self._sync_command(command, timeout)

        if entry.get("_is_command"):
            return self._sync_command(params.get("command", ""), timeout)

        if entry.get("_command_template"):
            cmd = _build_command_from_template(tool_name, params)
            return self._sync_command(cmd, timeout)

        # Structured tool endpoint
        endpoint = entry["endpoint"]
        payload: Dict[str, Any] = {}
        for pname, (default, _desc) in entry.get("params", {}).items():
            payload[pname] = params.get(pname, default)
        payload["use_recovery"] = True

        url = f"{self._base_url}/{endpoint}"
        try:
            resp = _httpx.post(url, json=payload, timeout=float(timeout + 15))
            resp.raise_for_status()
            data = resp.json()
            return _parse_nyxstrike_response(data, tool_name)
        except _httpx.ConnectError:
            logger.warning(f"NyxStrike unreachable at {url}")
            return None
        except Exception as e:
            logger.warning(f"NyxStrike tool {tool_name} sync error ({e}), falling back to /api/command")
            cmd = _build_fallback_command(tool_name, params)
            return self._sync_command(cmd, timeout)

    def _sync_command(self, command: str, timeout: int) -> Optional[Dict[str, Any]]:
        """Synchronous /api/command execution."""
        import httpx as _httpx

        url = f"{self._base_url}/api/command"
        try:
            resp = _httpx.post(url, json={"command": command, "use_cache": False}, timeout=float(timeout + 15))
            resp.raise_for_status()
            data = resp.json()
            return _parse_nyxstrike_response(data, "command")
        except _httpx.ConnectError:
            logger.warning(f"NyxStrike unreachable at {url}")
            return None
        except Exception as e:
            logger.error(f"NyxStrike /api/command sync error: {e}")
            return {"output": "", "exit_code": -1, "error": str(e), "source": "nyxstrike"}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _parse_nyxstrike_response(data: Dict[str, Any], label: str) -> Dict[str, Any]:
    """Normalise NyxStrike API response to a consistent dict."""
    stdout = data.get("stdout", "") or data.get("output", "") or ""
    stderr = data.get("stderr", "")
    output = stdout.strip()
    if stderr and stderr.strip():
        output = (output + "\n" + stderr.strip()).strip()
    return {
        "output": output,
        "exit_code": data.get("return_code", data.get("exit_code", 0)),
        "success": data.get("success", True),
        "timed_out": data.get("timed_out", False),
        "execution_time": data.get("execution_time"),
        "source": f"nyxstrike:{label}",
    }


def _catalog_tool_to_binary(tool_name: str) -> Optional[str]:
    """Map catalog tool name to the binary name reported in /health tools_status."""
    _MAP = {
        "nmap_scan": "nmap",
        "nmap_advanced_scan": "nmap",
        "rustscan_fast_scan": "rustscan",
        "masscan_high_speed": "masscan",
        "arp_scan_discovery": "arp-scan",
        "autorecon_comprehensive": "autorecon",
        "nikto_scan": "nikto",
        "gobuster_scan": "gobuster",
        "feroxbuster_scan": "feroxbuster",
        "ffuf_scan": "ffuf",
        "dirb_scan": "dirb",
        "nuclei_scan": "nuclei",
        "wpscan_analyze": "wpscan",
        "wafw00f_scan": "wafw00f",
        "dalfox_scan": "dalfox",
        "sqlmap_scan": "sqlmap",
        "katana_crawl": "katana",
        "hakrawler_crawl": "hakrawler",
        "httpx_probe": "httpx",
        "hydra_attack": "hydra",
        "john_crack": "john",
        "hashcat_crack": "hashcat",
        "metasploit_run": "metasploit",
        "msfvenom_payload": "msfvenom",
        "searchsploit_search": "searchsploit",
        "enum4linux_scan": "enum4linux",
        "enum4linux_ng_advanced": "enum4linux-ng",
        "smbmap_scan": "smbmap",
        "netexec_scan": "nxc",
        "rpcclient_enumeration": "rpcclient",
        "nbtscan_netbios": "nbtscan",
        "subfinder_scan": "subfinder",
        "amass_scan": "amass",
        "dnsenum_scan": "dnsenum",
        "fierce_scan": "fierce",
        "gau_urls": "gau",
        "waybackurls_fetch": "waybackurls",
        "binwalk_analysis": "binwalk",
        "volatility3_memory": "volatility3",
        "radare2_analysis": "radare2",
        "checksec_binary": "checksec",
        "execute_command": None,
    }
    return _MAP.get(tool_name)


def _build_fallback_command(tool_name: str, params: Dict[str, Any]) -> str:
    """Construct a shell command for tools whose structured endpoint fails."""
    binary = _catalog_tool_to_binary(tool_name)
    if binary is None:
        return params.get("command", f"echo 'No fallback for {tool_name}'")

    extra = params.get("additional_args", "")

    if tool_name == "hydra_attack":
        target = params.get("target", "")
        service = params.get("service", "")
        parts = ["hydra"]
        if params.get("username"):
            parts += ["-l", params["username"]]
        if params.get("username_file"):
            parts += ["-L", params["username_file"]]
        if params.get("password"):
            parts += ["-p", params["password"]]
        if params.get("password_file"):
            parts += ["-P", params["password_file"]]
        if extra:
            parts.append(extra)
        if target:
            parts.append(target)
        if service:
            parts.append(service)
        return " ".join(parts)

    target = params.get("target", params.get("url", params.get("domain", "")))

    if tool_name == "arp_scan_discovery":
        iface = params.get("interface", "")
        iface_arg = f"-I {iface}" if iface else ""
        target_arg = target if target else "--localnet"
        return f"sudo arp-scan {iface_arg} {target_arg} {extra}".strip()

    # For nmap tools, include scan_type flags so the fallback runs the intended scan
    if tool_name in ("nmap_scan", "nmap_advanced_scan"):
        scan_flags = params.get("scan_type", "") or params.get("additional_args", "")
        ports = params.get("ports", "")
        port_arg = f"-p {ports}" if ports else ""
        return f"sudo {binary} {scan_flags} {port_arg} {target} {extra}".strip()

    return f"sudo {binary} {target} {extra}".strip()


# ---------------------------------------------------------------------------
# Module-level singleton
# ---------------------------------------------------------------------------
nyxstrike_client = NyxStrikeClient()

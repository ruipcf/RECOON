"""
MCP Kali Client - Scan tab interface backed by NyxStrike AI.

All scan operations route through the NyxStrike AI singleton client
(app.services.nyxstrike_client).  The public method signatures are preserved
so scan.py / background.py require zero modifications.
"""

import asyncio
import os
import re
import subprocess
from typing import Dict, List, Any
import httpx
from loguru import logger


class MCPKaliClient:
    """Scan-tab client backed by NyxStrike AI.

    Drop-in replacement for the old stdio MCP client.
    All public methods have identical signatures and return formats.
    Routes execution through the shared nyxstrike_client singleton.
    """

    def __init__(self, container_name: str = "recoon-kali"):
        self.container_name = container_name

    async def connect(self):
        return self

    async def disconnect(self):
        pass

    def is_connected(self) -> bool:
        return True

    async def list_available_tools(self) -> List[str]:
        """Return available tool names from NyxStrike."""
        from app.services.nyxstrike_client import nyxstrike_client
        return nyxstrike_client.available_tool_names()

    # ------------------------------------------------------------------
    # Core execution helpers
    # ------------------------------------------------------------------

    async def _run_command(self, command: str, timeout: int = 300) -> str:
        """Execute a shell command via NyxStrike /api/command."""
        from app.services.nyxstrike_client import nyxstrike_client
        try:
            result = await nyxstrike_client.execute_command(command, timeout=timeout)
            return result.get("output", "")
        except Exception as e:
            logger.warning(f"NyxStrike execute_command failed ({e}) — falling back to Docker exec")
            return await self._run_command_docker_exec(command, timeout)

    async def _run_command_docker_exec(self, command: str, timeout: int = 300) -> str:
        """Fallback: docker exec in the Kali container."""
        logger.info(f"[DockerExec] $ {command}")
        try:
            proc = await asyncio.create_subprocess_exec(
                "docker", "exec", self.container_name, "bash", "-c", command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            lines: list[str] = []

            async def _stream() -> None:
                assert proc.stdout is not None
                async for raw in proc.stdout:
                    line = raw.decode("utf-8", errors="replace").rstrip()
                    lines.append(line)

            try:
                await asyncio.wait_for(_stream(), timeout=float(timeout))
            except asyncio.TimeoutError:
                try:
                    proc.kill()
                except Exception:
                    pass
                raise RuntimeError(f"Command timed out after {timeout}s: {command[:80]}")

            await proc.wait()
            return "\n".join(lines)
        except RuntimeError:
            raise
        except Exception as e:
            raise RuntimeError(f"Docker exec failed: {e}")

    # ------------------------------------------------------------------
    # Public scan methods
    # ------------------------------------------------------------------

    async def _get_interfaces(self) -> List[str]:
        """Return all active non-loopback interface names from the kali container."""
        try:
            output = await self._run_command_docker_exec(
                "ip -o link show up | awk -F': ' '{print $2}' | grep -v lo | grep -v '@'",
                timeout=10,
            )
            ifaces = [l.strip() for l in output.splitlines() if l.strip()]
            return ifaces if ifaces else ["eth0"]
        except Exception:
            return ["eth0"]

    async def _get_interface_cidr(self, iface: str) -> str:
        """Return a /24-capped CIDR for the interface to keep arp-scan tractable.

        Docker networks are often /16 (65534 hosts) which takes arp-scan minutes.
        All containers share the first /24, so capping at /24 finds everything
        while keeping the scan under 10 seconds.
        """
        try:
            output = await self._run_command_docker_exec(
                f"ip -o -f inet addr show {iface} | awk '{{print $4}}'",
                timeout=5,
            )
            cidr = output.strip().split()[0] if output.strip() else ""
            if not cidr or "/" not in cidr:
                return ""
            ip, prefix = cidr.split("/")
            if int(prefix) < 24:
                # Collapse to /24 derived from the interface IP
                parts = ip.split(".")
                return f"{'.'.join(parts[:3])}.0/24"
            return cidr
        except Exception:
            return ""

    async def arp_scan_local_network(self, interface: str = "") -> Dict[str, Any]:
        """Scan all active interfaces in parallel with fast settings (t=100ms, r=1)."""
        ifaces = [interface] if interface else await self._get_interfaces()
        logger.info(f"ARP scan on interfaces: {ifaces}")

        async def scan_one(iface: str) -> tuple[str, str]:
            try:
                cidr = await self._get_interface_cidr(iface)
                # Use explicit CIDR instead of --localnet: Docker subnets are often
                # /16 (65534 hosts) which exceeds arp-scan's 60s budget.
                # A /24 derived from the interface IP covers all containers (<2s).
                target = cidr if cidr else "--localnet"
                cmd = f"arp-scan -I {iface} {target} --timeout 100 --retry 1"
                logger.info(f"[ARP] {iface}: {cmd}")
                output = await self._run_command_docker_exec(cmd, timeout=30)
                return iface, output
            except Exception as e:
                logger.warning(f"ARP scan on {iface} failed: {e}")
                return iface, ""

        results = await asyncio.gather(*[scan_one(i) for i in ifaces])

        seen: set = set()
        all_hosts: List[Dict] = []
        raw_parts: List[str] = []

        for iface, output in results:
            if output:
                raw_parts.append(f"=== {iface} ===\n{output}")
                for host in self._parse_arp_output(output):
                    if host["ip"] not in seen:
                        seen.add(host["ip"])
                        all_hosts.append(host)

        return {
            "status": "success",
            "hosts": all_hosts,
            "raw_output": "\n".join(raw_parts),
        }

    async def nmap_scan(self, target: str, scan_type: str = "quick") -> Dict[str, Any]:
        """Perform nmap scan on target using NyxStrike catalog tools."""
        from app.services.nyxstrike_client import nyxstrike_client

        # Map RECOON scan types to NyxStrike tool + params
        _SCAN_MAP = {
            "quick": ("nmap_scan",          {"target": target, "scan_type": "-T4 -F -O --osscan-guess"}),
            "full":  ("rustscan_fast_scan",  {"target": target, "ports": "1-65535", "ulimit": 5000}),
            "stealth": ("nmap_scan",         {"target": target, "scan_type": "-sS -T2 --osscan-guess"}),
            "version": ("nmap_advanced_scan",{"target": target, "scan_type": "-sV", "timing": "T4"}),
            "os_detection": ("nmap_advanced_scan", {"target": target, "scan_type": "-O", "timing": "T4"}),
            "aggressive": ("nmap_advanced_scan",   {"target": target, "scan_type": "-A", "timing": "T4"}),
            # vulnerability uses a dedicated two-phase method below
            "vulnerability": None,
        }

        # Vulnerability scan: two-phase docker exec, bypasses NyxStrike 300s cap
        if scan_type == "vulnerability" or ("vuln" in scan_type and "script" in scan_type):
            return await self._two_phase_vuln_scan(target)

        if scan_type in _SCAN_MAP:
            tool_name, params = _SCAN_MAP[scan_type]
        elif scan_type.startswith("-"):
            tool_name = "nmap_scan"
            params = {"target": target, "scan_type": scan_type}
        else:
            tool_name = "nmap_scan"
            params = {"target": target, "scan_type": "-T4 -F"}

        try:
            result = await nyxstrike_client.execute_tool(tool_name, params, timeout=240)
            return {
                "status": "success",
                "scan_type": scan_type,
                "target": target,
                "output": result.get("output", ""),
            }
        except Exception as e:
            logger.error(f"Nmap scan error (tool={tool_name}): {e}")
            return {"status": "error", "error": str(e), "target": target}

    async def _two_phase_vuln_scan(self, target: str) -> Dict[str, Any]:
        """
        Deep vulnerability scan bypassing NyxStrike (which caps at 300s).
        Runs directly via docker exec — no server-side timeout.

        Phase 1: full port discovery — nmap -p- -T4  (~2-10 min depending on host)
        Phase 2: version + vuln,vulners on open ports only (bounded by port count)
        Total timeout: 1800s (30 min), controlled by the background thread.
        """
        import re as _re

        logger.info(f"[VulnScan] Phase 1 — full port scan on {target} (via docker exec)")
        try:
            p1_output = await self._run_command_docker_exec(
                f"nmap -p- -T4 --open {target}",
                timeout=900,  # 15 min for full port sweep
            )
        except Exception as e:
            logger.error(f"[VulnScan] Phase 1 failed: {e}")
            return {"status": "error", "error": str(e), "target": target}

        open_ports = _re.findall(r"(\d+)/\w+\s+open", p1_output)
        if not open_ports:
            logger.info(f"[VulnScan] No open ports on {target}")
            return {
                "status": "success",
                "scan_type": "vulnerability",
                "target": target,
                "output": p1_output,
            }

        port_list = ",".join(open_ports)
        logger.info(f"[VulnScan] Phase 2 — version + vuln scripts on ports {port_list} of {target}")
        try:
            p2_output = await self._run_command_docker_exec(
                f"nmap -sV -sC -T4 -p {port_list} --script vuln,vulners {target}",
                timeout=900,  # 15 min for script execution
            )
        except Exception as e:
            logger.warning(f"[VulnScan] Phase 2 failed: {e} — returning phase 1 results only")
            p2_output = f"(vuln script phase failed: {e})"

        combined = p1_output + "\n\n--- Vulnerability Scripts ---\n\n" + p2_output
        return {
            "status": "success",
            "scan_type": "vulnerability",
            "target": target,
            "output": combined,
        }

    async def lan_discovery(self, subnet: str) -> Dict[str, Any]:
        """Ping-scan a CIDR subnet via nmap -sn (works across the Docker bridge into the host LAN).

        Unlike ARP scan, nmap -sn uses ICMP/TCP probes that cross network boundaries,
        so it discovers Windows/Linux hosts on the physical LAN, not just Docker containers.
        """
        logger.info(f"[LAN] nmap -sn {subnet}")
        try:
            output = await self._run_command_docker_exec(
                f"nmap -sn --host-timeout 5s -T4 {subnet}",
                timeout=120,
            )
            hosts = self._parse_nmap_sn_output(output)
            return {
                "status": "success",
                "hosts": hosts,
                "raw_output": output,
                "subnet": subnet,
            }
        except Exception as e:
            logger.error(f"[LAN] Discovery failed: {e}")
            return {"status": "error", "error": str(e), "subnet": subnet}

    def _parse_nmap_sn_output(self, output: str) -> List[Dict[str, str]]:
        """Parse nmap -sn output into a list of {ip, hostname, mac, vendor} dicts."""
        hosts: List[Dict[str, str]] = []
        current: Dict[str, str] = {}
        for line in output.splitlines():
            line = line.strip()
            # example
            # Nmap scan report for myhost.local (192.168.1.5)	
            # group(1) = myhost.local
            # group(2) = 192.168.1.5
            m = re.search(r"Nmap scan report for (?:([^\s(]+)\s+\()?([0-9.]+)\)?", line)
            if m:
                if current.get("ip"):
                    hosts.append(current)
                current = {"ip": m.group(2) or m.group(1)}
                if m.group(1) and m.group(1) != m.group(2):
                    current["hostname"] = m.group(1)
                continue
            # example
            # MAC Address: 00:1A:2B:3C:4D:5E (Apple, Inc.)	
            # group(1) = 00:1A:2B:3C:4D:5E	
            # group(2) = Apple, Inc.
            mac_m = re.search(r"MAC Address:\s+([0-9A-F:]+)\s*\(([^)]*)\)", line, re.IGNORECASE)
            if mac_m and current.get("ip"):
                current["mac"] = mac_m.group(1)
                current["vendor"] = mac_m.group(2)
        if current.get("ip"):
            hosts.append(current)
        return hosts

    def _parse_arp_output(self, output: str) -> List[Dict[str, str]]:
        """Parse ARP scan output to extract hosts."""
        hosts = []
        ip_pattern = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
        mac_pattern = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")

        for line in output.strip().split("\n"):
            parts = line.split("\t")
            if len(parts) >= 2:
                ip = parts[0].strip()
                mac = parts[1].strip()
                if ip_pattern.match(ip) and mac_pattern.match(mac):
                    hosts.append({
                        "ip": ip,
                        "mac": mac,
                        "vendor": parts[2].strip() if len(parts) > 2 else "Unknown",
                    })

        return hosts

    @staticmethod
    async def check_kali_ready(container_name: str = "recoon-kali") -> bool:
        """Check if NyxStrike is reachable (healthy)."""
        from app.services.nyxstrike_client import NYXSTRIKE_BASE_URL
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(NYXSTRIKE_BASE_URL + "/health")
                return resp.status_code == 200
        except Exception:
            # Fallback: check if Docker container is running
            try:
                result = subprocess.run(
                    ["docker", "ps", "--filter", f"name={container_name}", "--format", "{{.Names}}"],
                    capture_output=True, text=True, timeout=5,
                )
                return container_name in result.stdout
            except Exception:
                return False


# ------------------------------------------------------------------
# Async wrapper functions (public API used by background.py / scan.py)
# ------------------------------------------------------------------

async def run_nmap_scan(target: str, scan_type: str = "quick", container_name: str = "recoon-kali") -> Dict[str, Any]:
    """Run nmap scan via NyxStrike."""
    client = MCPKaliClient(container_name)
    return await client.nmap_scan(target, scan_type)


async def run_arp_scan(interface: str = "", subnet: str = "", container_name: str = "recoon-kali") -> Dict[str, Any]:
    """Run host discovery — ARP scan (Docker network) or nmap ping scan (LAN subnet)."""
    client = MCPKaliClient(container_name)
    if subnet:
        return await client.lan_discovery(subnet)
    return await client.arp_scan_local_network(interface)


async def check_kali_status(container_name: str = "recoon-kali") -> bool:
    """Check if Kali / NyxStrike is ready."""
    return await MCPKaliClient.check_kali_ready(container_name)



import re
from typing import Any, Dict, List, Optional
from uuid import UUID

from loguru import logger
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import crud


def _parse_nmap_hosts(raw_output: str) -> List[Dict[str, Any]]:
    hosts: List[Dict[str, Any]] = []

    # Extract URL→IP mapping from preamble lines added by mcp_server_wrapper.
    # Two preamble formats are possible:
    #   URL target:  "[*] URL target: http://example.com/\n[*] Hostname: example.com\n[*] Resolved IP: 1.2.3.4"
    #   Hostname:    "[*] Hostname: example.com\n[*] Resolved IP: 1.2.3.4"
    url_by_ip: Dict[str, str] = {}
    url_match = re.search(r'\[\*\] URL target: (\S+)', raw_output)
    hostname_match = re.search(r'\[\*\] Hostname: (\S+)', raw_output)
    ip_match = re.search(r'\[\*\] Resolved IP: ([0-9.]+)', raw_output)
    if ip_match:
        if url_match:
            url_by_ip[ip_match.group(1)] = url_match.group(1)
        elif hostname_match:
            url_by_ip[ip_match.group(1)] = f"http://{hostname_match.group(1)}"

    lines = raw_output.split("\n") if "\n" in raw_output else raw_output.split(" | ")
    current_host: Optional[Dict[str, Any]] = None
    current_port: Optional[Dict[str, Any]] = None
    in_vulners = False
    in_http_enum = False

    for line in lines:
        trimmed = line.strip().strip("|").strip()

        host_match = re.search(
            r"Nmap scan report for (?:([^\s(]+)\s+\()?([0-9.]+)\)?", trimmed
        )
        if host_match:
            if current_host:
                hosts.append(current_host)
            detected_ip = host_match.group(2) or host_match.group(1)
            current_host = {
                "ip": detected_ip,
                "hostname": host_match.group(1) if host_match.group(1) != host_match.group(2) else None,
                "ports": [],
                "website": url_by_ip.get(detected_ip),
            }
            current_port = None
            in_vulners = False
            in_http_enum = False
            continue

        port_match = re.match(r"^(\d+)/(\w+)\s+(\w+)\s+(.*)", trimmed)
        if port_match and current_host is not None:
            current_port = {
                "port": int(port_match.group(1)),
                "state": port_match.group(3),
                "service": port_match.group(4).strip(),
                "vulnerabilities": [],
                "endpoints": [],
            }
            current_host["ports"].append(current_port)
            in_vulners = False
            in_http_enum = False
            continue

        os_match = re.search(r'OS details:\s*(.+)', trimmed, re.IGNORECASE)
        if os_match and current_host is not None:
            current_host["os"] = os_match.group(1).strip()
        elif not (current_host or {}).get("os"):
            running_match = re.search(r'Running(?:\s*\(JUST GUESSING\))?:\s*(.+)', trimmed, re.IGNORECASE)
            if running_match and current_host is not None:
                current_host["os"] = running_match.group(1).strip()

        if "http-enum:" in trimmed:
            in_http_enum = True
            in_vulners = False
            continue

        if in_http_enum and current_port is not None:
            if trimmed.startswith('/'):
                colon_idx = trimmed.find(':')
                if colon_idx > 1:
                    path = trimmed[:colon_idx].strip()
                    description = trimmed[colon_idx + 1:].strip()
                    current_port["endpoints"].append({"path": path, "description": description})
                continue
            elif not trimmed:
                pass  # blank line — stay in section
            else:
                in_http_enum = False

        if "vulners:" in trimmed:
            in_vulners = True
            in_http_enum = False
            continue

        if in_vulners and current_port is not None:
            vuln_match = re.match(
                r"^([A-Z0-9][\w:\-]+)\s+([\d.]+)\s+(https?://\S+)\s*(\*EXPLOIT\*)?",
                trimmed, re.IGNORECASE
            )
            if vuln_match:
                current_port["vulnerabilities"].append({
                    "cve_id": vuln_match.group(1),
                    "score": float(vuln_match.group(2)),
                    "url": vuln_match.group(3),
                    "is_exploit": bool(vuln_match.group(4)),
                })
                continue
            # cpe line, blank line, or product/version header (e.g. "vsftpd 2.3.4:",
            # "OpenSSH 4.7p1:") — stay in vulners section without storing anything
            if trimmed.startswith("cpe:") or not trimmed or trimmed.endswith(":"):
                continue
            in_vulners = False

        if current_port is not None and re.search(r'\bIDs?\b.*CVE:', trimmed, re.IGNORECASE):
            for cve_id in re.findall(r'CVE:?(CVE-\d{4}-\d+)', trimmed, re.IGNORECASE):
                if not any(v["cve_id"] == cve_id for v in current_port["vulnerabilities"]):
                    current_port["vulnerabilities"].append({
                        "cve_id": cve_id,
                        "score": None,
                        "url": f"https://vulners.com/cve/{cve_id}",
                        "is_exploit": False,
                    })

        mac_match = re.search(
            r"MAC Address:\s+([0-9A-F:]+)\s*\(([^)]*)\)?", trimmed, re.IGNORECASE
        )
        if mac_match and current_host is not None:
            current_host["mac"] = mac_match.group(1)
            current_host["vendor"] = mac_match.group(2)

    if current_host:
        hosts.append(current_host)

    # Merge duplicate hosts (same IP) — happens with two-phase scans
    merged: Dict[str, Dict[str, Any]] = {}
    for h in hosts:
        ip = h["ip"]
        if ip in merged:
            existing = merged[ip]
            existing_ports = {p["port"]: p for p in existing["ports"]}
            for p in h["ports"]:
                port_num = p["port"]
                if port_num in existing_ports:
                    old = existing_ports[port_num]
                    if len(p.get("service", "")) > len(old.get("service", "")):
                        old["service"] = p["service"]
                    old_vuln_ids = {v["cve_id"] for v in old.get("vulnerabilities", [])}
                    for v in p.get("vulnerabilities", []):
                        if v["cve_id"] not in old_vuln_ids:
                            old.setdefault("vulnerabilities", []).append(v)
                else:
                    existing_ports[port_num] = p
            existing["ports"] = list(existing_ports.values())
            for field in ("hostname", "mac", "vendor", "os", "website"):
                if not existing.get(field) and h.get(field):
                    existing[field] = h[field]
        else:
            merged[ip] = h

    return list(merged.values())


def _parse_arp_hosts(result: Any) -> List[Dict[str, Any]]:
    if isinstance(result, dict) and "hosts" in result:
        return [
            {"ip": h.get("ip", ""), "mac": h.get("mac"), "vendor": h.get("vendor"), "ports": []}
            for h in result["hosts"]
            if h.get("ip")
        ]
    return []


def _extract_target_from_command(command: str) -> str:
    """Best-effort extraction of the scan target (IP/CIDR/hostname) from a command."""
    m = re.search(r'((?:\d{1,3}\.){3}\d{1,3}(?:/\d+)?)', command)
    if m:
        return m.group(1)
    for token in reversed(command.split()):
        if not token.startswith('-') and token not in ('nmap', 'arp-scan', 'masscan', 'sudo'):
            return token
    return ""


async def _persist_hosts(
    db: AsyncSession, user_id: UUID, hosts: List[Dict[str, Any]]
) -> None:
    vuln_count = 0
    for h in hosts:
        host_record = await crud.upsert_host(
            db, user_id, h["ip"],
            mac=h.get("mac"), vendor=h.get("vendor"),
            hostname=h.get("hostname"), os=h.get("os"),
            website=h.get("website"),
        )
        for p in h.get("ports", []):
            port_record = await crud.upsert_port(
                db, host_record.id, p["port"],
                state=p.get("state", "open"),
                service=p.get("service"),
                endpoints=p.get("endpoints") or None,
            )
            for v in p.get("vulnerabilities", []):
                await crud.upsert_vulnerability(
                    db, port_record.id,
                    cve_id=v["cve_id"],
                    score=v.get("score"),
                    url=v.get("url"),
                    is_exploit=v.get("is_exploit", False),
                )
                vuln_count += 1
    await db.commit()
    if vuln_count:
        logger.info(f"Persisted {vuln_count} vulnerabilities")

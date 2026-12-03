"""
Scan API Routes
Handles security scanning operations.
"""

import uuid as _uuid
from datetime import datetime
from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from loguru import logger

from app.models.schemas import ScanRequest, ScanResult, BackgroundTask, CveAttackRequest, CveAttackResponse
from app.core.state import AppState, get_app_state
from app.core.auth import get_current_user
from app.core.command_guard import is_targeting_host
from app.db.database import get_db, AsyncSessionLocal
from app.db import crud
from app.db.models import User
from app.services.background import (
    BackgroundExecutor,
    TaskType,
    TaskPriority,
    create_nmap_task,
    create_arp_scan_task,
    create_vulnerability_scan_task,
    create_cve_exploit_task,
    create_msf_check_task,
)
from app.services.mcp_client import check_kali_status
from app.api.routes.scan_parsing_helper import (
    _parse_nmap_hosts,
    _parse_arp_hosts,
    _persist_hosts,
    _extract_target_from_command,
)

router = APIRouter(prefix="/scan", tags=["scan"])


@router.get("/kali-status")
async def get_kali_status():
    """Check if the Kali container is ready for scanning."""
    try:
        is_ready = await check_kali_status()
        return {
            "ready": is_ready,
            "message": "Kali scanner is ready" if is_ready else "Kali scanner is not available"
        }
    except Exception as e:
        logger.error(f"Kali status check failed: {e}")
        return {
            "ready": False,
            "message": f"Status check failed: {str(e)}"
        }


@router.post("/arp", response_model=BackgroundTask)
async def start_arp_scan(
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    state: AppState = Depends(get_app_state),
    subnet: Optional[str] = None,
) -> BackgroundTask:
    """Start a background host-discovery scan.

    Without `subnet`: ARP-scans the Docker internal network (finds containers).
    With `subnet` (e.g. 192.168.1.0/24): nmap ping-scans that CIDR, which works
    across the Docker bridge into the Windows/Linux host LAN.
    """
    if not state.is_ready:
        raise HTTPException(status_code=503, detail="Service not ready")
    if not state.background_executor:
        raise HTTPException(status_code=503, detail="Background executor not available")

    if subnet:
        logger.info(f"Starting LAN discovery on {subnet} (user={user.username})")
        task_id = create_arp_scan_task(
            executor=state.background_executor,
            subnet=subnet,
        )
        task_name = f"LAN Discovery: {subnet}"
        target = subnet
    else:
        logger.info(f"Starting ARP scan on Docker network (user={user.username})")
        task_id = create_arp_scan_task(executor=state.background_executor)
        task_name = "ARP Scan - Local Network"
        target = "local_network"

    try:
        await crud.create_scan(db, user.id, task_id, task_name, "arp", target)
        await db.commit()

        task_status = state.background_executor.get_task_status(task_id)
        return BackgroundTask(
            task_id=task_id,
            task_name=task_name,
            status=task_status["status"],
            progress=task_status["progress"],
            progress_message=task_status["progress_message"],
            created_at=task_status["created_at"]
        )
    except Exception as e:
        logger.error(f"Failed to start ARP/LAN scan: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/nmap", response_model=BackgroundTask)
async def start_nmap_scan(
    request: ScanRequest,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    state: AppState = Depends(get_app_state)
) -> BackgroundTask:
    """Start a background nmap scan via MCP."""
    if not state.is_ready:
        raise HTTPException(status_code=503, detail="Service not ready")

    if not state.background_executor:
        raise HTTPException(status_code=503, detail="Background executor not available")

    scan_type = request.options or "quick"

    # Normalize flag strings to canonical scan type names for critical routing paths.
    # Only remap what changes behavior — everything else passes through as raw flags.
    if scan_type.startswith("-"):
        s = scan_type.lower()
        if "--script vuln" in s or "--script=vuln" in s:
            # Must route through two-phase docker exec, not NyxStrike endpoint
            scan_type = "vulnerability"
        elif "--osscan" in s or (s.startswith("-o") and (" " in s or s == "-o")):
            # nmap_advanced_scan handles -O better than nmap_scan
            scan_type = "os_detection"

    blocked, reason = is_targeting_host(request.target)
    if blocked:
        logger.warning(f"Blocked nmap scan targeting host: {request.target!r}")
        raise HTTPException(status_code=403, detail=reason)

    logger.info(f"Starting nmap scan: target={request.target}, scan_type={scan_type}, user={user.username}")

    try:
        task_id = create_nmap_task(
            executor=state.background_executor,
            target=request.target,
            scan_type=scan_type
        )

        # Persist scan record to DB
        await crud.create_scan(
            db, user.id, task_id, f"Nmap scan: {request.target}",
            "nmap", request.target, options=scan_type
        )
        await db.commit()

        task_status = state.background_executor.get_task_status(task_id)

        return BackgroundTask(
            task_id=task_id,
            task_name=f"Nmap scan: {request.target}",
            status=task_status["status"],
            progress=task_status["progress"],
            progress_message=task_status["progress_message"],
            created_at=task_status["created_at"]
        )

    except Exception as e:
        logger.error(f"Failed to start nmap scan: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/vulnerability", response_model=BackgroundTask)
async def start_vulnerability_scan(
    request: ScanRequest,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    state: AppState = Depends(get_app_state)
) -> BackgroundTask:
    """Start a background vulnerability scan."""
    if not state.is_ready:
        raise HTTPException(status_code=503, detail="Service not ready")

    if not state.background_executor:
        raise HTTPException(status_code=503, detail="Background executor not available")

    blocked, reason = is_targeting_host(request.target)
    if blocked:
        logger.warning(f"Blocked vulnerability scan targeting host: {request.target!r}")
        raise HTTPException(status_code=403, detail=reason)

    logger.info(f"Starting vulnerability scan: target={request.target}, user={user.username}")

    try:
        executor = state.background_executor

        def _on_vuln_complete(result):
            """After the vuln scan finishes, kick off an MSF module check for found CVEs."""
            logger.info(f"[VulnScan] Callback fired — result type={type(result).__name__}, len={len(result) if isinstance(result, str) else 'N/A'}")
            try:
                if not isinstance(result, str):
                    logger.warning(f"[VulnScan] Skipping MSF check — result is {type(result).__name__}, not str")
                    return
                hosts = _parse_nmap_hosts(result)
                cve_ids = list(dict.fromkeys(
                    v["cve_id"]
                    for h in hosts
                    for p in h.get("ports", [])
                    for v in p.get("vulnerabilities", [])
                    if v.get("cve_id", "").startswith("CVE-")
                ))
                logger.info(f"[VulnScan] Parsed {len(hosts)} host(s), {len(cve_ids)} unique CVEs")
                if cve_ids:
                    create_msf_check_task(executor, cve_ids)
                    logger.info(f"[VulnScan] MSF check task submitted for {len(cve_ids)} CVEs")
                else:
                    logger.info("[VulnScan] No CVEs found — skipping MSF check")
            except Exception as e:
                logger.error(f"[VulnScan] MSF check callback failed: {e}", exc_info=True)

        task_id = create_vulnerability_scan_task(
            executor=executor,
            target=request.target,
            callback=_on_vuln_complete,
        )

        # Persist scan record to DB
        await crud.create_scan(
            db, user.id, task_id, f"Vulnerability scan: {request.target}",
            "vulnerability", request.target
        )
        await db.commit()

        task_status = state.background_executor.get_task_status(task_id)

        return BackgroundTask(
            task_id=task_id,
            task_name=f"Vulnerability scan: {request.target}",
            status=task_status["status"],
            progress=task_status["progress"],
            progress_message=task_status["progress_message"],
            created_at=task_status["created_at"]
        )

    except Exception as e:
        logger.error(f"Failed to start vulnerability scan: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/cve-attack", response_model=CveAttackResponse)
async def start_cve_attack(
    request: CveAttackRequest,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    state: AppState = Depends(get_app_state)
) -> CveAttackResponse:
    """Start a CVE exploit attempt using Metasploit."""
    if not state.is_ready:
        raise HTTPException(status_code=503, detail="Service not ready")

    if not state.background_executor:
        raise HTTPException(status_code=503, detail="Background executor not available")

    logger.info(f"Starting CVE attack: {request.cve_id} on {request.target_ip}:{request.target_port}, user={user.username}")

    try:
        task_id = create_cve_exploit_task(
            executor=state.background_executor,
            cve_id=request.cve_id,
            target_ip=request.target_ip,
            target_port=request.target_port,
            cvss_score=request.cvss_score,
            module=request.module
        )

        # Persist scan record to DB
        await crud.create_scan(
            db, user.id, task_id, f"CVE Exploit: {request.cve_id}",
            "cve_exploit", f"{request.target_ip}:{request.target_port}",
            options=request.cve_id
        )
        await db.commit()

        return CveAttackResponse(
            task_id=task_id,
            message=f"CVE exploit attempt started for {request.cve_id} on {request.target_ip}:{request.target_port}",
            status="started"
        )

    except Exception as e:
        logger.error(f"Failed to start CVE attack: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/check-msf-bulk")
async def check_msf_bulk(
    request: dict,
    user: User = Depends(get_current_user),
    state: AppState = Depends(get_app_state),
):
    """
    Check which CVEs have Metasploit modules.
    Builds a full CVE→module index on first call (one grep pass, ~5s).
    Subsequent calls are instant dict lookups.
    """
    from app.services.metasploit_client import build_msf_index

    cve_ids: List[str] = request.get("cve_ids", [])
    if not cve_ids:
        return {"results": {}}

    # Build the index once on first use; skip if already building (background task will finish it)
    if state.msf_module_index is None and not state._msf_index_building:
        state._msf_index_building = True
        logger.info("[MSF] Index not ready — building now…")
        try:
            state.msf_module_index = await build_msf_index()
        finally:
            state._msf_index_building = False

    index = state.msf_module_index or {}
    results = {cve_id: index.get(cve_id) for cve_id in cve_ids}
    return {"results": results, "building": state._msf_index_building}


@router.post("/msf-exec")
async def msf_exec_command(
    request: dict,
    user: User = Depends(get_current_user),
):
    """Execute a command in an active Meterpreter tmux session."""
    session_name = request.get("session_name", "").strip()
    command = request.get("command", "").strip()
    if not session_name or not command:
        raise HTTPException(status_code=400, detail="session_name and command are required")
    # Basic safety: block dangerous escape attempts
    if any(c in session_name for c in (";", "&", "|", "$", "`", "\n")):
        raise HTTPException(status_code=400, detail="Invalid session name")
    from app.services.metasploit_client import run_msf_exec
    output = await run_msf_exec(session_name, command)
    return {"output": output, "session_name": session_name}


@router.delete("/msf-session/{session_name}")
async def kill_msf_session(
    session_name: str,
    user: User = Depends(get_current_user),
    state: AppState = Depends(get_app_state),
):
    """Kill an active Meterpreter tmux session."""
    if any(c in session_name for c in (";", "&", "|", "$", "`", "\n")):
        raise HTTPException(status_code=400, detail="Invalid session name")
    from app.services.metasploit_client import MetasploitClient
    client = MetasploitClient()
    await client._run_command_docker_exec(
        f"tmux kill-session -t {session_name} 2>/dev/null; true", timeout=5
    )
    state.active_msf_sessions.pop(session_name, None)
    return {"status": "killed", "session_name": session_name}


@router.get("/tasks", response_model=List[BackgroundTask])
async def list_tasks(
    status: Optional[str] = None,
    user: User = Depends(get_current_user),
    state: AppState = Depends(get_app_state)
) -> List[BackgroundTask]:
    """List all scan tasks, optionally filtered by status."""
    if not state.background_executor:
        return []

    if status == "running":
        tasks = state.background_executor.get_running_tasks()
    elif status == "pending":
        tasks = state.background_executor.get_pending_tasks()
    else:
        tasks = state.background_executor.get_all_tasks()

    return [
        BackgroundTask(
            task_id=t["task_id"],
            task_name=t["task_name"],
            status=t["status"],
            progress=t["progress"],
            progress_message=t["progress_message"],
            created_at=t["created_at"],
            started_at=t.get("started_at"),
            completed_at=t.get("completed_at"),
            error=t.get("error")
        )
        for t in tasks
    ]


@router.get("/tasks/{task_id}", response_model=ScanResult)
async def get_task_result(
    task_id: str,
    user: User = Depends(get_current_user),
    state: AppState = Depends(get_app_state)
) -> ScanResult:
    """Get the result of a specific scan task."""
    if not state.background_executor:
        raise HTTPException(status_code=503, detail="Background executor not available")

    task = state.background_executor.get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")

    # Update DB record and persist discovered hosts if task completed
    if task.status in ("completed", "failed"):
        try:
            async with AsyncSessionLocal() as db:
                # Update scan record
                await crud.update_scan_result(
                    db, task_id, task.status,
                    result_json=task.result if task.status == "completed" else None,
                    error=task.error
                )

                # Parse and persist discovered hosts
                if task.status == "completed" and task.result:
                    try:
                        hosts = []
                        if isinstance(task.result, str):
                            hosts = _parse_nmap_hosts(task.result)
                        elif isinstance(task.result, dict):
                            if "hosts" in task.result:
                                hosts = _parse_arp_hosts(task.result)
                            elif "output" in task.result:
                                output_str = task.result.get("output", "")
                                if output_str:
                                    hosts = _parse_nmap_hosts(output_str)

                        if hosts:
                            # Get user_id from the scan record
                            scan_record = await crud.get_scan_by_task_id(db, task_id)
                            if scan_record:
                                await _persist_hosts(db, scan_record.user_id, hosts)
                                logger.info(f"Persisted {len(hosts)} hosts from task {task_id}")
                    except Exception as parse_err:
                        logger.warning(f"Failed to parse/persist hosts: {parse_err}")
        except Exception as e:
            logger.warning(f"Failed to update scan result in DB: {e}")

    return ScanResult(
        task_id=task.task_id,
        task_name=task.task_name,
        status=task.status,
        result=task.result if task.status == "completed" else None,
        error=task.error,
        started_at=task.started_at,
        completed_at=task.completed_at
    )


@router.delete("/tasks/{task_id}")
async def cancel_task(
    task_id: str,
    user: User = Depends(get_current_user),
    state: AppState = Depends(get_app_state)
):
    """Cancel a pending task."""
    if not state.background_executor:
        raise HTTPException(status_code=503, detail="Background executor not available")

    if state.background_executor.cancel_task(task_id):
        return {"status": "cancelled", "task_id": task_id}
    else:
        raise HTTPException(
            status_code=400,
            detail="Cannot cancel task (may already be running or completed)"
        )


# =====================================================================
# Scan History (DB-backed)
# =====================================================================

@router.get("/history")
async def get_scan_history(
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """List all scan records from the database."""
    scans = await crud.list_scans(db, user.id)
    return {
        "scans": [
            {
                "id": str(s.id),
                "task_id": s.task_id,
                "task_name": s.task_name,
                "scan_type": s.scan_type,
                "target": s.target,
                "options": s.options,
                "status": s.status,
                "result_json": s.result_json,
                "error": s.error,
                "started_at": s.started_at.isoformat() if s.started_at else None,
                "completed_at": s.completed_at.isoformat() if s.completed_at else None,
            }
            for s in scans
        ],
        "total": len(scans)
    }


@router.get("/hosts")
async def get_discovered_hosts(
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """List all discovered hosts with ports and vulnerabilities."""
    hosts = await crud.get_hosts(db, user.id)
    return {
        "hosts": [
            {
                "id": str(h.id),
                "ip": h.ip,
                "mac": h.mac,
                "vendor": h.vendor,
                "hostname": h.hostname,
                "website": h.website,
                "os": h.os,
                "first_seen": h.first_seen.isoformat() if h.first_seen else None,
                "last_seen": h.last_seen.isoformat() if h.last_seen else None,
                "ports": [
                    {
                        "id": str(p.id),
                        "port": p.port,
                        "state": p.state,
                        "service": p.service,
                        "endpoints": p.endpoints_json or [],
                        "vulnerabilities": [
                            {
                                "id": str(v.id),
                                "cve_id": v.cve_id,
                                "score": v.score,
                                "url": v.url,
                                "is_exploit": v.is_exploit,
                            }
                            for v in (p.vulnerabilities or [])
                        ]
                    }
                    for p in (h.ports or [])
                ]
            }
            for h in hosts
        ],
        "total": len(hosts)
    }


@router.delete("/history/{scan_id}")
async def delete_scan_record(
    scan_id: UUID,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Delete a scan record. A malformed scan_id is rejected with 422."""
    deleted = await crud.delete_scan(db, scan_id, user.id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Scan not found")
    return {"status": "deleted", "scan_id": str(scan_id)}


@router.post("/import")
async def import_scan_output(
    request: dict,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Persist raw nmap/arp-scan output from the kali terminal into the host table.
    Body: { "output": "<raw nmap output>", "command": "<optional command string>" }
    """
    raw_output = request.get("output", "").strip()
    command = request.get("command", "nmap")

    if not raw_output:
        raise HTTPException(status_code=422, detail="output field is required")

    hosts = _parse_nmap_hosts(raw_output)
    target = _extract_target_from_command(command)

    task_id = str(_uuid.uuid4())
    scan = await crud.create_scan(
        db, user.id, task_id,
        f"Import: {target or command[:50]}",
        "import", target or command[:100],
        options=command,
    )
    await crud.update_scan_result(db, task_id, "completed", result_json=raw_output)

    if hosts:
        await _persist_hosts(db, user.id, hosts)

    await db.commit()

    vuln_count = sum(
        len(p.get("vulnerabilities", []))
        for h in hosts for p in h.get("ports", [])
    )
    logger.info(f"Imported scan {scan.id}: {len(hosts)} hosts, {vuln_count} vulnerabilities")

    return {
        "status": "imported",
        "scan_id": str(scan.id),
        "hosts": len(hosts),
        "vulnerabilities": vuln_count,
    }


@router.delete("/history")
async def delete_all_scan_records(
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Delete all scan records for the current user."""
    count = await crud.delete_all_scans(db, user.id)
    return {"status": "deleted", "count": count}


@router.delete("/hosts")
async def delete_all_discovered_hosts(
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Delete all discovered hosts for the current user."""
    count = await crud.delete_all_hosts(db, user.id)
    return {"status": "deleted", "count": count}


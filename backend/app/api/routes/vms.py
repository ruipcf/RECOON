"""
Training VM Management API Routes
"""

import asyncio
import time
import uuid
from collections import OrderedDict
from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException
from loguru import logger

from app.core.state import AppState, get_app_state
from app.core.auth import get_current_user
from app.core.command_guard import is_targeting_host
from app.db.database import AsyncSessionLocal
from app.db import crud
from app.db.models import User
from app.models.schemas import (
    VMInfo, VMListResponse, VMActionResponse,
    VMCreateRequest, VMCreateResponse,
    VMImportRequest, VMImportResponse, VMImportResult,
    CMDRequest, CMDSubmitResponse, CMDTaskStatus,
    VMDeleteResponse,
)
from app.api.routes.scan_parsing_helper import _parse_nmap_hosts, _persist_hosts

# In-memory store for terminal task results (keeps last 200 entries)
_cmd_tasks: OrderedDict[str, Dict[str, Any]] = OrderedDict()
_CMD_TASKS_MAX = 200


def _store_cmd_task(task_id: str, data: Dict[str, Any]) -> None:
    _cmd_tasks[task_id] = data
    while len(_cmd_tasks) > _CMD_TASKS_MAX:
        _cmd_tasks.popitem(last=False)

router = APIRouter()


@router.get("/vms/list", response_model=VMListResponse)
async def list_vms(
    user: User = Depends(get_current_user),
    state: AppState = Depends(get_app_state),
):
    """List all training VMs with current status."""
    if not state.docker_manager:
        raise HTTPException(status_code=503, detail="Docker manager not initialized")

    try:
        vms_data = await asyncio.to_thread(state.docker_manager.list_all_vms)
        vms = [VMInfo(**vm) for vm in vms_data]
        total_running = sum(1 for vm in vms if vm.status == "running")
        return VMListResponse(vms=vms, total_running=total_running)
    except Exception as e:
        logger.error(f"Failed to list VMs: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/vms/{vm_id}/start", response_model=VMActionResponse)
async def start_vm(
    vm_id: str,
    user: User = Depends(get_current_user),
    state: AppState = Depends(get_app_state),
):
    """Start a training VM."""
    if not state.docker_manager:
        raise HTTPException(status_code=503, detail="Docker manager not initialized")

    try:
        result = await asyncio.to_thread(state.docker_manager.start_vm, vm_id)
        return VMActionResponse(**result)
    except Exception as e:
        logger.error(f"Failed to start VM {vm_id}: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/vms/{vm_id}/stop", response_model=VMActionResponse)
async def stop_vm(
    vm_id: str,
    user: User = Depends(get_current_user),
    state: AppState = Depends(get_app_state),
):
    """Stop a training VM."""
    if not state.docker_manager:
        raise HTTPException(status_code=503, detail="Docker manager not initialized")

    try:
        result = await asyncio.to_thread(state.docker_manager.stop_vm, vm_id)
        return VMActionResponse(**result)
    except Exception as e:
        logger.error(f"Failed to stop VM {vm_id}: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/vms/{vm_id}/status", response_model=VMInfo)
async def get_vm_status(
    vm_id: str,
    user: User = Depends(get_current_user),
    state: AppState = Depends(get_app_state),
):
    """Get detailed status of a single VM."""
    if not state.docker_manager:
        raise HTTPException(status_code=503, detail="Docker manager not initialized")

    try:
        vms = await asyncio.to_thread(state.docker_manager.list_all_vms)
        for vm in vms:
            if vm["vm_id"] == vm_id:
                return VMInfo(**vm)
        raise HTTPException(status_code=404, detail=f"VM '{vm_id}' not found")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get VM status {vm_id}: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/vms/create", response_model=VMCreateResponse)
async def create_custom_vm(
    request: VMCreateRequest,
    user: User = Depends(get_current_user),
    state: AppState = Depends(get_app_state),
):
    """Create a custom training VM."""
    if not state.docker_manager:
        raise HTTPException(status_code=503, detail="Docker manager not initialized")

    try:
        result = await asyncio.to_thread(
            state.docker_manager.create_custom_vm,
            request.name, request.base_image, request.services,
            request.ports, request.vulnerabilities,
        )
        return VMCreateResponse(**result)
    except Exception as e:
        logger.error(f"Failed to create custom VM: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/vms/{vm_id}", response_model=VMDeleteResponse)
async def delete_vm(
    vm_id: str,
    user: User = Depends(get_current_user),
    state: AppState = Depends(get_app_state),
):
    """Delete a custom VM (predefined VMs cannot be deleted)."""
    if not state.docker_manager:
        raise HTTPException(status_code=503, detail="Docker manager not initialized")

    result = await asyncio.to_thread(state.docker_manager.delete_vm, vm_id)
    if result["status"] == "error":
        raise HTTPException(status_code=400, detail=result["message"])
    return VMDeleteResponse(**result)


@router.post("/vms/import", response_model=VMImportResponse)
async def import_compose(
    request: VMImportRequest,
    user: User = Depends(get_current_user),
    state: AppState = Depends(get_app_state),
):
    """Import VMs from a docker-compose YAML string.

    Parses the compose file and registers each service as a custom VM.
    """
    if not state.docker_manager:
        raise HTTPException(status_code=503, detail="Docker manager not initialized")

    try:
        import yaml
        compose = yaml.safe_load(request.compose_content)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid YAML: {e}")

    services = compose.get("services", {})
    if not services:
        raise HTTPException(status_code=400, detail="No services found in docker-compose file")

    results: list[VMImportResult] = []

    for svc_name, svc_cfg in services.items():
        image = svc_cfg.get("image", "")

        # Services that only define `build:` without an `image:` tag cannot be
        # imported — they require a local build step first.
        if not image:
            build_cfg = svc_cfg.get("build")
            if build_cfg:
                message = (
                    "Build-only service (no image: tag). "
                    "Run 'docker compose build' first, then re-export with an image: tag."
                )
            else:
                message = "No image or build directive found — this may be a compose override file."
            results.append(VMImportResult(
                service_name=svc_name,
                vm_id="",
                status="skipped",
                message=message,
            ))
            continue

        # Parse ports: entries can be "host:container", "container", or int
        raw_ports = svc_cfg.get("ports", [])
        parsed_ports: list[int] = []
        for p in raw_ports:
            try:
                parts = str(p).split(":")
                parsed_ports.append(int(parts[0]))
            except (ValueError, IndexError):
                pass

        environment = svc_cfg.get("environment", {})
        vuln_hints = list(environment.keys())[:5] if isinstance(environment, dict) else []

        try:
            result = await asyncio.to_thread(
                state.docker_manager.create_custom_vm,
                svc_name, image, [], parsed_ports, vuln_hints,
            )
            results.append(VMImportResult(
                service_name=svc_name,
                vm_id=result.get("vm_id", svc_name),
                status=result.get("status", "error"),
                message=result.get("message", ""),
            ))
        except Exception as e:
            logger.error(f"Failed to import service {svc_name}: {e}")
            results.append(VMImportResult(
                service_name=svc_name,
                vm_id="",
                status="error",
                message=str(e),
            ))

    imported = sum(1 for r in results if r.status not in ("error", "skipped"))
    failed = sum(1 for r in results if r.status == "error")
    return VMImportResponse(imported=imported, failed=failed, results=results)


@router.post("/vms/cmd", response_model=CMDSubmitResponse)
async def submit_command(
    request: CMDRequest,
    user: User = Depends(get_current_user),
):
    """Submit a shell command; returns a task_id to poll for results."""
    blocked, reason = is_targeting_host(request.command)
    if blocked:
        logger.warning(f"Blocked CMD targeting host: {request.command!r}")
        raise HTTPException(status_code=403, detail=reason)

    task_id = f"terminal-{uuid.uuid4().hex[:10]}"
    command = request.command
    user_id = user.id

    _store_cmd_task(task_id, {"status": "running", "command": command})

    async def _run() -> None:
        start = time.time()
        try:
            from app.services.nyxstrike_client import nyxstrike_client
            hs_result = await nyxstrike_client.execute_command(command, timeout=None)
            elapsed = round(time.time() - start, 2)
            output = hs_result.get("output", "")
            exit_code = hs_result.get("exit_code", 0)

            _store_cmd_task(task_id, {
                "status": "done",
                "command": command,
                "output": output,
                "exit_code": exit_code,
                "execution_time": elapsed,
            })

            # Auto-import nmap results into the host table
            cmd_lower = command.strip().lstrip("sudo ").lower()
            if exit_code == 0 and cmd_lower.startswith("nmap") and "Nmap scan report" in output:
                try:
                    hosts = _parse_nmap_hosts(output)
                    if hosts:
                        async with AsyncSessionLocal() as db:
                            scan_task_id = f"terminal-{int(time.time())}"
                            await crud.create_scan(
                                db, user_id, scan_task_id,
                                f"Terminal: {command[:80]}",
                                "import", command[:100],
                                options=command,
                            )
                            await crud.update_scan_result(db, scan_task_id, "completed", result_json=output)
                            await _persist_hosts(db, user_id, hosts)
                        logger.info(f"Auto-imported {len(hosts)} host(s) from terminal nmap")
                except Exception as parse_err:
                    logger.warning(f"Terminal nmap auto-import failed: {parse_err}")
        except Exception as e:
            elapsed = round(time.time() - start, 2)
            logger.error(f"Terminal command failed ({task_id}): {e}")
            _store_cmd_task(task_id, {
                "status": "error",
                "command": command,
                "output": str(e),
                "exit_code": -1,
                "execution_time": elapsed,
            })

    asyncio.create_task(_run())
    return CMDSubmitResponse(task_id=task_id)


@router.get("/vms/cmd/result/{task_id}", response_model=CMDTaskStatus)
async def get_cmd_result(
    task_id: str,
    user: User = Depends(get_current_user),
):
    """Poll for the result of a submitted terminal command."""
    result = _cmd_tasks.get(task_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Task not found or expired")
    return CMDTaskStatus(task_id=task_id, **result)

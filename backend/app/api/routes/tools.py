"""
Tools API Routes — list and execute NyxStrike MCP tools
"""

from fastapi import APIRouter, Depends, HTTPException
from loguru import logger
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import get_current_user
from app.core.state import AppState, get_app_state
from app.db.database import get_db
from app.db.models import User
from app.db import crud
from app.models.schemas import (
    ToolInfo, ToolParam, ToolListResponse,
    ToolExecuteRequest, ToolExecuteResponse,
    MCPStatusResponse,
)

router = APIRouter()

_TOOL_CATEGORIES: dict[str, str] = {
    "nmap_scan": "Network Recon",
    "nmap_advanced_scan": "Network Recon",
    "rustscan_fast_scan": "Network Recon",
    "masscan_high_speed": "Network Recon",
    "arp_scan_discovery": "Network Recon",
    "autorecon_comprehensive": "Network Recon",
    "gobuster_scan": "Web Scanning",
    "feroxbuster_scan": "Web Scanning",
    "ffuf_scan": "Web Scanning",
    "dirb_scan": "Web Scanning",
    "katana_crawl": "Web Scanning",
    "hakrawler_crawl": "Web Scanning",
    "httpx_probe": "Web Scanning",
    "nikto_scan": "Web Vulnerabilities",
    "nuclei_scan": "Web Vulnerabilities",
    "wpscan_analyze": "Web Vulnerabilities",
    "wafw00f_scan": "Web Vulnerabilities",
    "dalfox_scan": "Web Vulnerabilities",
    "sqlmap_scan": "Web Vulnerabilities",
    "hydra_attack": "Brute Force",
    "john_crack": "Brute Force",
    "hashcat_crack": "Brute Force",
    "metasploit_run": "Exploitation",
    "msfvenom_payload": "Exploitation",
    "searchsploit_search": "Exploitation",
    "enum4linux_scan": "Network Services",
    "enum4linux_ng_advanced": "Network Services",
    "smbmap_scan": "Network Services",
    "netexec_scan": "Network Services",
    "rpcclient_enumeration": "Network Services",
    "nbtscan_netbios": "Network Services",
    "subfinder_scan": "OSINT",
    "amass_scan": "OSINT",
    "dnsenum_scan": "OSINT",
    "fierce_scan": "OSINT",
    "gau_urls": "OSINT",
    "waybackurls_fetch": "OSINT",
    "binwalk_analysis": "Forensics",
    "volatility3_memory": "Forensics",
    "radare2_analysis": "Forensics",
    "checksec_binary": "Forensics",
    "execute_command": "Terminal",
}


def _get_category(tool_name: str) -> str:
    return _TOOL_CATEGORIES.get(tool_name, "Other")


@router.get("/tools/list", response_model=ToolListResponse)
async def list_tools(
    user: User = Depends(get_current_user),
):
    """List all available NyxStrike tools with descriptions and params."""
    from app.services.nyxstrike_client import TOOL_CATALOG

    tools: list[ToolInfo] = []
    for tool_name, entry in TOOL_CATALOG.items():
        params_raw = entry.get("params", {})
        required_set = set(entry.get("required", []))
        params = [
            ToolParam(
                name=param_name,
                default=str(defaults[0]) if isinstance(defaults, tuple) else str(defaults),
                description=defaults[1] if isinstance(defaults, tuple) and len(defaults) > 1 else "",
                required=param_name in required_set,
            )
            for param_name, defaults in params_raw.items()
        ]
        tools.append(ToolInfo(
            name=tool_name,
            description=entry.get("description", ""),
            category=_get_category(tool_name),
            params=params,
        ))

    return ToolListResponse(tools=tools, total=len(tools))


@router.post("/tools/execute", response_model=ToolExecuteResponse)
async def execute_tool(
    request: ToolExecuteRequest,
    user: User = Depends(get_current_user),
    state: AppState = Depends(get_app_state),
    db: AsyncSession = Depends(get_db),
):
    """Execute a NyxStrike tool as a background task."""
    from app.services.nyxstrike_client import nyxstrike_client, TOOL_CATALOG

    if request.tool_name not in TOOL_CATALOG:
        raise HTTPException(status_code=404, detail=f"Unknown tool: {request.tool_name}")

    if not state.background_executor:
        raise HTTPException(status_code=503, detail="Background executor not initialized")

    from app.services.background import TaskType, TaskPriority, _run_async_in_thread

    # tool_func must be a plain sync callable that accepts a dict of args
    params_snapshot = dict(request.params)
    tool_name_snapshot = request.tool_name

    def _run_sync(args: dict):
        return _run_async_in_thread(
            nyxstrike_client.execute_tool(tool_name_snapshot, params_snapshot)
        )

    task_id = state.background_executor.submit_task(
        task_name=f"Tool: {request.tool_name}",
        tool_func=_run_sync,
        args={},
        task_type=TaskType.GENERIC,
        priority=TaskPriority.NORMAL,
    )

    # Persist a scan record so GET /scan/tasks/{task_id} can write results back to DB
    target = request.params.get("target", "")
    await crud.create_scan(
        db, user.id, task_id,
        f"Tool: {request.tool_name}",
        "tool", target or request.tool_name,
        options=str(request.params) if request.params else None,
    )
    await db.commit()

    return ToolExecuteResponse(
        task_id=task_id,
        message=f"Tool '{request.tool_name}' started",
        status="started",
    )


@router.get("/tools/mcp-status", response_model=MCPStatusResponse)
async def get_mcp_status(
    user: User = Depends(get_current_user),
):
    """Return NyxStrike / MCP health status."""
    from app.services.nyxstrike_client import nyxstrike_client

    try:
        import httpx
        import os
        kali_url = os.environ.get("NYXSTRIKE_SERVER_URL", "http://kali:8888").rstrip("/")
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(f"{kali_url}/health")
            data = resp.json()
            tool_count = len(nyxstrike_client.available_tool_names())
            return MCPStatusResponse(
                healthy=resp.status_code == 200,
                url=kali_url,
                tool_count=tool_count,
                message=data.get("status", "ok"),
            )
    except Exception as e:
        logger.warning(f"MCP health check failed: {e}")
        import os
        kali_url = os.environ.get("NYXSTRIKE_SERVER_URL", "http://kali:8888").rstrip("/")
        return MCPStatusResponse(
            healthy=False,
            url=kali_url,
            tool_count=0,
            message=str(e),
        )

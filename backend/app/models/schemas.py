"""
Pydantic schemas for API request/response models
"""

from pydantic import BaseModel, Field, field_validator
from typing import Optional, List, Dict, Any
from datetime import datetime
from enum import Enum


def reject_control_chars(value: str) -> str:
    """Reject NUL and other control characters (PostgreSQL rejects NUL in text)."""
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("must not contain control characters")
    return value


# ============================================================================
# Scan Models
# ============================================================================

class ScanRequest(BaseModel):
    target: str = Field(..., max_length=255, description="Target IP, hostname, or CIDR")
    options: Optional[str] = Field(None, description="Nmap options")

    _check_target = field_validator("target")(reject_control_chars)


class ScanResult(BaseModel):
    task_id: str
    task_name: str
    status: str
    result: Optional[Any] = None
    error: Optional[str] = None
    started_at: Optional[str] = None
    completed_at: Optional[str] = None


class CveAttackRequest(BaseModel):
    cve_id: str = Field(..., description="CVE identifier (e.g., CVE-2024-6387)")
    target_ip: str = Field(..., description="Target IP address")
    target_port: int = Field(..., description="Target port number")
    cvss_score: float = Field(0.0, description="CVSS score of the vulnerability")
    module: Optional[str] = Field(None, description="Specific Metasploit module to use")


class CveAttackResponse(BaseModel):
    task_id: str
    message: str
    status: str = "started"


# ============================================================================
# Background Task Models
# ============================================================================

class BackgroundTask(BaseModel):
    task_id: str
    task_name: str
    status: str
    progress: int = 0
    progress_message: str = ""
    created_at: Optional[str] = None
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    error: Optional[str] = None


class Notification(BaseModel):
    task_id: str
    task_name: str
    task_type: str
    status: str
    summary: str
    result: Optional[Any] = None
    error: Optional[str] = None
    timestamp: str
    seen: bool = False


# ============================================================================
# Health/Status Models
# ============================================================================

class HealthResponse(BaseModel):
    status: str  # "healthy", "degraded", "unhealthy"
    background_tasks_running: int = 0


# ============================================================================
# WebSocket Models
# ============================================================================

class WSMessageType(str, Enum):
    SCAN_UPDATE = "scan_update"
    TASK_UPDATE = "task_update"
    NOTIFICATION = "notification"
    ERROR = "error"
    PING = "ping"
    PONG = "pong"


class WSMessage(BaseModel):
    type: WSMessageType
    data: Dict[str, Any]
    timestamp: str = Field(default_factory=lambda: datetime.now().isoformat())


# ============================================================================
# Training VM Models
# ============================================================================

class VMInfo(BaseModel):
    vm_id: str
    name: str
    description: str
    status: str
    ip_address: Optional[str] = None
    ports: List[str] = []
    container_name: str
    category: str
    image: Optional[str] = None
    access_url: Optional[str] = None


class VMListResponse(BaseModel):
    vms: List[VMInfo]
    total_running: int


class VMActionResponse(BaseModel):
    vm_id: str
    status: str
    message: str
    ip_address: Optional[str] = None


class VMCreateRequest(BaseModel):
    name: str = Field(..., min_length=1)
    base_image: str
    services: List[str] = Field(default_factory=list)
    ports: List[int] = Field(default_factory=list)
    vulnerabilities: List[str] = Field(default_factory=list)


class VMCreateResponse(BaseModel):
    vm_id: str
    status: str
    message: str
    docker_config: str
    ip_address: Optional[str] = None


class VMImportRequest(BaseModel):
    compose_content: str = Field(..., min_length=1)


class VMImportResult(BaseModel):
    service_name: str
    vm_id: str
    status: str
    message: str


class VMImportResponse(BaseModel):
    imported: int
    failed: int
    results: List[VMImportResult]


class CMDRequest(BaseModel):
    command: str = Field(..., min_length=1)


class CMDSubmitResponse(BaseModel):
    task_id: str
    status: str = "running"


class CMDTaskStatus(BaseModel):
    task_id: str
    status: str  # "running" | "done" | "error"
    command: Optional[str] = None
    output: Optional[str] = None
    exit_code: Optional[int] = None
    execution_time: Optional[float] = None


class CMDResponse(BaseModel):
    command: str
    output: str
    exit_code: int
    execution_time: float


class VMDeleteResponse(BaseModel):
    vm_id: str
    status: str
    message: str


# ============================================================================
# Safety Settings Models
# ============================================================================

class SafetySettings(BaseModel):
    localhost_protection: bool


# ============================================================================
# Tool Models
# ============================================================================

class ToolParam(BaseModel):
    name: str
    default: str
    description: str
    required: bool


class ToolInfo(BaseModel):
    name: str
    description: str
    category: str
    params: List[ToolParam]


class ToolListResponse(BaseModel):
    tools: List[ToolInfo]
    total: int


class ToolExecuteRequest(BaseModel):
    tool_name: str
    params: Dict[str, Any] = Field(default_factory=dict)


class ToolExecuteResponse(BaseModel):
    task_id: str
    message: str
    status: str = "started"


# ============================================================================
# MCP Status Models
# ============================================================================

class MCPStatusResponse(BaseModel):
    healthy: bool
    url: str
    tool_count: int
    message: str

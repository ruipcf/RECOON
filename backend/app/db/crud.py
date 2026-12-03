"""
CRUD operations for all database models.
"""

from datetime import datetime
from typing import Any, Dict, List, Optional
from uuid import UUID

from sqlalchemy import select, delete, func, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload
from loguru import logger

from app.db.models import (
    User, Scan,
    DiscoveredHost, HostPort, Vulnerability
)


# =============================================================================
# Users
# =============================================================================

async def create_user(
    db: AsyncSession, username: str, password_hash: str, role: str = "user"
) -> User:
    user = User(username=username, password_hash=password_hash, role=role)
    db.add(user)
    await db.flush()
    return user


async def get_user_by_username(db: AsyncSession, username: str) -> Optional[User]:
    result = await db.execute(select(User).where(User.username == username))
    return result.scalar_one_or_none()


async def get_user_by_id(db: AsyncSession, user_id: UUID) -> Optional[User]:
    result = await db.execute(select(User).where(User.id == user_id))
    return result.scalar_one_or_none()


async def seed_default_users(db: AsyncSession, hash_fn) -> None:
    """Create default admin and user accounts if they don't exist."""
    for username, role in [("admin", "admin"), ("user", "user")]:
        existing = await get_user_by_username(db, username)
        if not existing:
            await create_user(db, username, hash_fn(username), role)
            logger.info(f"Created default user: {username} ({role})")
    await db.commit()


# =============================================================================
# Scans
# =============================================================================

async def create_scan(
    db: AsyncSession,
    user_id: UUID,
    task_id: str,
    task_name: str,
    scan_type: str,
    target: str,
    options: Optional[str] = None,
    status: str = "running"
) -> Scan:
    scan = Scan(
        user_id=user_id,
        task_id=task_id,
        task_name=task_name,
        scan_type=scan_type,
        target=target,
        options=options,
        status=status,
        started_at=datetime.utcnow()
    )
    db.add(scan)
    await db.flush()
    return scan


async def update_scan_result(
    db: AsyncSession,
    task_id: str,
    status: str,
    result_json: Optional[Any] = None,
    error: Optional[str] = None
) -> None:
    await db.execute(
        update(Scan)
        .where(Scan.task_id == task_id)
        .values(
            status=status,
            result_json=result_json,
            error=error,
            completed_at=datetime.utcnow()
        )
    )
    await db.commit()


async def get_scan_by_task_id(db: AsyncSession, task_id: str) -> Optional[Scan]:
    result = await db.execute(select(Scan).where(Scan.task_id == task_id))
    return result.scalar_one_or_none()


async def list_scans(db: AsyncSession, user_id: UUID) -> List[Scan]:
    result = await db.execute(
        select(Scan)
        .where(Scan.user_id == user_id)
        .order_by(Scan.started_at.desc())
    )
    return list(result.scalars().all())


async def delete_scan(db: AsyncSession, scan_id: UUID, user_id: UUID) -> bool:
    result = await db.execute(
        delete(Scan).where(Scan.id == scan_id, Scan.user_id == user_id)
    )
    await db.commit()
    return result.rowcount > 0


async def delete_all_scans(db: AsyncSession, user_id: UUID) -> int:
    result = await db.execute(
        delete(Scan).where(Scan.user_id == user_id)
    )
    await db.commit()
    return result.rowcount


# =============================================================================
# Discovered Hosts
# =============================================================================

async def upsert_host(
    db: AsyncSession,
    user_id: UUID,
    ip: str,
    mac: Optional[str] = None,
    vendor: Optional[str] = None,
    hostname: Optional[str] = None,
    os: Optional[str] = None,
    website: Optional[str] = None,
) -> DiscoveredHost:
    result = await db.execute(
        select(DiscoveredHost).where(
            DiscoveredHost.user_id == user_id,
            DiscoveredHost.ip == ip
        )
    )
    host = result.scalar_one_or_none()

    if host:
        host.last_seen = datetime.utcnow()
        if mac:
            host.mac = mac
        if vendor:
            host.vendor = vendor
        if hostname:
            host.hostname = hostname
        if os:
            host.os = os
        if website:
            host.website = website
    else:
        host = DiscoveredHost(
            user_id=user_id, ip=ip, mac=mac,
            vendor=vendor, hostname=hostname, os=os, website=website
        )
        db.add(host)

    await db.flush()
    return host


async def get_hosts(db: AsyncSession, user_id: UUID) -> List[DiscoveredHost]:
    result = await db.execute(
        select(DiscoveredHost)
        .where(DiscoveredHost.user_id == user_id)
        .options(
            selectinload(DiscoveredHost.ports).selectinload(HostPort.vulnerabilities)
        )
        .order_by(DiscoveredHost.last_seen.desc())
    )
    return list(result.scalars().unique().all())


async def delete_all_hosts(db: AsyncSession, user_id: UUID) -> int:
    result = await db.execute(
        delete(DiscoveredHost).where(DiscoveredHost.user_id == user_id)
    )
    await db.commit()
    return result.rowcount


# =============================================================================
# Host Ports
# =============================================================================

async def upsert_port(
    db: AsyncSession,
    host_id: UUID,
    port: int,
    state: str = "open",
    service: Optional[str] = None,
    endpoints: Optional[list] = None,
) -> HostPort:
    result = await db.execute(
        select(HostPort).where(
            HostPort.host_id == host_id,
            HostPort.port == port
        )
    )
    host_port = result.scalar_one_or_none()

    if host_port:
        host_port.state = state
        if service and (not host_port.service or len(service) > len(host_port.service)):
            host_port.service = service
        if endpoints:
            host_port.endpoints_json = endpoints
    else:
        host_port = HostPort(
            host_id=host_id, port=port, state=state, service=service,
            endpoints_json=endpoints or None,
        )
        db.add(host_port)

    await db.flush()
    return host_port


# =============================================================================
# Vulnerabilities
# =============================================================================

async def upsert_vulnerability(
    db: AsyncSession,
    port_id: UUID,
    cve_id: str,
    score: Optional[float] = None,
    url: Optional[str] = None,
    is_exploit: bool = False
) -> Vulnerability:
    result = await db.execute(
        select(Vulnerability).where(
            Vulnerability.port_id == port_id,
            Vulnerability.cve_id == cve_id
        )
    )
    vuln = result.scalar_one_or_none()

    if vuln:
        if score is not None:
            vuln.score = score
        if url:
            vuln.url = url
        if is_exploit:
            vuln.is_exploit = is_exploit
    else:
        vuln = Vulnerability(
            port_id=port_id, cve_id=cve_id,
            score=score, url=url, is_exploit=is_exploit
        )
        db.add(vuln)

    await db.flush()
    return vuln

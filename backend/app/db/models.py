"""
SQLAlchemy models for RECOON database.
"""

import uuid
from datetime import datetime

from sqlalchemy import (
    Column, String, Integer, Float, Boolean, Text, DateTime,
    ForeignKey, JSON, Index
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship

from app.db.database import Base


class User(Base):
    __tablename__ = "users"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    username = Column(String(50), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(20), nullable=False, default="user")
    created_at = Column(DateTime, default=datetime.utcnow)

    scans = relationship("Scan", back_populates="user", cascade="all, delete-orphan")
    discovered_hosts = relationship("DiscoveredHost", back_populates="user", cascade="all, delete-orphan")


class Scan(Base):
    __tablename__ = "scans"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    task_id = Column(String(100), nullable=False, index=True)
    task_name = Column(Text, nullable=False)
    scan_type = Column(String(50), nullable=False)
    target = Column(Text, nullable=False)
    options = Column(Text, nullable=True)
    status = Column(String(20), nullable=False, default="pending")
    result_json = Column(JSON, nullable=True)
    error = Column(Text, nullable=True)
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)

    user = relationship("User", back_populates="scans")


class DiscoveredHost(Base):
    __tablename__ = "discovered_hosts"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    ip = Column(String(45), nullable=False)
    mac = Column(String(17), nullable=True)
    vendor = Column(String(200), nullable=True)
    hostname = Column(String(255), nullable=True)
    website = Column(String(500), nullable=True)
    os = Column(String(200), nullable=True)
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow)

    user = relationship("User", back_populates="discovered_hosts")
    ports = relationship("HostPort", back_populates="host", cascade="all, delete-orphan")

    __table_args__ = (
        Index("ix_discovered_hosts_user_ip", "user_id", "ip", unique=True),
    )


class HostPort(Base):
    __tablename__ = "host_ports"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    host_id = Column(UUID(as_uuid=True), ForeignKey("discovered_hosts.id", ondelete="CASCADE"), nullable=False)
    port = Column(Integer, nullable=False)
    state = Column(String(20), nullable=False, default="open")
    service = Column(String(500), nullable=True)
    endpoints_json = Column(JSON, nullable=True)

    host = relationship("DiscoveredHost", back_populates="ports")
    vulnerabilities = relationship("Vulnerability", back_populates="port", cascade="all, delete-orphan")

    __table_args__ = (
        Index("ix_host_ports_host_port", "host_id", "port", unique=True),
    )


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    port_id = Column(UUID(as_uuid=True), ForeignKey("host_ports.id", ondelete="CASCADE"), nullable=False)
    cve_id = Column(String(100), nullable=False)
    score = Column(Float, nullable=True)
    url = Column(String(500), nullable=True)
    is_exploit = Column(Boolean, default=False)

    port = relationship("HostPort", back_populates="vulnerabilities")

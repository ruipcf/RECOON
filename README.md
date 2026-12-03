# RECOON — Research Environment for Cyber Offensive Operations on Networks

![RECOON](images/1.png)

RECOON is a self-hosted, containerised platform designed for structured offensive security operations and network reconnaissance. It combines a FastAPI orchestration backend, a Next.js operator interface, and an isolated Kali Linux execution engine running the NyxStrike Community framework — giving security teams a single, auditable environment to plan, launch, and monitor scans and tool workflows without exposing raw shell access or untracked command execution.

## RECOON Demo

<p align="center">
  <img src="images/RECOON.gif" alt="RECOON Demo" />
</p>

## Architecture


| Service      | Technology             | Exposed port  |
| ------------ | ---------------------- | ------------- |
| **backend**  | FastAPI (Python 3.12)  | 8000          |
| **frontend** | Next.js 14             | 3000          |
| **kali**     | Kali Linux + NyxStrike | 8888          |
| **postgres** | PostgreSQL 17          | internal only |

All services run on a private Docker network (`172.20.0.0/16`).

## Prerequisites

- [Docker](https://docs.docker.com/get-docker/) 24+
- [Docker Compose](https://docs.docker.com/compose/install/) v2+

## Getting Started

```bash
git clone https://github.com/ruipcf/RECOON
cd RECOON
docker compose up --build
```

The frontend will be available at `http://localhost:3000`.

> **No `.env` file is required.** All environment variables are defined inline in `docker-compose.yml`. Before deploying to production, replace the hardcoded secrets — see [Defaults to change before production](#defaults-to-change-before-production).

## Services

### Backend (`backend/`)

FastAPI application providing:

- **REST API** — authentication, scan management, VM control, settings
- **WebSocket** (`/ws`) — real-time task notifications
- **Async PostgreSQL** via SQLAlchemy 2 + asyncpg
- **JWT authentication** with bcrypt password hashing

### Frontend (`frontend/`)

Next.js 14 application with:

- TanStack Query for server state
- Zustand for client state
- Tailwind CSS + Lucide icons

### Kali Container (`docker/kali/`)

Isolated tool-execution environment with:

- Kali Linux rolling base
- Go 1.23 + Go security tools
- NyxStrike Community framework (MCP server on port 8090)
- Optional: Metasploit, Ghidra
- Resource limits: 4 GB RAM, NET_ADMIN + NET_RAW capabilities

## Security

### CI — automated checks on every push and pull request


| Check                  | Tool        | What it catches                                  |
| ---------------------- | ----------- | ------------------------------------------------ |
| Dependency CVEs        | `pip-audit` | Known vulnerabilities in Python packages         |
| Python SAST            | `Bandit`    | Common security anti-patterns in source code     |
| Container + filesystem | `Trivy`     | HIGH/CRITICAL CVEs in the Docker image and files |

See [.github/workflows/security.yml](.github/workflows/security.yml).

### Defaults to change before production

- `JWT_SECRET` in `docker-compose.yml` — replace with a secrets manager value
- `DATABASE_PASSWORD` — use a strong random credential
- CORS origins — restrict to your actual domain

## Project Structure

```
RECOON/
├── backend/            FastAPI app
│   ├── app/
│   │   ├── api/        Route handlers + WebSocket
│   │   ├── core/       Auth, command guard, state
│   │   ├── db/         SQLAlchemy models + CRUD
│   │   ├── models/     Pydantic request/response schemas
│   │   └── services/   Docker, MCP, NyxStrike clients
│   └── requirements.txt
├── frontend/           Next.js app
│   └── src/
├── docker/kali/        Kali tool container
├── tests/              Test suite
│   ├── unit/           Unit tests
│   ├── integration/    Integration tests
│   ├── e2e/            End-to-end tests (Playwright)
│   ├── conftest.py
│   ├── pytest.ini
│   └── requirements-test.txt
├── images/             Project screenshots and demo GIF
└── docker-compose.yml
```

## Python Version

The backend targets **Python 3.12** (security support through October 2028). The Kali tool container uses the system Python provided by `kalilinux/kali-rolling`.

---

## License

Copyright © 2026 RECOON Contributors. All rights reserved.

Permission is granted to use, copy, and distribute this software, with or without modification, for any purpose (including commercial use), **subject to the following conditions**:

1. **Attribution** — Any use of this software, in whole or in part, must include a clear and visible credit to the original project and its authors (e.g., "Based on RECOON — https://github.com/ruipcf/RECOON").
2. **Share-alike on derivatives** — Modified versions or derivative works must be made publicly available under these same terms and must include a reference back to the original repository.
3. **No warranty** — This software is provided "as is", without warranty of any kind, express or implied. The authors are not liable for any damages arising from its use.

For commercial integrations or licensing arrangements outside these terms, contact the project maintainers.

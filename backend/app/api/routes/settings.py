"""
Settings API Routes — runtime toggles (safety, etc.)
"""

from fastapi import APIRouter, Depends

from app.core.auth import get_current_user
from app.core.command_guard import get_localhost_protection, set_localhost_protection
from app.db.models import User
from app.models.schemas import SafetySettings

router = APIRouter()


@router.get("/settings/safety", response_model=SafetySettings)
async def get_safety(user: User = Depends(get_current_user)):
    """Return current safety settings."""
    return SafetySettings(localhost_protection=get_localhost_protection())


@router.post("/settings/safety", response_model=SafetySettings)
async def update_safety(
    body: SafetySettings,
    user: User = Depends(get_current_user),
):
    """Update safety settings (localhost protection toggle)."""
    set_localhost_protection(body.localhost_protection)
    return SafetySettings(localhost_protection=get_localhost_protection())

"""
Health Check API Routes
"""

from fastapi import APIRouter, Depends
from app.models.schemas import HealthResponse
from app.core.state import AppState, get_app_state

router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse)
async def health_check(state: AppState = Depends(get_app_state)) -> HealthResponse:
    stats = state.get_stats()
    return HealthResponse(
        status="healthy" if state.is_ready else "degraded",
        background_tasks_running=stats.get("background_tasks", {}).get("running", 0) if stats.get("background_tasks") else 0
    )


@router.get("/health/detailed")
async def detailed_health(state: AppState = Depends(get_app_state)):
    return {
        "status": "healthy" if state.is_ready else "degraded",
        "components": {
            "background_executor": {
                "running_tasks": state.background_executor.get_running_tasks() if state.background_executor else [],
                "pending_tasks": state.background_executor.get_pending_tasks() if state.background_executor else [],
                "unseen_notifications": state.background_executor.get_unseen_notification_count() if state.background_executor else 0
            }
        },
        "statistics": state.get_stats()
    }

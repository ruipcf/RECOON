from fastapi import APIRouter, Depends, HTTPException

from app.core.auth import get_current_user
from app.core.state import AppState, get_app_state
from app.db.models import User

router = APIRouter(prefix="/scan/notifications", tags=["Notifications"])


@router.get("")
async def get_notifications(
    unseen_only: bool = False,
    user: User = Depends(get_current_user),
    state: AppState = Depends(get_app_state),
):
    if not state.background_executor:
        return {"notifications": [], "unseen_count": 0}
    return {
        "notifications": state.background_executor.get_notifications(unseen_only=unseen_only),
        "unseen_count": state.background_executor.get_unseen_notification_count(),
    }


@router.post("/{task_id}/seen")
async def mark_notification_seen(
    task_id: str,
    user: User = Depends(get_current_user),
    state: AppState = Depends(get_app_state),
):
    if not state.background_executor:
        raise HTTPException(status_code=503, detail="Background executor not available")
    state.background_executor.mark_notification_seen(task_id)
    return {"status": "marked_seen", "task_id": task_id}


@router.post("/seen-all")
async def mark_all_notifications_seen(
    user: User = Depends(get_current_user),
    state: AppState = Depends(get_app_state),
):
    if not state.background_executor:
        raise HTTPException(status_code=503, detail="Background executor not available")
    state.background_executor.mark_all_notifications_seen()
    return {"status": "all_marked_seen"}

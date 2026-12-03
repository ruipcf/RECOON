"""
Authentication API Routes.
"""

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.database import get_db
from app.db import crud
from app.core.auth import verify_password, create_access_token, get_current_user
from app.models.schemas import reject_control_chars

router = APIRouter(prefix="/auth", tags=["auth"])


class LoginRequest(BaseModel):
    # max_length matches the users.username column (String(50))
    username: str = Field(..., max_length=50)
    password: str

    _check_username = field_validator("username")(reject_control_chars)

    @field_validator("password")
    @classmethod
    def _no_nul_in_password(cls, value: str) -> str:
        if "\x00" in value:
            raise ValueError("must not contain NUL characters")
        return value


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user_id: str
    username: str
    role: str


class UserInfo(BaseModel):
    user_id: str
    username: str
    role: str


@router.post("/login", response_model=LoginResponse)
async def login(request: LoginRequest, db: AsyncSession = Depends(get_db)):
    """Authenticate user and return JWT token."""
    user = await crud.get_user_by_username(db, request.username)
    if not user or not verify_password(request.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    token = create_access_token(str(user.id), user.username, user.role)
    return LoginResponse(
        access_token=token,
        user_id=str(user.id),
        username=user.username,
        role=user.role,
    )


@router.get("/me", response_model=UserInfo)
async def get_me(user=Depends(get_current_user)):
    """Get current user info."""
    return UserInfo(
        user_id=str(user.id),
        username=user.username,
        role=user.role,
    )

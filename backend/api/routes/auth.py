from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.jwt import create_access_token, get_current_user, verify_token
from backend.auth.password import get_password_hash, verify_password
from backend.db.database import get_db_session
from backend.models.user import User
from backend.schemas.auth import LoginRequest, TokenRefreshRequest, TokenResponse, UserContextResponse
from backend.services.audit.service import audit_security_event

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", response_model=TokenResponse, status_code=status.HTTP_200_OK)
async def login(
    credentials: LoginRequest,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
) -> TokenResponse:
    statement = select(User).where(
        User.email == credentials.email.lower(),
        User.is_active.is_(True),
    )
    user = (await session.execute(statement)).scalar_one_or_none()
    if user is None or not verify_password(credentials.password, user.hashed_password):
        await audit_security_event(
            session,
            action="login_failure",
            request=request,
            actor=user,
            client_id=user.client_id if user else None,
            details={"email": credentials.email.lower(), "reason": "invalid_credentials"},
        )
        await session.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    access_token = create_access_token(user.id, user.role.value, user.client_id)
    await audit_security_event(
        session,
        action="login_success",
        request=request,
        actor=user,
        client_id=user.client_id,
        details={"email": user.email},
    )
    await session.commit()
    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
        role=user.role.value,
        user=UserContextResponse.model_validate(user),
    )


@router.post("/refresh", response_model=TokenResponse, status_code=status.HTTP_200_OK)
async def refresh_token(
    payload: TokenRefreshRequest,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
) -> TokenResponse:
    token_payload = verify_token(payload.token)

    try:
        user_id = UUID(token_payload["sub"])
    except (KeyError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
        ) from exc

    statement = select(User).where(User.id == user_id, User.is_active.is_(True))
    user = (await session.execute(statement)).scalar_one_or_none()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive.",
        )

    access_token = create_access_token(user.id, user.role.value, user.client_id)
    await audit_security_event(
        session,
        action="token_refresh",
        request=request,
        actor=user,
        client_id=user.client_id,
    )
    await session.commit()
    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
        role=user.role.value,
        user=UserContextResponse.model_validate(user),
    )


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1)
    new_password: str = Field(min_length=8, max_length=256)


class MeResponse(BaseModel):
    id: UUID
    email: str
    role: str
    client_id: UUID | None = None
    client_name: str | None = None
    is_active: bool
    created_at: str

    model_config = {"from_attributes": True}


@router.get("/me", response_model=MeResponse, status_code=status.HTTP_200_OK)
async def get_me(current_user: User = Depends(get_current_user)) -> MeResponse:
    return MeResponse(
        id=current_user.id,
        email=current_user.email,
        role=current_user.role.value,
        client_id=current_user.client_id,
        client_name=current_user.client.name if current_user.client else None,
        is_active=current_user.is_active,
        created_at=current_user.created_at.isoformat(),
    )


@router.put("/me/password", status_code=status.HTTP_200_OK)
async def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> dict:
    if not verify_password(payload.current_password, current_user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect.",
        )
    if payload.new_password == payload.current_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must differ from the current password.",
        )
    current_user.hashed_password = get_password_hash(payload.new_password)
    session.add(current_user)
    await audit_security_event(
        session,
        action="password_change",
        request=request,
        actor=current_user,
        client_id=current_user.client_id,
        details={"email": current_user.email},
    )
    await session.commit()
    return {"detail": "Password updated successfully."}

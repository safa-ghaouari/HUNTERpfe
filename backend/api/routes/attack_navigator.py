"""ATT&CK Navigator layer API.

Endpoints
---------
GET /admin/attack-navigator/layer
    Return the layer as JSON (for embedding or direct API use).

GET /admin/attack-navigator/layer/download
    Return the layer as a .json file attachment (import directly into the
    Navigator UI at http://<host>:8082).

Query parameters (both endpoints)
----------------------------------
client_id : UUID  (optional) — restrict to one MSSP client
days      : int   (optional, default 90) — rolling detection window
name      : str   (optional) — override the layer name in the Navigator UI

All endpoints require admin_soc role.
"""

from __future__ import annotations

import json
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from fastapi.responses import JSONResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.rbac import get_current_user_with_rbac
from backend.db.database import get_db_session
from backend.models.user import User
from backend.services.attack_navigator import build_navigator_layer

router = APIRouter(prefix="/admin/attack-navigator", tags=["attack-navigator"])


async def _layer(
    client_id: UUID | None,
    days: int,
    name: str | None,
    session: AsyncSession,
) -> dict:
    return await build_navigator_layer(
        session,
        client_id=client_id,
        days=days,
        layer_name=name,
    )


@router.get("/layer", status_code=200)
async def get_navigator_layer(
    client_id: UUID | None = Query(default=None, description="Restrict to one MSSP client"),
    days: int = Query(default=90, ge=1, le=3650, description="Rolling window in days"),
    name: str | None = Query(default=None, max_length=200, description="Override layer name"),
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> JSONResponse:
    """Return the ATT&CK Navigator layer as JSON."""
    layer = await _layer(client_id, days, name, session)
    return JSONResponse(content=layer)


@router.get("/layer/download", status_code=200)
async def download_navigator_layer(
    client_id: UUID | None = Query(default=None, description="Restrict to one MSSP client"),
    days: int = Query(default=90, ge=1, le=3650, description="Rolling window in days"),
    name: str | None = Query(default=None, max_length=200, description="Override layer name"),
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Download the ATT&CK Navigator layer as a .json file.

    Import the downloaded file via:
        Navigator UI → Open Existing Layer → Upload from local
    """
    layer = await _layer(client_id, days, name, session)
    scope = f"client-{client_id}" if client_id else "all-clients"
    filename = f"hunter-attack-layer-{scope}-{days}d.json"
    return Response(
        content=json.dumps(layer, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )

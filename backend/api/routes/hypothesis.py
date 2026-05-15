from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth.rbac import get_current_user_with_rbac
from backend.db.database import get_db_session
from backend.models.hunt_hypothesis import HuntHypothesis
from backend.models.mitre import MitreTechnique
from backend.models.user import User
from backend.schemas.hypothesis import HypothesisCreate, HypothesisResponse, MitreTechniqueItem


# ── Observable type options for the analyst form ──────────────────────────
OBSERVABLE_TYPES = [
    "authentication_logs",
    "network_connections",
    "dns_queries",
    "process_execution",
    "file_system",
    "registry",
    "email_headers",
    "http_traffic",
    "endpoint_alerts",
    "vulnerability_scan",
]

router = APIRouter(prefix="/admin/hypotheses", tags=["hypotheses"])
hunt_hypotheses_router = APIRouter(prefix="/admin/hunt-hypotheses", tags=["hypotheses"])


# ── MITRE techniques list — served from live DB ───────────────────────────
@router.get("/mitre-techniques", response_model=list[MitreTechniqueItem])
@hunt_hypotheses_router.get("/mitre-techniques", response_model=list[MitreTechniqueItem])
async def list_mitre_techniques(
    session: AsyncSession = Depends(get_db_session),
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
):
    """Return the full MITRE ATT&CK technique catalog from the database."""
    rows = (await session.execute(
        select(MitreTechnique).order_by(MitreTechnique.technique_id.asc())
    )).scalars().all()
    return [{"id": r.technique_id, "name": r.name, "tactic": r.tactic} for r in rows]


# ── Observable types list ─────────────────────────────────────────────────
@router.get("/observable-types", response_model=list[str])
@hunt_hypotheses_router.get("/observable-types", response_model=list[str])
async def list_observable_types(
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
):
    return OBSERVABLE_TYPES


# ── List all hypotheses ───────────────────────────────────────────────────
@router.get("", response_model=list[HypothesisResponse])
@hunt_hypotheses_router.get("", response_model=list[HypothesisResponse])
async def list_hypotheses(
    session: AsyncSession = Depends(get_db_session),
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
):
    rows = (await session.execute(
        select(HuntHypothesis).order_by(
            HuntHypothesis.is_builtin.desc(),
            HuntHypothesis.attack_category,
            HuntHypothesis.attack_name,
        )
    )).scalars().all()
    return rows


# ── Get single hypothesis ─────────────────────────────────────────────────
@router.get("/{hypothesis_id}", response_model=HypothesisResponse)
@hunt_hypotheses_router.get("/{hypothesis_id}", response_model=HypothesisResponse)
async def get_hypothesis(
    hypothesis_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
):
    hyp = (await session.execute(
        select(HuntHypothesis).where(HuntHypothesis.id == hypothesis_id)
    )).scalar_one_or_none()
    if not hyp:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Hypothesis not found.")
    return hyp


# ── Create hypothesis ─────────────────────────────────────────────────────
@router.post("", response_model=HypothesisResponse, status_code=status.HTTP_201_CREATED)
@hunt_hypotheses_router.post("", response_model=HypothesisResponse, status_code=status.HTTP_201_CREATED)
async def create_hypothesis(
    body: HypothesisCreate,
    session: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user_with_rbac("admin_soc")),
):
    """Create a custom hypothesis from the analyst form."""
    existing = (await session.execute(
        select(HuntHypothesis).where(HuntHypothesis.attack_name == body.attack_name)
    )).scalar_one_or_none()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"A hypothesis named '{body.attack_name}' already exists.",
        )

    # Auto-derive mitre_tactic from the DB if not provided
    mitre_tactic = body.mitre_tactic
    if not mitre_tactic:
        db_tech = (await session.execute(
            select(MitreTechnique).where(MitreTechnique.technique_id == body.mitre_technique_id)
        )).scalar_one_or_none()
        mitre_tactic = db_tech.tactic if db_tech else "Unknown"

    hyp = HuntHypothesis(
        attack_name=body.attack_name,
        description=body.description,
        mitre_technique_id=body.mitre_technique_id,
        mitre_tactic=mitre_tactic,
        observable_type=body.observable_type,
        attack_category=body.attack_category,
        observable_types=body.observable_types,
        search_keywords=body.search_keywords,
        severity_hint=body.severity_hint,
        client_id=body.client_id,
        is_builtin=False,
        created_by=current_user.id,
    )
    session.add(hyp)
    await session.commit()
    await session.refresh(hyp)
    return hyp


# ── Delete hypothesis ─────────────────────────────────────────────────────
@router.delete("/{hypothesis_id}", status_code=status.HTTP_204_NO_CONTENT)
@hunt_hypotheses_router.delete("/{hypothesis_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_hypothesis(
    hypothesis_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    _: User = Depends(get_current_user_with_rbac("admin_soc")),
):
    hyp = (await session.execute(
        select(HuntHypothesis).where(HuntHypothesis.id == hypothesis_id)
    )).scalar_one_or_none()
    if not hyp:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Hypothesis not found.")
    if hyp.is_builtin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Built-in hypotheses cannot be deleted.",
        )
    await session.delete(hyp)
    await session.commit()

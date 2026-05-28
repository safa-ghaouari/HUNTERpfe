from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class SourceDataResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    source_id: UUID
    link: str
    title: str
    pub_date: str | None = None
    description: str | None = None
    fetched_at: datetime
    created_at: datetime
    updated_at: datetime


class SourceDataListResponse(BaseModel):
    items: list[SourceDataResponse]
    total: int
    limit: int
    offset: int

from uuid import uuid4

from backend.api.routes.hunting import _build_job_params
from backend.models.enums import JobType
from backend.schemas.hunting import HuntingJobCreateRequest


def test_hypothesis_ids_take_precedence_over_legacy_hypothesis_id():
    legacy_id = uuid4()
    selected_ids = [uuid4(), uuid4()]

    params = _build_job_params(
        HuntingJobCreateRequest(
            type=JobType.FULL_HUNT,
            hypothesis_id=legacy_id,
            hypothesis_ids=selected_ids,
        )
    )

    assert params["hypothesis_ids"] == [str(value) for value in selected_ids]
    assert "hypothesis_id" not in params

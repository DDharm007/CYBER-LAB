import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.rbac import require_permission
from app.database.session import get_db
from app.engines.file_integrity import IntegrityPathError, diff_baseline, scan_directory_hashes
from app.models.integrity import IntegrityRecord
from app.repositories.siem_repository import SiemRepository
from app.services.auth_service import UserRecord

router = APIRouter(prefix="/tools/file-integrity", tags=["file-integrity"])
TOOL_NAME = "file-integrity"


class CreateBaselineRequest(BaseModel):
    baseline_name: str = Field(min_length=2, max_length=120, pattern=r"^[a-zA-Z0-9._-]+$")
    directory_path: str = Field(min_length=1, max_length=1024)


class VerifyBaselineRequest(BaseModel):
    directory_path: str = Field(min_length=1, max_length=1024)


@router.post("/baselines", status_code=status.HTTP_201_CREATED)
async def create_baseline(
    payload: CreateBaselineRequest,
    user: UserRecord = Depends(require_permission("tools:use")),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    try:
        engine_used, resolved, records, truncated = await scan_directory_hashes(
            payload.directory_path,
            settings,
        )
    except IntegrityPathError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": exc.code, "message": exc.message},
        ) from exc

    db.execute(
        delete(IntegrityRecord).where(
            IntegrityRecord.baseline_name == payload.baseline_name,
            IntegrityRecord.change_status == "baseline",
        )
    )
    user_uuid = uuid.UUID(user.id)
    for rec in records:
        db.add(
            IntegrityRecord(
                baseline_name=payload.baseline_name,
                file_path=rec["path"],
                sha256_hash=rec["sha256"],
                file_size_bytes=rec["size_bytes"],
                change_status="baseline",
                created_by_id=user_uuid,
            )
        )
    db.commit()

    return {
        "baseline_name": payload.baseline_name,
        "root_path": str(resolved),
        "engine_used": engine_used,
        "file_count": len(records),
        "truncated": truncated,
        "files": records[:200],
    }


@router.get("/baselines")
def list_baselines(
    _user: UserRecord = Depends(require_permission("scans:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    rows = db.execute(
        select(
            IntegrityRecord.baseline_name,
            func.count(IntegrityRecord.id),
            func.max(IntegrityRecord.checked_at),
        )
        .where(IntegrityRecord.change_status == "baseline")
        .group_by(IntegrityRecord.baseline_name)
        .order_by(IntegrityRecord.baseline_name)
    ).all()
    return [
        {
            "baseline_name": str(name),
            "file_count": int(count),
            "last_checked_at": latest.isoformat() if latest else None,
        }
        for name, count, latest in rows
    ]


@router.post("/baselines/{baseline_name}/verify")
async def verify_baseline(
    baseline_name: str,
    payload: VerifyBaselineRequest,
    user: UserRecord = Depends(require_permission("tools:use")),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    baseline_rows = list(
        db.scalars(
            select(IntegrityRecord).where(
                IntegrityRecord.baseline_name == baseline_name,
                IntegrityRecord.change_status == "baseline",
            )
        ).all()
    )
    if not baseline_rows:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "BASELINE_NOT_FOUND", "message": "Baseline not found"},
        )

    try:
        engine_used, resolved, current_records, truncated = await scan_directory_hashes(
            payload.directory_path,
            settings,
        )
    except IntegrityPathError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": exc.code, "message": exc.message},
        ) from exc

    baseline_map = {
        row.file_path: {
            "sha256_hash": row.sha256_hash,
            "file_size_bytes": row.file_size_bytes,
        }
        for row in baseline_rows
    }
    diff = diff_baseline(baseline_map, current_records)

    user_uuid = uuid.UUID(user.id)
    for change in diff["changes"]:
        db.add(
            IntegrityRecord(
                baseline_name=baseline_name,
                file_path=change["file_path"],
                sha256_hash=change["sha256_hash"],
                previous_hash=change["previous_hash"],
                file_size_bytes=change["file_size_bytes"],
                change_status=change["change_status"],
                created_by_id=user_uuid,
            )
        )
    db.commit()

    if diff["drift_count"] > 0:
        siem = SiemRepository(db)
        ev = siem.record_event(
            source_tool=TOOL_NAME,
            event_type="integrity.drift_detected",
            severity="high",
            message=(
                f"Baseline '{baseline_name}' drift: {diff['modified_count']} modified, "
                f"{diff['added_count']} added, {diff['deleted_count']} deleted"
            ),
            payload={"baseline_name": baseline_name, "drift_count": diff["drift_count"]},
        )
        siem.record_threat(
            rule_id="FIM-001",
            title=f"File integrity drift on '{baseline_name}'",
            severity="high",
            source_tool=TOOL_NAME,
            source_event_id=ev.id,
            description=ev.message,
            indicators={"modified": diff["modified_count"], "deleted": diff["deleted_count"]},
        )

    return {
        "baseline_name": baseline_name,
        "root_path": str(resolved),
        "engine_used": engine_used,
        "truncated": truncated,
        **diff,
    }


@router.get("/baselines/{baseline_name}/history")
def baseline_history(
    baseline_name: str,
    limit: int = Query(default=100, ge=1, le=500),
    _user: UserRecord = Depends(require_permission("scans:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(IntegrityRecord)
        .where(
            IntegrityRecord.baseline_name == baseline_name,
            IntegrityRecord.change_status != "baseline",
        )
        .order_by(IntegrityRecord.checked_at.desc())
        .limit(limit)
    ).all()
    return [
        {
            "id": str(r.id),
            "file_path": r.file_path,
            "change_status": r.change_status,
            "sha256_hash": r.sha256_hash,
            "previous_hash": r.previous_hash,
            "file_size_bytes": r.file_size_bytes,
            "checked_at": r.checked_at.isoformat(),
        }
        for r in rows
    ]


@router.delete("/baselines/{baseline_name}")
def delete_baseline(
    baseline_name: str,
    _user: UserRecord = Depends(require_permission("tools:use")),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    db.execute(delete(IntegrityRecord).where(IntegrityRecord.baseline_name == baseline_name))
    db.commit()
    return {"status": "deleted", "baseline_name": baseline_name}

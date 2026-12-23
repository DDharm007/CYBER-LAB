import hashlib
import os
from pathlib import Path
from typing import Any

from app.core.config import Settings
from app.integrations.rust_client import rust_hash_directory

CHUNK_SIZE = 65536
MAX_FILES = 2000

BLOCKED_PREFIXES = (
    "/proc",
    "/sys",
    "/dev",
    "/etc/shadow",
    "c:\\windows",
    "c:\\program files",
)


class IntegrityPathError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def validate_directory_path(raw_path: str, settings: Settings) -> Path:
    cleaned = raw_path.strip()
    if not cleaned:
        raise IntegrityPathError("EMPTY_PATH", "Directory path must not be empty.")
    if ".." in Path(cleaned).parts:
        raise IntegrityPathError("PATH_TRAVERSAL", "Path traversal segments ('..') are forbidden.")

    resolved = Path(cleaned).resolve()
    lowered = str(resolved).lower()
    for prefix in BLOCKED_PREFIXES:
        if lowered == prefix or lowered.startswith(prefix + os.sep):
            raise IntegrityPathError(
                "BLOCKED_SYSTEM_PATH",
                "Monitoring this system path is blocked.",
            )

    allowed_roots = settings.fim_allowed_root_list
    if settings.app_env == "production" and not allowed_roots:
        raise IntegrityPathError(
            "FIM_ROOTS_NOT_CONFIGURED",
            "FIM_ALLOWED_ROOTS must be configured in production.",
        )
    if allowed_roots:
        ok = False
        for root_str in allowed_roots:
            root_path = Path(root_str).resolve()
            if resolved == root_path or root_path in resolved.parents:
                ok = True
                break
        if not ok:
            raise IntegrityPathError(
                "OUTSIDE_ALLOWED_ROOTS",
                "Directory path is outside configured FIM_ALLOWED_ROOTS.",
            )

    if not resolved.exists() or not resolved.is_dir():
        raise IntegrityPathError("INVALID_DIRECTORY", "Target path must be an existing directory.")
    return resolved


def _hash_single_file(file_path: Path) -> str:
    hasher = hashlib.sha256()
    with file_path.open("rb") as fh:
        while chunk := fh.read(CHUNK_SIZE):
            hasher.update(chunk)
    return hasher.hexdigest()


async def scan_directory_hashes(
    root_path: str,
    settings: Settings,
    *,
    max_files: int = MAX_FILES,
) -> tuple[str, Path, list[dict[str, Any]], bool]:
    resolved = validate_directory_path(root_path, settings)

    rust_res = await rust_hash_directory(
        settings,
        root_path=str(resolved),
        max_files=max_files,
    )
    if rust_res is not None and isinstance(rust_res.get("records"), list):
        return (
            "rust-network-engine",
            resolved,
            [
                {
                    "path": r["path"],
                    "sha256": r["sha256"],
                    "size_bytes": int(r["size_bytes"]),
                }
                for r in rust_res["records"]
            ],
            bool(rust_res.get("truncated", False)),
        )

    records: list[dict[str, Any]] = []
    truncated = False
    for dirpath, dirnames, filenames in os.walk(resolved, followlinks=False):
        dirnames.sort()
        filenames.sort()
        for name in filenames:
            full = Path(dirpath) / name
            if full.is_symlink() or not full.is_file():
                continue
            if len(records) >= max_files:
                truncated = True
                break
            rel = full.relative_to(resolved).as_posix()
            records.append(
                {
                    "path": rel,
                    "sha256": _hash_single_file(full),
                    "size_bytes": full.stat().st_size,
                }
            )
        if truncated:
            break

    records.sort(key=lambda r: r["path"])
    return "python-streaming-fallback", resolved, records, truncated


def diff_baseline(
    baseline_map: dict[str, dict[str, Any]],
    current_records: list[dict[str, Any]],
) -> dict[str, Any]:
    current_map = {r["path"]: r for r in current_records}
    changes: list[dict[str, Any]] = []
    unchanged = 0
    modified = 0
    added = 0
    deleted = 0

    for rel_path, cur in sorted(current_map.items()):
        if rel_path not in baseline_map:
            added += 1
            changes.append(
                {
                    "file_path": rel_path,
                    "change_status": "added",
                    "sha256_hash": cur["sha256"],
                    "previous_hash": None,
                    "file_size_bytes": cur["size_bytes"],
                }
            )
        elif baseline_map[rel_path]["sha256_hash"] != cur["sha256"]:
            modified += 1
            changes.append(
                {
                    "file_path": rel_path,
                    "change_status": "modified",
                    "sha256_hash": cur["sha256"],
                    "previous_hash": baseline_map[rel_path]["sha256_hash"],
                    "file_size_bytes": cur["size_bytes"],
                }
            )
        else:
            unchanged += 1

    for rel_path, old in sorted(baseline_map.items()):
        if rel_path not in current_map:
            deleted += 1
            changes.append(
                {
                    "file_path": rel_path,
                    "change_status": "deleted",
                    "sha256_hash": old["sha256_hash"],
                    "previous_hash": old["sha256_hash"],
                    "file_size_bytes": old["file_size_bytes"],
                }
            )

    return {
        "unchanged_count": unchanged,
        "modified_count": modified,
        "added_count": added,
        "deleted_count": deleted,
        "drift_count": modified + added + deleted,
        "changes": changes,
    }

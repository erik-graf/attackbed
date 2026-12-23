"""Per-deployment progress and short-lived operation locks.

Terraform state is authoritative for infrastructure. These records only track which
AttackBed lifecycle steps completed, so failed batches can resume independently.
"""

from contextlib import contextmanager
import fcntl
import json
from pathlib import Path
from typing import Any, Iterator
import re

from .errors import AttackBedError


def save_json(path: Path, value: object) -> None:
    """Replace a state file atomically (caller serializes writes to the same file)."""
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n")
    temporary.replace(path)


@contextmanager
def file_lock(path: Path, *, wait: bool = False) -> Iterator[None]:
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    with path.open("a+") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except BlockingIOError as exc:
            raise AttackBedError(f"{path.stem}: another operation is in progress") from exc
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


@contextmanager
def deployment_lock(runs: Path, name: str) -> Iterator[None]:
    if not re.fullmatch(r"[a-z][a-z0-9-]*", name):
        raise ValueError(f"Invalid deployment ID: {name}")
    with file_lock(runs / ".locks" / f"{name}.lock"):
        yield


def record_path(directory: Path, name: str) -> Path:
    return directory / "deployments" / name / "state.json"


def ensure_records(directory: Path, job: dict[str, Any]) -> None:
    """Materialize legacy run.json progress without rewriting that historical file.

    A short initialization lock protects concurrent first-time readers of an old run.
    Existing per-deployment records always take precedence over old run flags.
    """
    names = job.get("deployments", [])
    if not names or all(record_path(directory, name).exists() for name in names):
        return
    with file_lock(directory / ".metadata.lock", wait=True):
        for name in names:
            path = record_path(directory, name)
            if path.exists():
                continue
            path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            units = job.get("scenario_deployments", {}).get(name, job.get("units", []))
            destroyed = job.get("destroyed") or name in job.get("destroyed_deployments", [])
            completed = job.get("deployed") or name in job.get("completed_deployments", [])
            save_json(path, {
                "deployment": name,
                "scenario": job.get("scenario"),
                "units": list(units),
                "status": "destroyed" if destroyed else "deployed" if completed else "pending",
                "states_deleted": bool(job.get("states_deleted")),
                "last_error": None,
            })


def read_record(directory: Path, name: str) -> dict[str, Any]:
    return json.loads(record_path(directory, name).read_text())


def update_record(directory: Path, name: str, **fields: Any) -> None:
    """Call while holding the corresponding deployment lock."""
    state = read_record(directory, name)
    state.update(fields)
    save_json(record_path(directory, name), state)

"""Python API for building images and managing AttackBed deployments.

Import and call build(), deploy(), resume(), destroy(), or plan() without argparse.
Each completed call returns its run directory; operational failures raise exceptions.
"""

from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Literal, Mapping, Sequence
from uuid import uuid4
import fcntl
import json
import os
import re
import sys
import time

import yaml

from . import deploy as terragrunt
from .arguments import deployment_selection
from .records import deployment_lock, ensure_records, read_record, update_record, file_lock
from .errors import AttackBedError
from .images import active_image, build_image, configured_images, latest_images, required_recipes
from .ssh import render_ssh_config, write_ssh_config

ROOT = Path(__file__).resolve().parents[4]


def connect() -> Any:
    """Connect using normal OpenStack SDK environment/cloud configuration."""
    try:
        import openstack
    except ImportError as exc:
        raise AttackBedError("OpenStack SDK is not installed; use uv to install CLI dependencies") from exc
    return openstack.connect()


def save_json(path: Path, value: object) -> None:
    """Atomically update resumable run metadata."""
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n")
    temporary.replace(path)


@contextmanager
def _run_lock(directory: Path, name: str = ".operation.lock"):
    """Fail fast when another process is already operating on this run."""
    with (directory / name).open("a+") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise AttackBedError(f"{directory.name}: another operation is in progress") from exc
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def resume_directory(runs: Path, requested: str) -> Path:
    """Find a saved run by ID, or the most recent run."""
    if requested == "latest":
        jobs = sorted(path for path in runs.glob("run-*") if (path / "run.json").is_file())
        if not jobs:
            raise ValueError("No runs to resume")
        return jobs[-1]
    if not re.fullmatch(r"run-[A-Za-z0-9-]+", requested):
        raise ValueError("Invalid run ID")
    directory = runs / requested
    if not (directory / "run.json").is_file():
        raise ValueError(f"Unknown run: {requested}")
    return directory


def _names(deployment: str | Sequence[str] | None) -> list[str] | None:
    if deployment is None:
        return None
    if isinstance(deployment, str):
        return deployment_selection(deployment)
    names = list(dict.fromkeys(deployment))
    if not names or any(deployment_selection(name) != [name] for name in names):
        raise ValueError("Invalid deployment selection")
    return names


def resolve_deployments(
    target: str = "latest", deployment: str | Sequence[str] | None = None, *, root: Path = ROOT,
) -> dict[str, tuple[Path, dict[str, Any]]]:
    """Resolve each ID to the newest saved run that mentions it, without run selection."""
    names = _names(deployment)
    if target != "latest":
        directory = resume_directory(root / "runs", target)
        job = json.loads((directory / "run.json").read_text())
        if job.get("action") != "deploy":
            raise ValueError("Build-only runs have no infrastructure")
        names = names if names is not None else job["deployments"]
        missing = set(names) - set(job["deployments"])
        if missing:
            raise ValueError(f"Unknown deployment in {directory.name}: {', '.join(sorted(missing))}")
        return {name: (directory, job) for name in names}

    paths = sorted(
        (root / "runs").glob("run-*/run.json"),
        key=lambda p: (p.parent.name[:19], p.stat().st_mtime_ns, p.parent.name),
        reverse=True,
    )
    owners: dict[str, tuple[Path, dict[str, Any]]] = {}
    for path in paths:
        job = json.loads(path.read_text())
        if job.get("action") != "deploy":
            continue
        if names is None:
            return {name: (path.parent, job) for name in job["deployments"]}
        for name in names:
            if name in job["deployments"] and name not in owners:
                owners[name] = (path.parent, job)
        if len(owners) == len(names):
            break
    if names is None:
        raise ValueError("No saved deployment runs")
    missing = [name for name in names if name not in owners]
    if missing:
        raise ValueError(f"Unknown deployment: {', '.join(missing)}")
    return {name: owners[name] for name in names}


def select_deployments(
    target: str = "latest", deployment: str | Sequence[str] | None = None, *, root: Path = ROOT,
) -> tuple[Path, dict[str, Any], list[str]]:
    """Compatibility helper for callers selecting deployments in just one run."""
    targets = resolve_deployments(target, deployment, root=root)
    directory, job = next(iter(targets.values()))
    if any(path != directory for path, _ in targets.values()):
        raise ValueError("Selected deployments span multiple runs")
    names = list(targets)
    if len(set(job["deployments"])) != len(job["deployments"]):
        raise ValueError(f"{directory.name} contains duplicate deployment IDs")
    return directory, job, names


def _ensure_records(directory: Path, job: dict[str, Any], root: Path) -> None:
    if not job.get("units") and job.get("scenario"):
        job = {**job, "units": scenario_units(root, job["scenario"])}
    ensure_records(directory, job)


def deployment_status(directory: Path, job: dict[str, Any], name: str, *, root: Path = ROOT) -> str:
    _ensure_records(directory, job, root)
    return read_record(directory, name)["status"]


def scenario_units(root: Path, scenario: str) -> list[str]:
    """Resolve and validate the units for a configured scenario."""
    scenarios: dict[str, list[str]] = yaml.safe_load((root / "config/config.yaml").read_text())["scenarios"]
    if scenario not in scenarios:
        raise ValueError(f"Unknown scenario: {scenario}")
    units = list(dict.fromkeys(scenarios[scenario]))
    if "bootstrap" not in units:
        raise ValueError(f"Scenario {scenario} must include bootstrap")
    units.remove("bootstrap")
    units.insert(0, "bootstrap")
    for unit in units:
        if not (root / "terragrunt" / unit / "terragrunt.hcl").is_file():
            raise ValueError(f"Unknown Terragrunt unit: {unit}")
    return units


def all_scenario_units(root: Path) -> dict[str, list[str]]:
    """Select documented attack scenarios, excluding the all and core utilities."""
    configured = yaml.safe_load((root / "config/config.yaml").read_text())["scenarios"]
    selected = [name for name in configured if name not in ("all", "core")]
    if not selected:
        raise ValueError("No attack scenarios to deploy (excluding all and core)")
    if any(not re.fullmatch(r"[a-z][a-z0-9-]*", name) for name in selected):
        raise ValueError("Scenario names must contain lowercase letters, digits or hyphens")
    return {name: scenario_units(root, name) for name in selected}


def write_image_tfvars(path: Path, images: dict[str, dict[str, str]]) -> None:
    """Write selected Glance image names as ordinary HCL Terraform variables."""
    lines = ["# Image names selected for this AttackBed run."]
    for variable, image in sorted(images.items()):
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", variable):
            raise ValueError(f"Invalid Terraform variable name: {variable}")
        lines.append(f"{variable} = {json.dumps(image['name'])}")
    temporary = path.with_suffix(".tfvars.tmp")
    temporary.write_text("\n".join(lines) + "\n")
    temporary.replace(path)


def _save_images(directory: Path, images: dict[str, dict[str, str]]) -> None:
    save_json(directory / "images.json", images)
    write_image_tfvars(directory / "images.tfvars", images)


def _run_terragrunt(
    root: Path, units: Sequence[str] | Mapping[str, Sequence[str]],
    deployments: list[str], action: str, *,
    run_dir: Path, images_file: Path | None = None, parallel_copies: int = 4,
    tofu_parallelism: int | None = None, delete_states: bool = False, debug: bool = False,
    use_provider_vlans: bool | None = None,
    on_success: Callable[[str], None] | None = None,
    on_failure: Callable[[str, str], None] | None = None,
) -> None:
    env_override = {
        "ATTACKBED_IMAGES_FILE": str(images_file.resolve()) if images_file is not None else "",
    }
    if use_provider_vlans is not None:
        env_override["ATTACKBED_USE_PROVIDER_VLANS"] = str(use_provider_vlans).lower()
    result = terragrunt.run_deployments(
        root / "terragrunt", units, deployments, action, run_dir=run_dir,
        parallel_copies=parallel_copies, tofu_parallelism=tofu_parallelism,
        delete_states=delete_states, debug=debug, env_override=env_override,
        on_success=on_success, on_failure=on_failure,
    )
    if result:
        raise AttackBedError(
            f"Terragrunt {action} failed; see {run_dir / 'deployments'}/*/logs/{action}.log"
        )


def _continue_run(
    directory: Path, job: dict[str, Any], *, root: Path, debug: bool,
    connection: Any = None,
) -> Path:
    if job["action"] == "build":
        # Image-only builds still share a mutable run completion flag.
        with _run_lock(directory):
            fresh = json.loads((directory / "run.json").read_text())
            return _continue_run_unlocked(directory, fresh, root=root, debug=debug, connection=connection)
    return _continue_run_unlocked(directory, job, root=root, debug=debug, connection=connection)


def _continue_run_unlocked(
    directory: Path, job: dict[str, Any], *, root: Path, debug: bool,
    connection: Any = None,
) -> Path:
    if job["action"] == "build" and job.get("complete"):
        print(f"Already complete: {directory}", flush=True)
        return directory
    print(f"Run: {directory}", flush=True)
    conn = connection if connection is not None else connect()
    recipes = required_recipes(root, job["units"])
    if job["mode"] == "latest":
        # Explicit tfvars values take precedence; Terragrunt supplies them directly.
        configured = configured_images(root)
        recipes = {role: recipe for role, recipe in recipes.items() if role not in configured}
    images_file = directory / "images.json"

    # Packer and initial image selection are shared by the batch. Deployment
    # operations do not hold this initialization lock.
    with file_lock(directory / ".images.lock", wait=True):
        images: dict[str, dict[str, str]] = (
            json.loads(images_file.read_text()) if images_file.exists() else {}
        )
        if job["mode"] == "build":
            packer_logs = directory / "logs" / "packer"
            packer_logs.mkdir(mode=0o700, parents=True, exist_ok=True)
            for role, recipe in recipes.items():
                if role in images:
                    active_image(conn, images[role]["id"])
                    continue
                print(f"Building {role} ({recipe})", flush=True)
                images[role] = build_image(conn, root, recipe, packer_logs / f"{recipe}.log", debug=debug)
                _save_images(directory, images)
        elif not images_file.exists():
            if job["mode"] == "latest":
                if recipes:
                    print(
                        "Warning: image variables not set in terragrunt/defaults.tfvars "
                        "or terragrunt/terraform.tfvars: " + ", ".join(sorted(recipes)) +
                        "; falling back to automatic Glance image discovery.",
                        file=sys.stderr, flush=True,
                    )
                images = latest_images(conn, root, recipes) if recipes else {}
            else:
                images = json.loads(Path(job["source_images"]).read_text())
            images = {role: active_image(conn, images[role]["id"]) for role in recipes}
            _save_images(directory, images)
        if not (directory / "images.tfvars").exists():
            _save_images(directory, images)

    if job["action"] == "build":
        job["complete"] = True
        save_json(directory / "run.json", job)
        print(f"Images: {images_file}")
        print(f"Terraform variables: {directory / 'images.tfvars'}")
        return directory

    _ensure_records(directory, job, root)
    pending = [
        name for name in job["deployments"]
        if read_record(directory, name)["status"] not in ("deployed", "destroyed")
    ]
    if pending:
        unit_sets = job.get("scenario_deployments") or job["units"]

        def record_success(name: str) -> None:
            update_record(directory, name, status="deployed", last_error=None)

        def record_failure(name: str, message: str) -> None:
            update_record(directory, name, last_error=message)

        _run_terragrunt(
            root, unit_sets, pending, "apply", run_dir=directory,
            images_file=images_file, parallel_copies=job["parallel_copies"],
            tofu_parallelism=job["tofu_parallelism"], debug=debug,
            use_provider_vlans=job.get("use_provider_vlans"),
            on_success=record_success, on_failure=record_failure,
        )
        # Alternative runners used by tests may succeed without invoking callbacks.
        for name in pending:
            if read_record(directory, name)["status"] == "pending":
                record_success(name)

    active = [
        name for name in job["deployments"]
        if read_record(directory, name)["status"] == "deployed"
    ]
    if active:
        print("SSH: attackbed ssh-config -d " + active[0] + " > ssh_config", flush=True)
    return directory


def _start_run(
    scenario: str | None, action: Literal["build", "deploy"], *, root: Path,
    copies: int = 1, prefix: str = "lab", parallel_copies: int = 4,
    tofu_parallelism: int | None = None, build_images: bool = False,
    images: Path | None = None, connection: Any = None, debug: bool = False,
    all_scenarios: bool = False, start_index: int = 1,
    use_provider_vlans: bool | None = None, deployment: str | Sequence[str] | None = None,
) -> Path:
    if copies < 1 or parallel_copies < 1 or (tofu_parallelism is not None and tofu_parallelism < 1):
        raise ValueError("Copies and parallelism must be positive")
    if not re.fullmatch(r"[a-z][a-z0-9-]*", prefix):
        raise ValueError("Invalid deployment prefix")
    if build_images and images is not None:
        raise ValueError("Cannot combine image builds with an explicit image file")
    selected = _names(deployment)
    if selected is not None and (
        action != "deploy" or all_scenarios or copies != 1 or prefix != "lab" or start_index != 1
    ):
        raise ValueError("An explicit deployment selection requires one scenario and default copies/prefix")
    if action == "build":
        build_images = True
    if all_scenarios:
        if action != "deploy" or scenario is not None:
            raise ValueError("--all-scenarios requires deploy without a scenario name")
        configured = all_scenario_units(root)
        if start_index < 1 or start_index + len(configured) * copies - 1 > 500:
            raise ValueError("Deployment index must be between 1 and 500")
        scenario_deployments = {}
        index = start_index
        for name, selected_units in configured.items():
            for _ in range(copies):
                scenario_deployments[f"{prefix}-{name}-{index:03d}"] = selected_units
                index += 1
        units = list(dict.fromkeys(unit for selected in scenario_deployments.values()
                                  for unit in selected))
    else:
        if scenario is None:
            raise ValueError("A scenario name is required")
        if start_index != 1:
            raise ValueError("--start-index requires --all-scenarios")
        scenario_deployments = {}
        units = scenario_units(root, scenario)

    deployment_names = (
        list(scenario_deployments) if all_scenarios
        else selected if selected is not None
        else [f"{prefix}-{n:03d}" for n in range(1, copies + 1)]
        if action == "deploy" else []
    )
    run_id = "run-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + uuid4().hex[:6]
    directory = root / "runs" / run_id
    job: dict[str, Any] = {
        "action": action,
        "scenario": scenario if scenario is not None else "all-scenarios",
        "units": units,
        "deployments": deployment_names,
        "mode": "build" if build_images else "file" if images is not None else "latest",
        "source_images": str(images.expanduser().resolve()) if images is not None else None,
        "parallel_copies": parallel_copies if action == "deploy" else None,
        "tofu_parallelism": tofu_parallelism if action == "deploy" else None,
        "use_provider_vlans": use_provider_vlans,
        "schema_version": 2,
    }
    if scenario_deployments:
        job["scenario_deployments"] = scenario_deployments
    if action == "build":
        job["complete"] = False
    directory.mkdir(parents=True, mode=0o700)
    save_json(directory / "run.json", job)
    return _continue_run(directory, job, root=root, connection=connection, debug=debug)


def build(scenario: str, *, root: Path = ROOT, connection: Any = None, debug: bool = False) -> Path:
    """Build the images required by a scenario, saving images.json and images.tfvars."""
    return _start_run(scenario, "build", root=root, connection=connection, debug=debug)


def deploy(
    scenario: str | None = None, *, copies: int = 1, prefix: str = "lab",
    parallel_copies: int = 4, tofu_parallelism: int | None = None,
    build_images: bool = False, images: Path | None = None,
    root: Path = ROOT, connection: Any = None, debug: bool = False,
    all_scenarios: bool = False, start_index: int = 1,
    use_provider_vlans: bool | None = None, deployment: str | Sequence[str] | None = None,
) -> Path:
    """Deploy one scenario or every configured scenario as isolated deployments."""
    return _start_run(
        scenario, "deploy", copies=copies, prefix=prefix, parallel_copies=parallel_copies,
        tofu_parallelism=tofu_parallelism, build_images=build_images, images=images,
        root=root, connection=connection, debug=debug, all_scenarios=all_scenarios,
        start_index=start_index, use_provider_vlans=use_provider_vlans,
        deployment=deployment,
    )


def resume(
    run_id: str = "latest", *, root: Path = ROOT, connection: Any = None, debug: bool = False,
) -> Path:
    """Continue an interrupted build or deployment using saved run metadata."""
    directory = resume_directory(root / "runs", run_id)
    job = json.loads((directory / "run.json").read_text())
    if job["action"] == "deploy":
        _ensure_records(directory, job, root)
        if all(read_record(directory, name)["status"] == "destroyed" for name in job["deployments"]):
            raise ValueError("This run was destroyed; start a new run")
    elif job.get("destroyed"):
        raise ValueError("This run was destroyed; start a new run")
    return _continue_run(directory, job, root=root, connection=connection, debug=debug)


def _check_state_credentials() -> None:
    for name in ("GITLAB_STATE_REPOSITORY", "CR_GITLAB_ACCESS_TOKEN",
                 "OS_PROJECT_NAME", "OS_USER_DOMAIN_NAME"):
        if not os.environ.get(name):
            raise ValueError(f"{name} is required for --delete-states")


def _destroy_unlocked(
    target: str = "latest", *, deployment: str | Sequence[str] | None = None,
    copies: int | None = None, prefix: str = "lab",
    parallel_copies: int | None = None, tofu_parallelism: int | None = None,
    delete_states: bool = False, root: Path = ROOT, debug: bool = False,
) -> Path:
    """Destroy selected labs independently, including ranges spanning saved runs."""
    if copies is not None and copies < 1:
        raise ValueError("--copies must be positive")
    if parallel_copies is not None and parallel_copies < 1:
        raise ValueError("--parallel-copies must be positive")
    if tofu_parallelism is not None and tofu_parallelism < 1:
        raise ValueError("--tofu-parallelism must be positive")
    if not re.fullmatch(r"[a-z][a-z0-9-]*", prefix):
        raise ValueError("Invalid deployment prefix")

    saved_run = target == "latest" or target.startswith("run-")
    if not saved_run:
        if deployment is not None:
            raise ValueError("--deployment requires saved deployment metadata")
        if copies is None:
            raise ValueError("Destroying a scenario requires --copies")
        names = [f"{prefix}-{n:03d}" for n in range(1, copies + 1)]
        directory = root / "runs" / (
            "run-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + uuid4().hex[:6]
        )
        _run_terragrunt(
            root, scenario_units(root, target), names, "destroy", run_dir=directory,
            parallel_copies=parallel_copies or 4, tofu_parallelism=tofu_parallelism,
            delete_states=delete_states, debug=debug,
        )
        return directory

    if copies is not None or prefix != "lab":
        raise ValueError("Saved runs cannot be combined with --copies or --prefix")
    targets = resolve_deployments(target, deployment, root=root)
    groups: dict[Path, tuple[dict[str, Any], list[str]]] = {}
    for name, (directory, job) in targets.items():
        _ensure_records(directory, job, root)
        if directory not in groups:
            groups[directory] = (job, [])
        groups[directory][1].append(name)

    failures = []
    for directory, (job, names) in groups.items():
        pending = [name for name in names if read_record(directory, name)["status"] != "destroyed"]
        previously_destroyed = [
            name for name in names if read_record(directory, name)["status"] == "destroyed"
            and not read_record(directory, name).get("states_deleted")
        ]
        if pending:
            units = {name: read_record(directory, name)["units"] for name in pending}

            def record_success(name: str) -> None:
                update_record(
                    directory, name, status="destroyed", states_deleted=delete_states,
                    last_error=None,
                )

            def record_failure(name: str, message: str) -> None:
                update_record(directory, name, last_error=message)

            images_file = directory / "images.json"
            try:
                _run_terragrunt(
                    root, units, pending, "destroy", run_dir=directory,
                    images_file=images_file if images_file.exists() else None,
                    parallel_copies=parallel_copies or job.get("parallel_copies") or 4,
                    tofu_parallelism=tofu_parallelism if tofu_parallelism is not None else job.get("tofu_parallelism"),
                    delete_states=delete_states, debug=debug,
                    use_provider_vlans=job.get("use_provider_vlans"),
                    on_success=record_success, on_failure=record_failure,
                )
            except AttackBedError as exc:
                failures.append(str(exc))
            else:
                # A mocked/alternative Terragrunt runner may omit success callbacks.
                for name in pending:
                    if read_record(directory, name)["status"] != "destroyed":
                        record_success(name)
        elif not delete_states:
            print(f"Already destroyed: {', '.join(names)}")

        if delete_states and previously_destroyed:
            _check_state_credentials()
            for name in previously_destroyed:
                with deployment_lock(root / "runs", name):
                    state = read_record(directory, name)
                    if state.get("states_deleted"):
                        continue
                    try:
                        terragrunt.delete_deployment_states(name, state["units"])
                    except (OSError, ValueError, RuntimeError, TypeError) as exc:
                        failures.append(f"{name}: state cleanup failed: {exc}")
                    else:
                        update_record(directory, name, states_deleted=True)

    if failures:
        raise AttackBedError("; ".join(failures))
    return next(iter(targets.values()))[0]


def destroy(
    target: str = "latest", *, deployment: str | Sequence[str] | None = None,
    copies: int | None = None, prefix: str = "lab",
    parallel_copies: int | None = None, tofu_parallelism: int | None = None,
    delete_states: bool = False, root: Path = ROOT, debug: bool = False,
) -> Path:
    """Destroy any selected labs; per-deployment locks are acquired by the workers."""
    return _destroy_unlocked(
        target, deployment=deployment, copies=copies, prefix=prefix,
        parallel_copies=parallel_copies, tofu_parallelism=tofu_parallelism,
        delete_states=delete_states, root=root, debug=debug,
    )


def _change_power(
    target: str, action: str, *, deployment: str | Sequence[str] | None,
    root: Path, connection: Any, parallel_copies: int = 4,
) -> Path:
    if parallel_copies < 1:
        raise ValueError("--parallel-copies must be positive")
    targets = resolve_deployments(target, deployment, root=root)
    chosen = []
    for name, (directory, job) in targets.items():
        _ensure_records(directory, job, root)
        status = read_record(directory, name)["status"]
        if status == "destroyed":
            if deployment is not None:
                raise ValueError(f"Cannot change power state of a destroyed deployment: {name}")
            continue
        if status != "deployed":
            if deployment is not None:
                raise ValueError(f"Run must be fully deployed before shelving or unshelving: {name}")
            continue
        chosen.append(name)
    if not chosen:
        raise ValueError("No active deployments remain in this run")

    conn = connection if connection is not None else connect()
    servers = list(conn.compute.servers())
    allowed = {"ACTIVE", "SHUTOFF", "PAUSED", "SUSPENDED"} if action == "shelve" else {
        "SHELVED", "SHELVED_OFFLOADED"
    }
    no_op = {"SHELVED", "SHELVED_OFFLOADED"} if action == "shelve" else {"ACTIVE"}

    def worker(name: str) -> int:
        directory, _ = targets[name]
        with deployment_lock(root / "runs", name):
            if read_record(directory, name)["status"] != "deployed":
                raise ValueError(f"{name}: deployment is not active")
            matched = [server for server in servers if server.name.startswith(name + "-")]
            if not matched:
                raise ValueError(f"No OpenStack servers found for {name}")
            if len({server.name for server in matched}) != len(matched):
                raise ValueError(f"Duplicate OpenStack server names for {name}")
            todo = []
            for server in matched:
                status = server.status.upper()
                if status in no_op:
                    continue
                if status not in allowed:
                    raise ValueError(f"{server.name} is {status}; cannot {action}")
                todo.append(server)
            for server in todo:
                getattr(conn.compute, f"{action}_server")(server.id)
            for server in todo:
                if action == "unshelve":
                    conn.compute.wait_for_server(
                        server, status="ACTIVE", failures=["ERROR"], interval=5, wait=900,
                    )
                    continue
                deadline = time.monotonic() + 900
                while True:
                    status = conn.compute.get_server(server.id).status.upper()
                    if status in {"SHELVED", "SHELVED_OFFLOADED"}:
                        break
                    if status == "ERROR":
                        raise AttackBedError(f"{server.name}: shelving failed (ERROR)")
                    if time.monotonic() >= deadline:
                        raise AttackBedError(f"{server.name}: shelving timed out")
                    time.sleep(5)
            return len(todo)

    from concurrent.futures import ThreadPoolExecutor, as_completed

    total = 0
    failures = []
    with ThreadPoolExecutor(max_workers=parallel_copies) as executor:
        futures = [executor.submit(worker, name) for name in chosen]
        for future in as_completed(futures):
            try:
                total += future.result()
            except (ValueError, AttackBedError) as exc:
                failures.append(exc)
    if failures:
        if len(failures) == 1:
            raise failures[0]
        raise AttackBedError("; ".join(str(error) for error in failures))
    print(f"{action.capitalize()} complete: {total} VM(s) in {len(chosen)} deployment(s)")
    return next(iter(targets.values()))[0]


def shelve(
    target: str = "latest", *, deployment: str | Sequence[str] | None = None,
    root: Path = ROOT, connection: Any = None, parallel_copies: int = 4,
) -> Path:
    return _change_power(
        target, "shelve", deployment=deployment, root=root,
        connection=connection, parallel_copies=parallel_copies,
    )


def unshelve(
    target: str = "latest", *, deployment: str | Sequence[str] | None = None,
    root: Path = ROOT, connection: Any = None, parallel_copies: int = 4,
) -> Path:
    return _change_power(
        target, "unshelve", deployment=deployment, root=root,
        connection=connection, parallel_copies=parallel_copies,
    )


def ssh_config(
    target: str = "latest", *, deployment: str | Sequence[str] | None = None,
    root: Path = ROOT, connection: Any = None,
) -> str:
    """Derive SSH aliases on demand; never update a shared run-level config."""
    targets = resolve_deployments(target, deployment, root=root)
    names = []
    for name, (directory, job) in targets.items():
        _ensure_records(directory, job, root)
        if read_record(directory, name)["status"] == "deployed":
            names.append(name)
        elif deployment is not None:
            raise ValueError(f"Deployment is not active: {name}")
    if not names:
        raise ValueError("No deployed labs for SSH config")
    return render_ssh_config(connection if connection is not None else connect(), names)


def plan(
    scenario: str, *, copies: int = 1, prefix: str = "lab", parallel_copies: int = 4,
    tofu_parallelism: int | None = None, root: Path = ROOT, debug: bool = False,
) -> Path:
    """Run Terragrunt plans for scenario copies without changing infrastructure."""
    units = scenario_units(root, scenario)
    if copies < 1 or not re.fullmatch(r"[a-z][a-z0-9-]*", prefix):
        raise ValueError("Invalid copies or deployment prefix")
    directory = root / "runs" / (
        "run-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + uuid4().hex[:6]
    )
    _run_terragrunt(
        root, units, [f"{prefix}-{n:03d}" for n in range(1, copies + 1)],
        "plan", run_dir=directory, parallel_copies=parallel_copies,
        tofu_parallelism=tofu_parallelism, debug=debug,
    )
    return directory

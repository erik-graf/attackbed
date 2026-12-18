"""Python API for building images and managing AttackBed deployments.

Import and call build(), deploy(), resume(), destroy(), or plan() without argparse.
Each completed call returns its run directory; operational failures raise exceptions.
"""

from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Literal, Mapping, Sequence
from uuid import uuid4
import fcntl
import json
import os
import re
import time

import yaml

from . import deploy as terragrunt
from .errors import AttackBedError
from .images import active_image, build_image, latest_images, required_recipes
from .ssh import write_ssh_config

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


def _active_deployments(job: Mapping[str, Any]) -> set[str]:
    if job.get("action") != "deploy" or job.get("destroyed"):
        return set()
    return set(job.get("deployments", [])) - set(job.get("destroyed_deployments", []))


def select_deployments(
    target: str = "latest", deployment: str | None = None, *, root: Path = ROOT,
) -> tuple[Path, dict[str, Any], list[str]]:
    """Find a lab's unique owning run; otherwise select the newest saved deployment run."""
    if target == "latest":
        matches = []
        known = False
        for path in sorted((root / "runs").glob("run-*/run.json")):
            saved = json.loads(path.read_text())
            if saved.get("action") != "deploy":
                continue
            if deployment is None:
                matches.append(path.parent)
            elif deployment in saved.get("deployments", []):
                known = True
                if deployment in _active_deployments(saved):
                    matches.append(path.parent)
        if deployment is not None and len(matches) > 1:
            runs = ", ".join(path.name for path in matches)
            raise ValueError(f"Ambiguous deployment {deployment}: still active in {runs}")
        if not matches:
            if deployment is None:
                raise ValueError("No saved deployment runs")
            if known:
                raise ValueError(f"No active run for destroyed deployment {deployment}")
            raise ValueError(f"Unknown deployment: {deployment}")
        # A repeated whole-run destroy must not silently switch to an older run.
        directory = matches[-1]
    else:
        directory = resume_directory(root / "runs", target)
    job = json.loads((directory / "run.json").read_text())
    if job.get("action") != "deploy":
        raise ValueError("Build-only runs have no infrastructure")
    names = job["deployments"]
    if len(set(names)) != len(names):
        raise ValueError(f"{directory.name} contains duplicate deployment IDs")
    if deployment is not None and deployment not in names:
        raise ValueError(f"Unknown deployment in {directory.name}: {deployment}")
    return directory, job, [deployment] if deployment is not None else names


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
        on_success=on_success,
    )
    if result:
        raise AttackBedError(f"Terragrunt {action} failed; see {run_dir / 'logs' / (action + '.log')}")


def _continue_run(
    directory: Path, job: dict[str, Any], *, root: Path, debug: bool,
    connection: Any = None,
) -> Path:
    with _run_lock(directory):
        fresh = json.loads((directory / "run.json").read_text())
        if fresh.get("destroyed"):
            raise ValueError("This run was destroyed; start a new run")
        return _continue_run_unlocked(directory, fresh, root=root, debug=debug, connection=connection)


def _continue_run_unlocked(
    directory: Path, job: dict[str, Any], *, root: Path, debug: bool,
    connection: Any = None,
) -> Path:
    if job.get("complete"):
        print(f"Already complete: {directory}", flush=True)
        return directory
    print(f"Run: {directory}", flush=True)
    conn = connection if connection is not None else connect()
    recipes = required_recipes(root, job["units"])
    images_file = directory / "images.json"
    images: dict[str, dict[str, str]] = json.loads(images_file.read_text()) if images_file.exists() else {}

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
            images = latest_images(conn, root, recipes)
        else:
            source = Path(job["source_images"])
            images = json.loads(source.read_text())
        images = {role: active_image(conn, images[role]["id"]) for role in recipes}
        _save_images(directory, images)

    # Resume older runs that already have images.json but no tfvars artifact.
    if not (directory / "images.tfvars").exists():
        _save_images(directory, images)

    if job["action"] == "build":
        job["complete"] = True
        save_json(directory / "run.json", job)
        print(f"Images: {images_file}")
        print(f"Terraform variables: {directory / 'images.tfvars'}")
        return directory

    if not job["deployed"]:
        unit_sets = job.get("scenario_deployments")
        completed = job.setdefault("completed_deployments", []) if unit_sets else []
        destroyed = set(job.get("destroyed_deployments", []))
        pending = [name for name in job["deployments"] if name not in completed and name not in destroyed]

        def record_success(name: str) -> None:
            completed.append(name)
            save_json(directory / "run.json", job)

        if pending:
            _run_terragrunt(
                root, unit_sets or job["units"], pending, "apply", run_dir=directory,
                images_file=images_file, parallel_copies=job["parallel_copies"],
                tofu_parallelism=job["tofu_parallelism"], debug=debug,
                use_provider_vlans=job.get("use_provider_vlans"),
                on_success=record_success if unit_sets else None,
            )
        job["deployed"] = True
        save_json(directory / "run.json", job)

    active = [name for name in job["deployments"] if name not in job.get("destroyed_deployments", [])]
    if active:
        write_ssh_config(conn, active, directory / "ssh_config")
    job["complete"] = True
    save_json(directory / "run.json", job)
    if active:
        print(f"SSH: ssh -F {directory / 'ssh_config'} {active[0]}-mgmt")
    return directory


def _start_run(
    scenario: str | None, action: Literal["build", "deploy"], *, root: Path,
    copies: int = 1, prefix: str = "lab", parallel_copies: int = 4,
    tofu_parallelism: int | None = None, build_images: bool = False,
    images: Path | None = None, connection: Any = None, debug: bool = False,
    all_scenarios: bool = False, start_index: int = 1,
    use_provider_vlans: bool | None = None, deployment: str | None = None,
) -> Path:
    if copies < 1 or parallel_copies < 1 or (tofu_parallelism is not None and tofu_parallelism < 1):
        raise ValueError("Copies and parallelism must be positive")
    if not re.fullmatch(r"[a-z][a-z0-9-]*", prefix):
        raise ValueError("Invalid deployment prefix")
    if build_images and images is not None:
        raise ValueError("Cannot combine image builds with an explicit image file")
    if deployment is not None:
        if (action != "deploy" or all_scenarios or copies != 1 or prefix != "lab"
                or start_index != 1):
            raise ValueError("An explicit deployment ID requires one scenario and one copy")
        if not re.fullmatch(r"[a-z][a-z0-9-]*-[0-9]{3}", deployment):
            raise ValueError("Deployment IDs must end in a three-digit number")
        if not 1 <= int(deployment.rsplit("-", 1)[1]) <= 500:
            raise ValueError("Deployment number must be between 001 and 500")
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
        else [deployment] if deployment is not None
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
        "deployed": False,
        "complete": False,
        "use_provider_vlans": use_provider_vlans,
    }
    if scenario_deployments:
        job["scenario_deployments"] = scenario_deployments
        job["completed_deployments"] = []
    runs = root / "runs"
    runs.mkdir(parents=True, mode=0o700, exist_ok=True)
    with _run_lock(root, ".create.lock"):
        for path in runs.glob("run-*/run.json"):
            prior = json.loads(path.read_text())
            duplicates = _active_deployments(prior).intersection(deployment_names)
            if duplicates:
                raise ValueError(
                    f"Deployment already belongs to {path.parent.name}: {', '.join(sorted(duplicates))}"
                )
        directory.mkdir(mode=0o700)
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
    use_provider_vlans: bool | None = None, deployment: str | None = None,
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
    if job.get("destroyed"):
        raise ValueError("This run was destroyed; start a new run")
    return _continue_run(directory, job, root=root, connection=connection, debug=debug)


def _check_state_credentials() -> None:
    for name in ("GITLAB_STATE_REPOSITORY", "CR_GITLAB_ACCESS_TOKEN",
                 "OS_PROJECT_NAME", "OS_USER_DOMAIN_NAME"):
        if not os.environ.get(name):
            raise ValueError(f"{name} is required for --delete-states")


def _destroy_unlocked(
    target: str = "latest", *, deployment: str | None = None, copies: int | None = None,
    prefix: str = "lab", parallel_copies: int | None = None,
    tofu_parallelism: int | None = None, delete_states: bool = False,
    root: Path = ROOT, debug: bool = False,
) -> Path:
    """Destroy a saved run (optionally one deployment) or scenario copies."""
    if copies is not None and copies < 1:
        raise ValueError("--copies must be positive")
    if parallel_copies is not None and parallel_copies < 1:
        raise ValueError("--parallel-copies must be positive")
    if tofu_parallelism is not None and tofu_parallelism < 1:
        raise ValueError("--tofu-parallelism must be positive")
    if not re.fullmatch(r"[a-z][a-z0-9-]*", prefix):
        raise ValueError("Invalid deployment prefix")

    saved_run = target == "latest" or target.startswith("run-")
    if saved_run:
        if copies is not None or prefix != "lab":
            raise ValueError("Saved runs cannot be combined with --copies or --prefix")
        directory, job, _ = select_deployments(target, deployment, root=root)
        units = job.get("scenario_deployments") or job.get("units") or scenario_units(root, job["scenario"])
        selected = [deployment] if deployment is not None else job["deployments"]
        destroyed = set(job.get("destroyed_deployments", []))
        if job.get("destroyed"):
            destroyed.update(job["deployments"])
        previously_destroyed = (
            [name for name in selected if name in destroyed] if not job.get("states_deleted") else []
        )
        deployments = [name for name in selected if name not in destroyed]
        parallel_copies = parallel_copies or job["parallel_copies"]
        tofu_parallelism = tofu_parallelism if tofu_parallelism is not None else job["tofu_parallelism"]
        image_file = directory / "images.json"
        if not image_file.exists():
            image_file = None

        def record_destroyed(name: str) -> None:
            if name not in destroyed:
                destroyed.add(name)
                job.setdefault("destroyed_deployments", []).append(name)
                save_json(directory / "run.json", job)
    else:
        if deployment is not None:
            raise ValueError("--deployment requires a saved run")
        if copies is None:
            raise ValueError("Destroying a scenario requires --copies")
        units = scenario_units(root, target)
        deployments = [f"{prefix}-{n:03d}" for n in range(1, copies + 1)]
        parallel_copies = parallel_copies or 4
        directory = root / "runs" / (
            "run-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + uuid4().hex[:6]
        )
        image_file = None

    if deployments:
        _run_terragrunt(
            root, units, deployments, "destroy", run_dir=directory, images_file=image_file,
            parallel_copies=parallel_copies, tofu_parallelism=tofu_parallelism,
            delete_states=delete_states, debug=debug,
            use_provider_vlans=job.get("use_provider_vlans") if saved_run else None,
            on_success=record_destroyed if saved_run else None,
        )
    elif not delete_states:
        print(f"Already destroyed: {deployment or directory.name}")
        return directory

    if saved_run:
        for name in deployments:
            record_destroyed(name)
        if destroyed.issuperset(job["deployments"]):
            job["deployed"] = False
            job["destroyed"] = True
        save_json(directory / "run.json", job)
        if delete_states and previously_destroyed:
            _check_state_credentials()
            for name in previously_destroyed:
                unit_list = job.get("scenario_deployments", {}).get(name, job["units"])
                terragrunt.delete_deployment_states(name, unit_list)
        if job.get("destroyed") and delete_states and deployment is None:
            job["states_deleted"] = True
            save_json(directory / "run.json", job)
    return directory

def destroy(
    target: str = "latest", *, deployment: str | None = None, copies: int | None = None,
    prefix: str = "lab", parallel_copies: int | None = None,
    tofu_parallelism: int | None = None, delete_states: bool = False,
    root: Path = ROOT, debug: bool = False,
) -> Path:
    """Destroy only the requested saved run or one of its deployments."""
    if target == "latest" or target.startswith("run-"):
        directory, _, _ = select_deployments(target, deployment, root=root)
        with _run_lock(directory):
            target = directory.name
            return _destroy_unlocked(
                target, deployment=deployment, copies=copies, prefix=prefix,
                parallel_copies=parallel_copies, tofu_parallelism=tofu_parallelism,
                delete_states=delete_states, root=root, debug=debug,
            )
    return _destroy_unlocked(
        target, deployment=deployment, copies=copies, prefix=prefix,
        parallel_copies=parallel_copies, tofu_parallelism=tofu_parallelism,
        delete_states=delete_states, root=root, debug=debug,
    )


def _change_power(
    target: str, action: str, *, deployment: str | None, root: Path, connection: Any,
) -> Path:
    directory, _, _ = select_deployments(target, deployment, root=root)
    with _run_lock(directory):
        _, job, names = select_deployments(directory.name, deployment, root=root)
        if not job.get("complete") or not job.get("deployed"):
            raise ValueError("Run must be fully deployed before shelving or unshelving")
        destroyed = set(job.get("destroyed_deployments", []))
        if job.get("destroyed") or (deployment is not None and deployment in destroyed):
            raise ValueError("Cannot change power state of a destroyed deployment")
        names = [name for name in names if name not in destroyed]
        if not names:
            raise ValueError("No active deployments remain in this run")
        conn = connection if connection is not None else connect()
        servers = list(conn.compute.servers())
        todo = []
        allowed = {"ACTIVE", "SHUTOFF", "PAUSED", "SUSPENDED"} if action == "shelve" else {
            "SHELVED", "SHELVED_OFFLOADED"
        }
        no_op = {"SHELVED", "SHELVED_OFFLOADED"} if action == "shelve" else {"ACTIVE"}
        for name in names:
            matched = [server for server in servers if server.name.startswith(name + "-")]
            if not matched:
                raise ValueError(f"No OpenStack servers found for {name}")
            if len({server.name for server in matched}) != len(matched):
                raise ValueError(f"Duplicate OpenStack server names for {name}")
            for server in matched:
                state = server.status.upper()
                if state in no_op:
                    continue
                if state not in allowed:
                    raise ValueError(f"{server.name} is {state}; cannot {action}")
                todo.append(server)
        print(f"{action.capitalize()} {len(todo)} VM(s) in {len(names)} deployment(s) from {directory.name}")
        for server in todo:
            getattr(conn.compute, f"{action}_server")(server.id)
        # Nova actions are asynchronous; wait before reporting completion.
        for server in todo:
            if action == "unshelve":
                conn.compute.wait_for_server(server, status="ACTIVE", failures=["ERROR"], interval=5, wait=900)
                continue
            deadline = time.monotonic() + 900
            while True:
                state = conn.compute.get_server(server.id).status.upper()
                if state in {"SHELVED", "SHELVED_OFFLOADED"}:
                    break
                if state == "ERROR":
                    raise AttackBedError(f"{server.name}: shelving failed (ERROR)")
                if time.monotonic() >= deadline:
                    raise AttackBedError(f"{server.name}: shelving timed out")
                time.sleep(5)
        print(f"{action.capitalize()} complete")
        return directory


def shelve(
    target: str = "latest", *, deployment: str | None = None,
    root: Path = ROOT, connection: Any = None,
) -> Path:
    return _change_power(target, "shelve", deployment=deployment, root=root, connection=connection)


def unshelve(
    target: str = "latest", *, deployment: str | None = None,
    root: Path = ROOT, connection: Any = None,
) -> Path:
    return _change_power(target, "unshelve", deployment=deployment, root=root, connection=connection)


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

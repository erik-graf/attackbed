"""Independent AttackBed deployments, inclusive ID ranges and retry behavior."""

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from attackbed import api, cli, deploy
from attackbed.arguments import deployment_selection
from attackbed.errors import AttackBedError
from attackbed.records import deployment_lock, read_record


def workspace(root: Path) -> None:
    config = root / "config"
    config.mkdir()
    (config / "config.yaml").write_text("scenarios:\n  core: [bootstrap]\nimage_recipes: {}\n")
    unit = root / "terragrunt" / "bootstrap"
    unit.mkdir(parents=True)
    (unit / "terragrunt.hcl").touch()
    (unit / "module").mkdir()


def cloud() -> SimpleNamespace:
    return SimpleNamespace(image=SimpleNamespace(images=lambda: []))


@pytest.mark.parametrize("spec", ["3,17", "3:17", "lab-003:lab-017", "lab-003,lab-017"])
def test_range_syntax_and_inclusive_endpoints(spec: str) -> None:
    assert deployment_selection(spec) == [f"lab-{n:03d}" for n in range(3, 18)]
    assert deployment_selection("13") == ["lab-013"]
    assert deployment_selection("lab-videoserver-013") == ["lab-videoserver-013"]


@pytest.mark.parametrize("spec", ["0:3", "3:501", "17:3", "lab-003:test-017", "3:4:5"])
def test_invalid_ranges_are_rejected(spec: str) -> None:
    import argparse
    with pytest.raises(argparse.ArgumentTypeError):
        deployment_selection(spec)


def test_deploy_range_persists_independent_progress_and_immutable_manifest(tmp_path: Path) -> None:
    workspace(tmp_path)
    with patch.object(deploy, "run_deployments", return_value=0) as runner:
        run = api.deploy("core", deployment=deployment_selection("13:15"),
                         root=tmp_path, connection=cloud())
    assert runner.call_args.args[2] == ["lab-013", "lab-014", "lab-015"]
    manifest = json.loads((run / "run.json").read_text())
    assert manifest["schema_version"] == 2
    assert manifest["deployments"] == ["lab-013", "lab-014", "lab-015"]
    assert "destroyed_deployments" not in manifest
    assert "completed_deployments" not in manifest
    for name in manifest["deployments"]:
        assert read_record(run, name)["status"] == "deployed"
    assert not (run / "ssh_config").exists()


def test_partial_apply_failure_and_resume_only_retry_failed_lab(tmp_path: Path) -> None:
    workspace(tmp_path)
    attempts = []

    def runner(root, units, names, action, *, on_success, on_failure, **kwargs):
        attempts.append(list(names))
        if len(attempts) == 1:
            for name in ("lab-013", "lab-015"):
                on_success(name)
            on_failure("lab-014", "simulated failure")
            return 1
        on_success("lab-014")
        return 0

    with patch.object(deploy, "run_deployments", side_effect=runner):
        with pytest.raises(AttackBedError, match="Terragrunt apply failed"):
            api.deploy("core", deployment=deployment_selection("13,15"),
                       root=tmp_path, connection=cloud())
        run = next((tmp_path / "runs").glob("run-*"))
        assert [read_record(run, name)["status"] for name in ("lab-013", "lab-014", "lab-015")] == [
            "deployed", "pending", "deployed",
        ]
        assert read_record(run, "lab-014")["last_error"] == "simulated failure"
        api.resume(run.name, root=tmp_path, connection=cloud())

    assert attempts == [["lab-013", "lab-014", "lab-015"], ["lab-014"]]
    assert read_record(run, "lab-014")["status"] == "deployed"


def test_partial_destroy_retry_and_repeated_destroy_never_falls_back(tmp_path: Path) -> None:
    workspace(tmp_path)
    with patch.object(deploy, "run_deployments", return_value=0):
        run = api.deploy("core", deployment=deployment_selection("13:15"),
                         root=tmp_path, connection=cloud())
    attempts = []

    def runner(root, units, names, action, *, on_success, on_failure, **kwargs):
        attempts.append(list(names))
        if len(attempts) == 1:
            on_success("lab-013")
            on_success("lab-015")
            on_failure("lab-014", "failed destroy")
            return 1
        on_success("lab-014")
        return 0

    with patch.object(deploy, "run_deployments", side_effect=runner):
        with pytest.raises(AttackBedError, match="Terragrunt destroy failed"):
            api.destroy(deployment=deployment_selection("13,15"), root=tmp_path)
        assert read_record(run, "lab-013")["status"] == "destroyed"
        assert read_record(run, "lab-014")["status"] == "deployed"
        assert read_record(run, "lab-015")["status"] == "destroyed"
        api.destroy(deployment=deployment_selection("13,15"), root=tmp_path)
        api.destroy(deployment=deployment_selection("13,15"), root=tmp_path)
    assert attempts == [["lab-013", "lab-014", "lab-015"], ["lab-014"]]


def test_two_independent_destroys_from_one_run_can_overlap(tmp_path: Path) -> None:
    workspace(tmp_path)
    with patch.object(deploy, "run_deployments", return_value=0):
        run = api.deploy("core", deployment=["lab-013", "lab-014"],
                         root=tmp_path, connection=cloud())
    both_running = Barrier(2, timeout=5)

    def simulate_run(self, action):
        assert action == "destroy"
        both_running.wait()

    with patch.object(deploy.TerragruntDeployment, "run", simulate_run):
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [
                pool.submit(api.destroy, deployment=name, root=tmp_path)
                for name in ("lab-013", "lab-014")
            ]
            for future in futures:
                future.result()
    assert read_record(run, "lab-013")["status"] == "destroyed"
    assert read_record(run, "lab-014")["status"] == "destroyed"


def test_same_deployment_cannot_be_operated_concurrently(tmp_path: Path) -> None:
    workspace(tmp_path)
    with patch.object(deploy, "run_deployments", return_value=0):
        run = api.deploy("core", deployment="lab-013", root=tmp_path, connection=cloud())
    with deployment_lock(tmp_path / "runs", "lab-013"):
        with pytest.raises(AttackBedError, match="another operation is in progress"):
            api.destroy(deployment="lab-013", root=tmp_path)
    assert read_record(run, "lab-013")["status"] == "deployed"


def test_logs_are_isolated_redacted_and_append_on_retry(tmp_path: Path) -> None:
    workspace(tmp_path)
    run = tmp_path / "runs" / "run-test"

    def launch(command, **kwargs):
        name = kwargs["env"]["ATTACKBED_DEPLOYMENT_ID"]
        process = MagicMock()
        process.__enter__.return_value = process
        process.stdout = [f"unique-{name} SECRET\n"]
        process.wait.return_value = 0
        return process

    with patch.dict("os.environ", {"OS_PASSWORD": "SECRET"}), \
         patch.object(deploy.subprocess, "Popen", side_effect=launch):
        for _ in range(2):
            assert deploy.run_deployments(tmp_path / "terragrunt", ["bootstrap"],
                                           ["lab-013", "lab-014"], "apply",
                                           run_dir=run, parallel_copies=2) == 0
    for name, other in (("lab-013", "lab-014"), ("lab-014", "lab-013")):
        log = (run / "deployments" / name / "logs" / "apply.log").read_text()
        assert log.count(f"unique-{name}") == 2
        assert f"unique-{other}" not in log
        assert "[REDACTED]" in log
        assert "SECRET" not in log


def test_ssh_config_is_derived_not_written_during_deploy(tmp_path: Path) -> None:
    workspace(tmp_path)
    with patch.object(deploy, "run_deployments", return_value=0):
        run = api.deploy("core", deployment="lab-013", root=tmp_path, connection=cloud())
    server = SimpleNamespace(
        name="lab-013-mgmt", key_name="test-key",
        addresses={"lab-013-admin": [
            {"addr": "10.0.0.2", "OS-EXT-IPS:type": "fixed"},
            {"addr": "203.0.113.13", "OS-EXT-IPS:type": "floating"},
        ]},
    )
    conn = SimpleNamespace(compute=SimpleNamespace(servers=lambda: [server]))
    with patch.object(api, "connect", return_value=conn):
        text = api.ssh_config(deployment="13", root=tmp_path)
        assert "Host lab-013-mgmt" in text
        assert "203.0.113.13" in text
        output = tmp_path / "my_ssh_config"
        assert cli.main(["ssh-config", "-d", "13", "-o", str(output)], tmp_path) == 0
        assert output.read_text() == text
    assert not (run / "ssh_config").exists()

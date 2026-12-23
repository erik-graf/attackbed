"""Multi-scenario deployments preserve isolation, progress, and run settings."""

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from attackbed import api, cli, deploy
from attackbed.errors import AttackBedError
from attackbed.records import read_record


def workspace(root: Path) -> None:
    (root / "config").mkdir()
    (root / "config/config.yaml").write_text(
        "scenarios:\n"
        "  all: [bootstrap, attacker, videoserver, repository]\n"
        "  core: [bootstrap]\n"
        "  videoserver: [bootstrap, attacker, videoserver]\n"
        "  linuxmalware: [bootstrap, attacker, videoserver]\n"
        "  lateralmovement: [bootstrap, attacker, repository]\n"
        "image_recipes: {}\n"
    )
    for name in ("bootstrap", "attacker", "videoserver", "repository"):
        unit = root / "terragrunt" / name
        unit.mkdir(parents=True)
        (unit / "terragrunt.hcl").touch()
        (unit / "module").mkdir()


def connection():
    return SimpleNamespace(image=SimpleNamespace(images=lambda: []))


def test_deploy_every_scenario_as_separate_lab(tmp_path: Path) -> None:
    workspace(tmp_path)
    with patch.object(deploy, "run_deployments", return_value=0) as runner, \
         patch.object(api, "connect", return_value=connection()), \
         patch.object(api, "write_ssh_config"):
        assert cli.main([
            "deploy", "--all-scenarios", "--copies", "2", "--start-index", "101",
            "--parallel-copies", "3", "--no-provider-vlans",
        ], tmp_path) == 0

    run = next((tmp_path / "runs").glob("run-*"))
    saved = json.loads((run / "run.json").read_text())
    expected = {
        "lab-videoserver-101": ["bootstrap", "attacker", "videoserver"],
        "lab-videoserver-102": ["bootstrap", "attacker", "videoserver"],
        "lab-linuxmalware-103": ["bootstrap", "attacker", "videoserver"],
        "lab-linuxmalware-104": ["bootstrap", "attacker", "videoserver"],
        "lab-lateralmovement-105": ["bootstrap", "attacker", "repository"],
        "lab-lateralmovement-106": ["bootstrap", "attacker", "repository"],
    }
    assert saved["scenario_deployments"] == expected
    assert saved["units"] == ["bootstrap", "attacker", "videoserver", "repository"]
    assert saved["schema_version"] == 2
    assert all(read_record(run, name)["status"] == "deployed" for name in expected)
    assert runner.call_args.args[1] == expected
    assert runner.call_args.args[2] == list(expected)
    assert runner.call_args.kwargs["parallel_copies"] == 3
    assert runner.call_args.kwargs["env_override"]["ATTACKBED_USE_PROVIDER_VLANS"] == "false"


def test_resume_retries_only_failed_scenarios(tmp_path: Path) -> None:
    workspace(tmp_path)
    attempts = []

    def runner(root, units, names, action, *, on_success, **kwargs):
        attempts.append(list(names))
        if len(attempts) == 1:
            on_success("lab-videoserver-001")
            return 1
        for name in names:
            on_success(name)
        return 0

    with patch.object(deploy, "run_deployments", side_effect=runner), \
         patch.object(api, "write_ssh_config"):
        with pytest.raises(AttackBedError, match="Terragrunt apply failed"):
            api.deploy(all_scenarios=True, root=tmp_path, connection=connection())
        run = next((tmp_path / "runs").glob("run-*"))
        assert read_record(run, "lab-videoserver-001")["status"] == "deployed"
        assert read_record(run, "lab-linuxmalware-002")["status"] == "pending"
        api.resume(run.name, root=tmp_path, connection=connection())

    assert attempts == [
        ["lab-videoserver-001", "lab-linuxmalware-002", "lab-lateralmovement-003"],
        ["lab-linuxmalware-002", "lab-lateralmovement-003"],
    ]
    saved = json.loads((run / "run.json").read_text())
    assert all(read_record(run, name)["status"] == "deployed" for name in saved["deployments"])


def test_destroy_run_uses_each_scenarios_units_and_vlan_switch(tmp_path: Path) -> None:
    workspace(tmp_path)
    with patch.object(deploy, "run_deployments", return_value=0) as runner, \
         patch.object(api, "write_ssh_config"):
        run = api.deploy(
            all_scenarios=True, use_provider_vlans=False,
            root=tmp_path, connection=connection(),
        )
        runner.reset_mock()
        api.destroy(run.name, root=tmp_path)

    saved = json.loads((run / "run.json").read_text())
    assert all(read_record(run, name)["status"] == "destroyed" for name in saved["deployments"])
    assert runner.call_args.args[1] == saved["scenario_deployments"]
    assert runner.call_args.args[2] == saved["deployments"]
    assert runner.call_args.args[3] == "destroy"
    assert runner.call_args.kwargs["env_override"]["ATTACKBED_USE_PROVIDER_VLANS"] == "false"


def test_state_cleanup_uses_each_scenarios_unit_list(tmp_path: Path) -> None:
    workspace(tmp_path)
    with patch.object(deploy, "run_deployments", return_value=0), \
         patch.object(api, "write_ssh_config"):
        run = api.deploy(all_scenarios=True, root=tmp_path, connection=connection())
        api.destroy(run.name, root=tmp_path)

    with patch.object(api, "_check_state_credentials"), \
         patch.object(deploy, "delete_deployment_states") as cleanup:
        api.destroy(run.name, delete_states=True, root=tmp_path)

    assert [call.args for call in cleanup.call_args_list] == [
        ("lab-videoserver-001", ["bootstrap", "attacker", "videoserver"]),
        ("lab-linuxmalware-002", ["bootstrap", "attacker", "videoserver"]),
        ("lab-lateralmovement-003", ["bootstrap", "attacker", "repository"]),
    ]


def test_deployment_id_uses_newest_matching_run_after_reuse(tmp_path: Path) -> None:
    workspace(tmp_path)
    with patch.object(deploy, "run_deployments", return_value=0) as runner, \
         patch.object(api, "write_ssh_config"), \
         patch.object(api, "uuid4", side_effect=[
             SimpleNamespace(hex="000001"), SimpleNamespace(hex="000002"),
             SimpleNamespace(hex="000003"),
         ]):
        original = api.deploy("core", deployment="lab-012", root=tmp_path, connection=connection())
        unrelated = api.deploy("core", deployment="lab-013", root=tmp_path, connection=connection())
        repeated = api.deploy("core", deployment="lab-012", root=tmp_path, connection=connection())
        runner.reset_mock()
        assert cli.main(["destroy", "-d", "lab-012"], tmp_path) == 0
        assert runner.call_args.kwargs["run_dir"] == repeated
        assert runner.call_args.args[2] == ["lab-012"]
        assert read_record(repeated, "lab-012")["status"] == "destroyed"
        assert read_record(original, "lab-012")["status"] == "deployed"
        assert read_record(unrelated, "lab-013")["status"] == "deployed"
        runner.reset_mock()
        assert cli.main(["destroy", "-d", "lab-012"], tmp_path) == 0
        runner.assert_not_called()  # Never fall back to the older stale record.


def test_multiple_matching_records_select_latest_units(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    older = runs / "run-20261217-100000-a"
    newer = runs / "run-20261218-100000-b"
    for directory, units in (
        (older, ["bootstrap"]), (newer, ["bootstrap", "videoserver"]),
    ):
        directory.mkdir(parents=True)
        api.save_json(directory / "run.json", {
            "action": "deploy", "deployments": ["lab-012"],
            "units": units, "deployed": True,
            "parallel_copies": 4, "tofu_parallelism": None,
        })
    with patch.object(deploy, "run_deployments", return_value=0) as runner:
        assert cli.main(["destroy", "-d", "lab-012"], tmp_path) == 0
        assert runner.call_args.kwargs["run_dir"] == newer
        assert runner.call_args.args[1] == {"lab-012": ["bootstrap", "videoserver"]}
        runner.reset_mock()
        assert cli.main(["destroy", "-d", "lab-012"], tmp_path) == 0
        runner.assert_not_called()
    assert "destroyed_deployments" not in json.loads((older / "run.json").read_text())


def test_bare_destroy_never_cascades_into_an_older_run(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    older = runs / "run-20261216-old"
    newer = runs / "run-20261217-new"
    for directory, name, destroyed in (
        (older, "lab-011", False), (newer, "lab-012", True),
    ):
        directory.mkdir(parents=True)
        api.save_json(directory / "run.json", {
            "action": "deploy", "deployments": [name], "units": ["bootstrap"],
            "parallel_copies": 4, "tofu_parallelism": None,
            "deployed": not destroyed, "destroyed": destroyed,
            "destroyed_deployments": [name] if destroyed else [],
        })
    with patch.object(deploy, "run_deployments") as runner:
        assert cli.main(["destroy"], tmp_path) == 0
        runner.assert_not_called()
    assert not json.loads((older / "run.json").read_text())["destroyed"]


def test_latest_run_selection_ignores_build_only_runs(tmp_path: Path) -> None:
    workspace(tmp_path)
    with patch.object(deploy, "run_deployments", return_value=0), \
         patch.object(api, "write_ssh_config"):
        run = api.deploy("core", deployment="lab-012", root=tmp_path, connection=connection())
    build_run = tmp_path / "runs" / "run-20991231-build"
    build_run.mkdir()
    api.save_json(build_run / "run.json", {"action": "build", "deployments": []})
    assert api.select_deployments(root=tmp_path)[0] == run


def test_destroy_one_deployment_defaults_to_latest_run(tmp_path: Path) -> None:
    workspace(tmp_path)
    with patch.object(deploy, "run_deployments", return_value=0) as runner, \
         patch.object(api, "write_ssh_config"):
        run = api.deploy("core", copies=3, root=tmp_path, connection=connection())
        runner.reset_mock()
        assert cli.main(["destroy", "-d", "lab-002", "--yes"], tmp_path) == 0
        assert runner.call_args.args[2] == ["lab-002"]
        assert read_record(run, "lab-002")["status"] == "destroyed"
        assert read_record(run, "lab-001")["status"] == "deployed"

        assert cli.main(["destroy", run.name, "-d", "lab-001", "--yes"], tmp_path) == 0
        assert runner.call_args.args[2] == ["lab-001"]
        cli.main(["destroy", run.name, "--yes"], tmp_path)
        assert runner.call_args.args[2] == ["lab-003"]

    job = json.loads((run / "run.json").read_text())
    assert all(read_record(run, name)["status"] == "destroyed" for name in job["deployments"])



def test_destroy_one_deployment_without_prompt(tmp_path: Path) -> None:
    workspace(tmp_path)
    with patch.object(deploy, "run_deployments", return_value=0) as runner, \
         patch.object(api, "write_ssh_config"):
        api.deploy("core", copies=2, root=tmp_path, connection=connection())
        runner.reset_mock()
        with patch("builtins.input", side_effect=AssertionError("unexpected prompt")):
            assert cli.main(["destroy", "-d", "lab-002"], tmp_path) == 0
        assert runner.call_args.args[2] == ["lab-002"]


def test_destroy_whole_run_without_prompt(tmp_path: Path) -> None:
    workspace(tmp_path)
    with patch.object(deploy, "run_deployments", return_value=0) as runner, \
         patch.object(api, "write_ssh_config"):
        run = api.deploy("core", copies=2, root=tmp_path, connection=connection())
        runner.reset_mock()
        with patch("builtins.input", side_effect=AssertionError("unexpected prompt")):
            assert cli.main(["destroy", run.name], tmp_path) == 0
        assert runner.call_args.args[2] == ["lab-001", "lab-002"]


def test_destroy_latest_never_falls_back_to_another_run(tmp_path: Path) -> None:
    workspace(tmp_path)
    with patch.object(deploy, "run_deployments", return_value=0) as runner, \
         patch.object(api, "write_ssh_config"):
        api.deploy("core", root=tmp_path, connection=connection())
        runner.reset_mock()
        with pytest.raises(ValueError, match="Unknown deployment"):
            cli.main(["destroy", "-d", "lab-499", "--yes"], tmp_path)
        runner.assert_not_called()


def test_unknown_deployment_cannot_destroy_anything(tmp_path: Path) -> None:
    workspace(tmp_path)
    with patch.object(deploy, "run_deployments", return_value=0) as runner, \
         patch.object(api, "write_ssh_config"):
        run = api.deploy("core", copies=2, root=tmp_path, connection=connection())
        runner.reset_mock()
        with pytest.raises(ValueError, match="Unknown deployment"):
            api.destroy(run.name, deployment="lab-499", root=tmp_path)
        runner.assert_not_called()
    with pytest.raises(SystemExit):
        cli.main(["destroy", "videoserver", "-c", "2", "--deployment", "lab-002"], tmp_path)


def test_partial_destroy_failure_preserves_progress(tmp_path: Path) -> None:
    workspace(tmp_path)
    with patch.object(deploy, "run_deployments", return_value=0) as runner, \
         patch.object(api, "write_ssh_config"):
        run = api.deploy("core", copies=2, root=tmp_path, connection=connection())

        def fail_after_one(root, units, names, action, *, on_success, **kwargs):
            on_success("lab-001")
            return 1

        runner.side_effect = fail_after_one
        with pytest.raises(AttackBedError, match="Terragrunt destroy failed"):
            api.destroy(run.name, root=tmp_path)
        assert read_record(run, "lab-001")["status"] == "destroyed"
        runner.side_effect = None
        runner.reset_mock()
        api.destroy(run.name, root=tmp_path)
        assert runner.call_args.args[2] == ["lab-002"]


def test_resume_does_not_reapply_destroyed_deployment(tmp_path: Path) -> None:
    workspace(tmp_path)
    calls = []

    def runner(root, units, names, action, **kwargs):
        calls.append((action, list(names)))
        return 1 if len(calls) == 1 else 0

    with patch.object(deploy, "run_deployments", side_effect=runner), \
         patch.object(api, "write_ssh_config") as ssh:
        with pytest.raises(AttackBedError, match="Terragrunt apply failed"):
            api.deploy("core", copies=2, root=tmp_path, connection=connection())
        run = next((tmp_path / "runs").glob("run-*"))
        api.destroy(run.name, deployment="lab-002", root=tmp_path)
        api.resume(run.name, root=tmp_path, connection=connection())

    assert calls == [
        ("apply", ["lab-001", "lab-002"]),
        ("destroy", ["lab-002"]),
        ("apply", ["lab-001"]),
    ]
    ssh.assert_not_called()  # SSH config is now generated on demand.


def test_whole_run_state_cleanup_includes_previously_destroyed_deployment(tmp_path: Path) -> None:
    workspace(tmp_path)
    with patch.object(deploy, "run_deployments", return_value=0), \
         patch.object(api, "write_ssh_config"):
        run = api.deploy("core", copies=2, root=tmp_path, connection=connection())
        api.destroy(run.name, deployment="lab-002", root=tmp_path)
        with patch.object(api, "_check_state_credentials"), \
             patch.object(deploy, "delete_deployment_states") as cleanup:
            api.destroy(run.name, root=tmp_path, delete_states=True)

    cleanup.assert_called_once_with("lab-002", ["bootstrap"])
    assert all(read_record(run, name)["states_deleted"] for name in ("lab-001", "lab-002"))


def test_runner_uses_each_scenarios_own_unit_list(tmp_path: Path) -> None:
    workspace(tmp_path)
    mapping = {
        "lab-videoserver-001": ["bootstrap", "attacker", "videoserver"],
        "lab-lateralmovement-002": ["bootstrap", "attacker", "repository"],
    }
    launched = []
    completed = []

    def run(deployment, action):
        launched.append((deployment.name, deployment.units, action))

    with patch.object(deploy.TerragruntDeployment, "run", run):
        assert deploy.run_deployments(
            tmp_path / "terragrunt", mapping, list(mapping), "apply",
            on_success=completed.append,
        ) == 0

    assert sorted(launched) == sorted([
        ("lab-videoserver-001", ["bootstrap", "attacker", "videoserver"], "apply"),
        ("lab-lateralmovement-002", ["bootstrap", "attacker", "repository"], "apply"),
    ])
    assert sorted(completed) == sorted(mapping)


def test_single_scenario_start_index(tmp_path: Path) -> None:
    workspace(tmp_path)
    with patch.object(deploy, "run_deployments", return_value=0), \
         patch.object(api, "connect", return_value=connection()), \
         patch.object(api, "write_ssh_config"):
        assert cli.main(["deploy", "videoserver", "-I", "5", "-c", "3"], tmp_path) == 0
    manifest = next((tmp_path / "runs").glob("*/run.json"))
    assert json.loads(manifest.read_text())["deployments"] == ["lab-005", "lab-006", "lab-007"]
    with pytest.raises(ValueError, match="between 1 and 500"):
        api.deploy("videoserver", copies=3, start_index=499, root=tmp_path, connection=connection())


def test_invalid_all_scenario_arguments(tmp_path: Path) -> None:
    workspace(tmp_path)
    for argv in (
        ["deploy"],
        ["deploy", "core", "--all-scenarios"],
    ):
        with pytest.raises(SystemExit):
            cli.main(argv, tmp_path)
    with pytest.raises(ValueError, match="between 1 and 500"):
        api.deploy(
            all_scenarios=True, copies=200, root=tmp_path,
            connection=connection(),
        )


def test_provider_vlan_setting_defaults_to_tfvars(tmp_path: Path) -> None:
    workspace(tmp_path)
    with patch.object(deploy, "run_deployments", return_value=0) as runner, \
         patch.object(api, "write_ssh_config"):
        api.deploy(all_scenarios=True, root=tmp_path, connection=connection())
    assert "ATTACKBED_USE_PROVIDER_VLANS" not in runner.call_args.kwargs["env_override"]

    module = api.ROOT / "terragrunt/bootstrap/module"
    assert (module / "main.tf").read_text().count(
        "value_specs = var.use_provider_vlans ?"
    ) == 5


def test_real_config_matches_documented_scenarios() -> None:
    scenarios = api.all_scenario_units(api.ROOT)
    assert "all" not in scenarios
    assert "core" not in scenarios
    assert api.scenario_units(api.ROOT, "core") == ["bootstrap"]
    assert scenarios == {
        "videoserver": ["bootstrap", "kali_attacker", "videoserver"],
        "linuxmalware": ["bootstrap", "kali_attacker", "videoserver"],
        "lateralmovement": ["bootstrap", "kali_attacker", "repository"],
        "network": ["bootstrap", "kali_attacker", "repository"],
        "lanturtle": ["bootstrap", "lanturtle"],
        "client": ["bootstrap", "kali_attacker", "client"],
        "docker": ["bootstrap", "kali_attacker", "docker"],
    }


def test_kali_unit_uses_isolated_network_and_floating_ip() -> None:
    root = api.ROOT / "terragrunt/kali_attacker"
    unit = (root / "terragrunt.hcl").read_text()
    module = (root / "module/kali.tf").read_text()
    assert 'network_ids = dependency.bootstrap.outputs.network_ids' in unit
    assert 'name        = "${var.deployment_id}-attacker"' in module
    assert 'uuid        = var.network_ids["internet"]' in module
    assert 'resource "openstack_networking_floatingip_v2" "kali_attacker"' in module
    assert 'port_id     = data.openstack_networking_port_v2.kali_attacker.id' in module


def test_short_options_and_top_level_help(tmp_path: Path, capsys) -> None:
    parser = cli.make_parser()
    deploy_options = parser.parse_args([
        "deploy", "-a", "-v", "-p", "7", "-t", "2",
        "-c", "2", "-I", "101", "-n", "test", "--debug",
    ])
    assert deploy_options.all_scenarios
    assert deploy_options.no_provider_vlans
    assert deploy_options.parallel_copies == 7
    assert deploy_options.tofu_parallelism == 2
    assert deploy_options.copies == 2
    assert deploy_options.start_index == 101
    assert deploy_options.prefix == "test"
    assert deploy_options.debug

    destroy_options = parser.parse_args([
        "destroy", "videoserver", "-s", "-p", "3", "-t", "4", "-c", "2",
    ])
    assert destroy_options.delete_states
    assert destroy_options.parallel_copies == 3
    assert destroy_options.tofu_parallelism == 4
    assert destroy_options.copies == 2
    assert parser.parse_args(["deploy", "core", "-b"]).build
    assert parser.parse_args(["deploy", "core", "-i", "images.json"]).images == Path("images.json")

    with pytest.raises(SystemExit) as help_exit:
        cli.main(["--help"], tmp_path)
    assert help_exit.value.code == 0
    help_text = capsys.readouterr().out
    for expected in (
        "-a, --all-scenarios", "-v, --no-provider-vlans",
        "-s, --delete-states", "-p, --parallel-copies",
        "-t, --tofu-parallelism", "-c, --copies", "-n, --prefix",
        "-I, --start-index", "-b, --build", "-i, --images",
        "--debug", "-d, --deployment", "deploy core",
    ):
        assert expected in help_text


def test_short_switches_forward_correctly(tmp_path: Path) -> None:
    with patch.object(api, "deploy") as deploy_api, patch.object(api, "destroy") as destroy_api:
        cli.main(["deploy", "-a", "-v", "-p", "6", "-t", "3"], tmp_path)
        assert deploy_api.call_args.kwargs["all_scenarios"] is True
        assert deploy_api.call_args.kwargs["use_provider_vlans"] is False
        assert deploy_api.call_args.kwargs["parallel_copies"] == 6
        assert deploy_api.call_args.kwargs["tofu_parallelism"] == 3

        cli.main(["destroy", "videoserver", "-c", "1", "-s", "-p", "2", "-t", "4", "--yes"], tmp_path)
        assert destroy_api.call_args.kwargs["delete_states"] is True
        assert destroy_api.call_args.kwargs["parallel_copies"] == 2
        assert destroy_api.call_args.kwargs["tofu_parallelism"] == 4

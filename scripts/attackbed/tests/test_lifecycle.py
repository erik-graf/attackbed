"""Per-deployment and whole-run OpenStack lifecycle checks."""

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from attackbed import api, cli
from attackbed.errors import AttackBedError


def saved_run(root: Path, *, destroyed: list[str] | None = None) -> Path:
    directory = root / "runs" / "run-20261216-example"
    directory.mkdir(parents=True)
    api.save_json(directory / "run.json", {
        "action": "deploy",
        "deployments": ["lab-001", "lab-012"],
        "destroyed_deployments": destroyed or [],
        "deployed": True,
        "complete": True,
    })
    return directory


def cloud(*statuses: tuple[str, str]) -> SimpleNamespace:
    servers = [
        SimpleNamespace(id=str(index), name=name, status=status)
        for index, (name, status) in enumerate(statuses)
    ]
    compute = SimpleNamespace(
        servers=lambda: servers,
        shelve_server=Mock(),
        unshelve_server=Mock(),
        get_server=Mock(return_value=SimpleNamespace(status="SHELVED")),
        wait_for_server=Mock(),
    )
    return SimpleNamespace(compute=compute)


def test_shelve_targets_only_one_deployment(tmp_path: Path) -> None:
    run = saved_run(tmp_path)
    conn = cloud(("lab-001-mgmt", "ACTIVE"), ("lab-012-mgmt", "ACTIVE"),
                 ("lab-012-attacker", "ACTIVE"))
    assert api.shelve(deployment="lab-012", root=tmp_path, connection=conn) == run
    assert {call.args[0] for call in conn.compute.shelve_server.call_args_list} == {"1", "2"}
    assert conn.compute.get_server.call_count == 2
    assert json.loads((run / "run.json").read_text())["destroyed_deployments"] == []


def test_shelve_and_unshelve_find_older_run_by_lab_id(tmp_path: Path) -> None:
    older = saved_run(tmp_path)
    newer = tmp_path / "runs" / "run-20261217-new"
    newer.mkdir()
    api.save_json(newer / "run.json", {
        "action": "deploy", "deployments": ["lab-013"],
        "deployed": True, "complete": True,
    })
    shelve_conn = cloud(("lab-012-mgmt", "ACTIVE"), ("lab-013-mgmt", "ACTIVE"))
    assert api.shelve(deployment="lab-012", root=tmp_path, connection=shelve_conn) == older
    shelve_conn.compute.shelve_server.assert_called_once_with("0")

    unshelve_conn = cloud(("lab-012-mgmt", "SHELVED"), ("lab-013-mgmt", "SHELVED"))
    assert api.unshelve(deployment="lab-012", root=tmp_path, connection=unshelve_conn) == older
    unshelve_conn.compute.unshelve_server.assert_called_once_with("0")


def test_unshelve_run_skips_active_and_destroyed_deployments(tmp_path: Path) -> None:
    saved_run(tmp_path, destroyed=["lab-001"])
    conn = cloud(("lab-001-mgmt", "SHELVED"), ("lab-012-mgmt", "SHELVED_OFFLOADED"),
                 ("lab-012-attacker", "ACTIVE"))
    api.unshelve(root=tmp_path, connection=conn)
    conn.compute.unshelve_server.assert_called_once_with("1")
    assert conn.compute.wait_for_server.call_count == 1
    assert conn.compute.wait_for_server.call_args.kwargs["status"] == "ACTIVE"


@pytest.mark.parametrize(("action", "state"), [("shelve", "ACTIVE"), ("unshelve", "SHELVED")])
def test_power_action_defaults_to_latest_run_for_deployment(
    action: str, state: str, tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    older = saved_run(tmp_path)
    matching = older.with_name("run-20261217-matching")
    matching.mkdir()
    api.save_json(matching / "run.json", json.loads((older / "run.json").read_text()))
    newer = older.with_name("run-20261218-other")
    newer.mkdir()
    api.save_json(newer / "run.json", {"action": "deploy", "deployments": ["lab-013"]})
    conn = cloud(("lab-012-attacker", state))

    with patch.object(api, "connect", return_value=conn):
        assert cli.main([action, "-d", "lab-012"], tmp_path) == 0
        assert matching.name in capsys.readouterr().out
        getattr(conn.compute, f"{action}_server").assert_called_once_with("0")
        with pytest.raises(ValueError, match="Unknown deployment"):
            cli.main([action, newer.name, "-d", "lab-012"], tmp_path)


def test_invalid_server_state_aborts_before_any_action(tmp_path: Path) -> None:
    saved_run(tmp_path)
    conn = cloud(("lab-001-mgmt", "ACTIVE"), ("lab-012-attacker", "ERROR"))
    with pytest.raises(ValueError, match="ERROR"):
        api.shelve(root=tmp_path, connection=conn)
    conn.compute.shelve_server.assert_not_called()


def test_missing_or_destroyed_lab_cannot_be_operated(tmp_path: Path) -> None:
    saved_run(tmp_path, destroyed=["lab-001"])
    conn = cloud(("lab-012-mgmt", "ACTIVE"))
    with pytest.raises(ValueError, match="Unknown deployment"):
        api.shelve(deployment="lab-999", root=tmp_path, connection=conn)
    with pytest.raises(ValueError, match="destroyed deployment"):
        api.unshelve(deployment="lab-001", root=tmp_path, connection=conn)
    with pytest.raises(ValueError, match="No OpenStack servers"):
        api.shelve(deployment="lab-012", root=tmp_path, connection=cloud())
    conn.compute.shelve_server.assert_not_called()


def test_run_lock_blocks_concurrent_operations(tmp_path: Path) -> None:
    directory = saved_run(tmp_path)
    with api._run_lock(directory):
        with pytest.raises(AttackBedError, match="already"):
            api.shelve(deployment="lab-012", root=tmp_path, connection=cloud())


@pytest.mark.parametrize(
    ("action", "status"),
    [("shelve", "ACTIVE"), ("unshelve", "SHELVED")],
)
def test_no_lock_allows_individual_operations_during_run_lock(
    tmp_path: Path, action: str, status: str,
) -> None:
    directory = saved_run(tmp_path)
    conn = cloud(("lab-012-mgmt", status))
    with api._run_lock(directory):
        assert getattr(api, action)(
            deployment="lab-012", root=tmp_path, connection=conn, no_lock=True,
        ) == directory
    getattr(conn.compute, f"{action}_server").assert_called_once_with("0")


def test_no_lock_requires_deployment(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="requires --deployment"):
        api.shelve(no_lock=True, root=tmp_path)
    with pytest.raises(SystemExit):
        cli.main(["unshelve", "-L"], tmp_path)


def test_cli_no_lock_short_and_long_flags(tmp_path: Path) -> None:
    for action, flag in (("shelve", "-L"), ("unshelve", "--no-lock")):
        with patch.object(api, action) as operator:
            assert cli.main([action, "-d", "lab-012", flag], tmp_path) == 0
            assert operator.call_args.kwargs["deployment"] == "lab-012"
            assert operator.call_args.kwargs["no_lock"] is True


def test_exact_deployment_id_can_be_reused_without_scanning_runs(tmp_path: Path) -> None:
    (tmp_path / "config").mkdir()
    (tmp_path / "config/config.yaml").write_text("scenarios:\n  core: [bootstrap]\nimage_recipes: {}\n")
    (tmp_path / "terragrunt/bootstrap/module").mkdir(parents=True)
    (tmp_path / "terragrunt/bootstrap/terragrunt.hcl").touch()
    conn = SimpleNamespace(image=SimpleNamespace(images=lambda: []))
    with patch.object(api.terragrunt, "run_deployments", return_value=0), \
         patch.object(api, "write_ssh_config"), \
         patch.object(api, "uuid4", side_effect=[
             SimpleNamespace(hex="000001"), SimpleNamespace(hex="000002"),
         ]):
        first = api.deploy("core", deployment="lab-012", root=tmp_path, connection=conn)
        second = api.deploy("core", deployment="lab-012", root=tmp_path, connection=conn)
        assert first != second
        assert api.select_deployments(deployment="lab-012", root=tmp_path)[0] == second
        assert not json.loads((first / "run.json").read_text()).get("destroyed")
        with pytest.raises(ValueError, match="one scenario and one copy"):
            api.deploy("core", deployment="lab-013", copies=2, root=tmp_path, connection=conn)


def test_cli_deploy_short_flag_and_long_debug(tmp_path: Path) -> None:
    with patch.object(api, "deploy") as deploy:
        assert cli.main(["deploy", "core", "-d", "lab-012", "--debug"], tmp_path) == 0
    assert deploy.call_args.kwargs["deployment"] == "lab-012"
    assert deploy.call_args.kwargs["debug"] is True
    args = cli.make_parser().parse_args(["shelve", "-d", "lab-012", "--debug"])
    assert args.deployment == "lab-012"
    assert args.debug


@pytest.mark.parametrize("action", ["deploy", "shelve", "unshelve"])
def test_cli_outputs_kali_floating_ips(
    action: str, tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    run = saved_run(tmp_path)
    job = json.loads((run / "run.json").read_text())
    job["units"] = ["bootstrap", "kali_attacker"]
    api.save_json(run / "run.json", job)
    ips = [
        SimpleNamespace(
            description="lab-012-attacker", floating_ip_address="203.0.113.12", port_id="port-12",
        ),
        SimpleNamespace(description="lab-001-attacker", floating_ip_address="203.0.113.1", port_id="port-1"),
        SimpleNamespace(description="lab-012-mgmt", floating_ip_address="203.0.113.2", port_id="port-2"),
        SimpleNamespace(description="lab-012-attacker", floating_ip_address="203.0.113.3", port_id=None),
    ]
    conn = SimpleNamespace(network=SimpleNamespace(ips=lambda: ips))
    args = [action, *(["videoserver"] if action == "deploy" else []), "-d", "lab-012"]
    expected = "lab-012-attacker\t203.0.113.12\n"
    output_file = tmp_path / "kali-ips.tsv"
    output_file.write_text("stale output\n", encoding="utf-8")
    with (
        patch.object(api, action, return_value=run),
        patch.object(api, "connect", return_value=conn) as connect,
    ):
        assert cli.main(args, tmp_path) == 0
        connect.assert_not_called()
        assert cli.main([*args, "--print-kali-ips"], tmp_path) == 0
        assert capsys.readouterr().out == expected
        assert cli.main([*args, "--kali-ips-file", str(output_file)], tmp_path) == 0
    assert capsys.readouterr().out == ""
    assert output_file.read_text(encoding="utf-8") == expected


def test_kali_floating_ips_only_queries_live_kali_deployments(tmp_path: Path) -> None:
    run = saved_run(tmp_path, destroyed=["lab-012"])
    job = json.loads((run / "run.json").read_text())
    job["units"] = ["bootstrap", "kali_attacker"]
    job["scenario_deployments"] = {"lab-001": ["bootstrap"], "lab-012": ["bootstrap", "kali_attacker"]}
    api.save_json(run / "run.json", job)
    with patch.object(api, "connect") as connect:
        assert api.kali_floating_ips(run.name, root=tmp_path) == {}
    connect.assert_not_called()

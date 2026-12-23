"""Respect Terragrunt tfvars before automatic Glance image discovery."""

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from attackbed import api, deploy
from attackbed.images import configured_images


def workspace(root: Path) -> None:
    config = root / "config"
    config.mkdir()
    (config / "config.yaml").write_text(
        "scenarios:\n  core: [bootstrap]\n"
        "image_recipes:\n  inetfw_image: firewall\n  corpdns_image: corpdns\n"
    )
    module = root / "terragrunt" / "bootstrap" / "module"
    module.mkdir(parents=True)
    (module.parent / "terragrunt.hcl").touch()
    (module / "variables.tf").write_text(
        'variable "inetfw_image" {}\nvariable "corpdns_image" {}\n'
    )
    for recipe in ("firewall", "corpdns"):
        path = root / "packer" / recipe
        path.mkdir(parents=True)
        (path / "default.json.example").write_text('{"image_name": "atb-' + recipe + '"}')


def test_configured_images_ignore_comments_and_accept_both_tfvars(tmp_path: Path) -> None:
    workspace(tmp_path)
    (tmp_path / "terragrunt/defaults.tfvars").write_text(
        '# unused_image = "comment"\n'
        '  inetfw_image = "Custom firewall" # line comment\n'
        '// fake_image = "Another comment"\n'
    )
    (tmp_path / "terragrunt/terraform.tfvars").write_text(
        'corpdns_image = "Ubuntu 24.04"\n'
    )
    assert configured_images(tmp_path) == {"inetfw_image", "corpdns_image"}


def test_default_and_override_images_bypass_glance_lookup(
    tmp_path: Path, capsys,
) -> None:
    workspace(tmp_path)
    (tmp_path / "terragrunt/defaults.tfvars").write_text(
        'inetfw_image = "Not in this test region"\n'
        'corpdns_image = "Not in this test region"\n'
    )
    (tmp_path / "terragrunt/terraform.tfvars").write_text(
        'inetfw_image = "Ubuntu 24.04"\n'
    )
    # No image API on this connection: even listing Glance images would fail.
    connection = SimpleNamespace()
    with patch.object(deploy, "run_deployments", return_value=0) as runner:
        run = api.deploy("core", root=tmp_path, connection=connection)

    assert json.loads((run / "images.json").read_text()) == {}
    assert runner.call_args.kwargs["env_override"]["ATTACKBED_IMAGES_FILE"] == str(
        (run / "images.json").resolve()
    )
    assert (run / "images.tfvars").is_file()
    assert "Glance" not in capsys.readouterr().err


def test_only_missing_tfvars_images_are_auto_discovered(
    tmp_path: Path, capsys,
) -> None:
    workspace(tmp_path)
    (tmp_path / "terragrunt/defaults.tfvars").write_text(
        'inetfw_image = "Ubuntu 24.04"\n'
    )
    available = SimpleNamespace(
        id="dns-id", name="atb-corpdns-2026", status="active", created_at="2026-01-01",
    )
    image = SimpleNamespace(images=lambda: [available], get_image=lambda _: available)
    with patch.object(deploy, "run_deployments", return_value=0):
        run = api.deploy("core", root=tmp_path, connection=SimpleNamespace(image=image))

    assert json.loads((run / "images.json").read_text()) == {
        "corpdns_image": {"id": "dns-id", "name": "atb-corpdns-2026"}
    }
    assert 'corpdns_image = "atb-corpdns-2026"' in (run / "images.tfvars").read_text()
    assert "inetfw_image" not in (run / "images.tfvars").read_text()
    warning = capsys.readouterr().err
    assert "Warning:" in warning and "corpdns_image" in warning and "Glance" in warning
    assert "inetfw_image" not in warning


def test_warning_is_emitted_even_if_glance_lookup_fails(
    tmp_path: Path, capsys,
) -> None:
    import pytest

    workspace(tmp_path)
    (tmp_path / "terragrunt/defaults.tfvars").write_text(
        'inetfw_image = "Ubuntu 24.04"\n'
    )
    connection = SimpleNamespace(image=SimpleNamespace(images=lambda: []))
    with pytest.raises(ValueError, match="No active image found"):
        api.deploy("core", root=tmp_path, connection=connection)
    warning = capsys.readouterr().err
    assert "Warning:" in warning and "corpdns_image" in warning and "Glance" in warning


def test_explicit_build_overrides_tfvars_image_assignments(tmp_path: Path, capsys) -> None:
    workspace(tmp_path)
    (tmp_path / "terragrunt/defaults.tfvars").write_text(
        'inetfw_image = "Ubuntu 24.04"\ncorpdns_image = "Ubuntu 24.04"\n'
    )

    def build(conn, root, recipe, log, debug=False):
        return {"id": recipe + "-id", "name": "built-" + recipe}

    with (
        patch.object(api, "build_image", side_effect=build),
        patch.object(deploy, "run_deployments", return_value=0),
    ):
        run = api.deploy("core", build_images=True, root=tmp_path, connection=SimpleNamespace())

    assert json.loads((run / "images.json").read_text()) == {
        "inetfw_image": {"id": "firewall-id", "name": "built-firewall"},
        "corpdns_image": {"id": "corpdns-id", "name": "built-corpdns"},
    }
    assert "Glance" not in capsys.readouterr().err


def test_explicit_images_file_overrides_tfvars_image_assignments(tmp_path: Path, capsys) -> None:
    workspace(tmp_path)
    (tmp_path / "terragrunt/defaults.tfvars").write_text(
        'inetfw_image = "Ubuntu 24.04"\ncorpdns_image = "Ubuntu 24.04"\n'
    )
    source = tmp_path / "selected.json"
    source.write_text(json.dumps({
        "inetfw_image": {"id": "fw-id", "name": "saved-firewall"},
        "corpdns_image": {"id": "dns-id", "name": "saved-corpdns"},
    }))
    servers = {
        "fw-id": SimpleNamespace(id="fw-id", name="saved-firewall", status="active"),
        "dns-id": SimpleNamespace(id="dns-id", name="saved-corpdns", status="active"),
    }
    connection = SimpleNamespace(image=SimpleNamespace(get_image=servers.get))
    with patch.object(deploy, "run_deployments", return_value=0):
        run = api.deploy("core", images=source, root=tmp_path, connection=connection)
    assert json.loads((run / "images.json").read_text()) == {
        role: {"id": value["id"], "name": value["name"]}
        for role, value in json.loads(source.read_text()).items()
    }
    assert "Glance" not in capsys.readouterr().err

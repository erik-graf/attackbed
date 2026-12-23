# AttackBed CLI

Run from the repository root with `uv run attackbed`. The CLI is its own Python subproject in `scripts/attackbed/` (package: `scripts/attackbed/src/attackbed/`). `uv` resolves it through the root workspace. Requires OpenStack and GitLab state credentials, Packer, Ansible, Terragrunt, and OpenTofu.

## Commands

```sh
uv run attackbed --help                         # Actions and all command options
uv run attackbed build all                       # Build all required Packer images
uv run attackbed deploy core                     # Bootstrap only
uv run attackbed deploy videoserver -c 2         # Two independent copies of Scenario 1
uv run attackbed deploy videoserver -d lab-012   # One lab with exact deployment ID
uv run attackbed deploy videoserver -d 13:21     # Inclusive range; 13,21 also works
uv run attackbed deploy videoserver -b           # Build images before deploying
uv run attackbed deploy videoserver -i runs/RUN_ID/images.json
uv run attackbed deploy -a -v -p 7               # All seven attack scenarios in parallel; standard Neutron networks
uv run attackbed deploy -a -c 2 -I 101           # Two copies of every attack scenario, starting at suffix 101
uv run attackbed resume                          # Resume latest run
uv run attackbed resume RUN_ID
uv run attackbed shelve -d lab-012             # Find and shelve lab-012 in its saved run
uv run attackbed unshelve -d lab-012           # Find and unshelve lab-012 in its saved run
uv run attackbed unshelve -d 3,17 -p 5        # Unshelve lab-003 through lab-017, five at a time
uv run attackbed destroy -d 13:21             # Destroy an inclusive range
uv run attackbed unshelve -d lab-013 -L        # Bypass run lock for this lab only
uv run attackbed unshelve -d lab-012 --kali-ips-file kali-ips.tsv
uv run attackbed shelve RUN_ID                # Shelve all VMs in a saved run
uv run attackbed unshelve RUN_ID              # Unshelve all VMs in a saved run
uv run attackbed destroy -d lab-002           # Find and destroy only lab-002
uv run attackbed destroy RUN_ID -d lab-002    # Select an explicit run
uv run attackbed destroy RUN_ID              # Entire run; no confirmation prompt
uv run attackbed destroy videoserver -c 2     # Legacy scenario/copies destroy
uv run attackbed destroy RUN_ID -s               # Destroy and delete empty Terraform states
uv run attackbed ssh-config -d 13:21 -o ssh_config # Generate SSH config on demand
```

Top-level `attackbed --help` lists options for all commands; `attackbed ACTION --help` shows detailed usage for one command.

- `-a, --all-scenarios` (deploy only): deploy each of the seven documented attack scenarios as an isolated lab. Excludes `core` and `all`.
- `-v, --no-provider-vlans` (deploy only): omit provider vRack VLAN type/segmentation IDs and create ordinary Neutron tenant networks.
- `-p N, --parallel-copies N`: concurrent labs or scenarios (default: 4).
- `-t N, --tofu-parallelism N`: OpenTofu parallelism per unit (otherwise uses the Terragrunt setting).
- `-c N, --copies N`: copies of one scenario, or copies **per scenario** with `-a` (default: 1).
- `-n NAME, --prefix NAME`: deployment name prefix (default: `lab`).
- `-I N, --start-index N`: starting numeric suffix for `-a`; use unused numbers (default: 1, max: 500).
- `-b, --build` / `-i FILE, --images FILE`: build images first or use a saved image selection (mutually exclusive).
- `-d, --deployment SELECTION` (deploy, destroy, shelve, unshelve, ssh-config): one lab (`lab-013` or `13`) or an inclusive range (`3:17`, `3,17`, `lab-003:lab-017`, `lab-003,lab-017`). Numeric shorthand uses the `lab-` prefix. Ranges cannot be combined with `-c`, `-a`, `-n`, or `-I` on deploy.
- `-d, --deployment ID` (deploy, destroy, shelve, unshelve): target exactly one lab, e.g. `lab-012`. For deploy it creates one new run with that ID; it cannot be combined with multiple copies or all scenarios.
- `--print-kali-ips` (deploy, shelve, unshelve) prints each selected Kali VM name and its public floating IP, separated by a tab, after the action completes. It also prints the IP for a VM that was already in the requested power state.
- `--kali-ips-file FILE` (deploy, shelve, unshelve) writes those tab-separated rows to a file after the action completes. It replaces the contents of an existing file and cannot be combined with `--print-kali-ips`.
- `--debug` (long form only): stream diagnostic output and tracebacks.
- `-y, --yes` (destroy only): accepted for backward compatibility; no longer needed.
- Deploy and destroy run without confirmation. Destroy prints all affected deployment IDs before acting. With `-d`, the CLI uses the **newest saved run containing that deployment**, even if older runs also mention it. Without `-d`, `latest` selects the newest saved deployment run. Destroyed runs remain selectable for idempotent retries, preventing accidental fallback to an older run. `destroy SCENARIO -c N` is the legacy scenario/copies mode and does **not** update saved run metadata. A bare prefix such as `destroy lab` is not a run ID.
- Each deployment has its own `deployments/LAB_ID/state.json` with `pending`, `deployed`, or `destroyed` status. Successful labs are recorded independently, even if another lab fails. `resume` retries only incomplete applies; `destroy` retries only incomplete destroys. Reusing an active deployment ID for a different scenario is unsupported and the user's responsibility.
- `shelve` and `unshelve` operate on each selected deployment independently, skipping VMs already in the requested state. Different labs can run concurrently via `-p N`. They retain Terraform state, networks, and floating IPs.
- Operation locks are per deployment ID in `runs/.locks/`. They release automatically when the process exits, allow different labs to run concurrently, and reject conflicting operations on one lab. The old `-L` bypass flag is removed.
- `ssh-config` derives SSH aliases from currently deployed labs and live OpenStack addresses. It prints to stdout or writes a specified `-o FILE`; no shared `ssh_config` is rewritten during deployment.
- `-s, --delete-states` (destroy only): clean up empty GitLab Terraform states after successful destroy. Without it, states are retained. You can add the flag to an already-destroyed run to clean up later.
- Resume continues the original action; resuming a `build` never deploys.

## Configuration

`config/config.yaml` holds two sections: `scenarios` selects Terragrunt units, and `image_recipes` maps Terraform image variables to Packer directories. The CLI builds each required recipe once, or, by default, uses image names configured in `terragrunt/terraform.tfvars` and `terragrunt/defaults.tfvars` before falling back to the latest active Glance image matching the Packer recipe `image_name` prefix. `terraform.tfvars` overrides `defaults.tfvars`; the CLI only searches Glance for image variables missing from both files. Explicit `--build` and `--images` select images independently of tfvars and override their image values. Image variables without a Packer recipe always use Terragrunt settings.

On the project/honeypot branch, attack scenarios use the `kali_attacker` unit instead of `attacker`. Each Kali VM gets a floating IP and boots from the existing `KaliAttacker` Glance image with the `tu_honeypot` keypair. Its cloud-init creates the `ansible` user. The CLI is unchanged: its generated SSH configuration still assumes `ubuntu` and a management-host jump for the attacker, so connect to Kali directly as `ansible` using the assigned floating IP until the Ansible configuration workflow is finalized. Kali Ansible roles are not run by the deployment CLI.

Set shared Packer options in ignored `packer/defaults.json` (copy `defaults.json.example`). Merge order: `packer/RECIPE/default.json.example` → `packer/defaults.json` → optional ignored `packer/RECIPE/default.json`. The recipe override wins; common settings include build network, floating IP pool, and build flavor. Direct Packer invocations do not use this merge.

Deployment settings live in `terragrunt/defaults.tfvars` and optional ignored `terragrunt/terraform.tfvars`.

When both images are required, the OpenSearch Packer build runs before Logstash: it fetches the CA certificate to `packer/logstash/playbook/files/ca.pem`, which Logstash needs during its build. A standalone Logstash Packer build still requires that file to exist.

The `all` scenario includes all nine Terragrunt units, primarily for `attackbed build all`. It may not deploy as one lab because some units create overlapping infrastructure. The `core` scenario deploys only bootstrap; use `attackbed deploy core` for that. `deploy --all-scenarios` deploys the **seven documented attack scenarios** (Videoserver, Linux Malware, Lateral Movement, Network, LAN Turtle, Client, Docker), excluding both `all` and `core`. The units for each scenario are defined in `config/config.yaml`; each scenario receives a separate deployment ID (for example, `lab-videoserver-001`, `lab-linuxmalware-002`) and its own Neutron networks, router, and Terraform states. Images are selected once and reused by all scenarios. Deploying the infrastructure does not run the attack Ansible playbooks.

For provider vRack networks, `use_provider_vlans = true` in `terragrunt/defaults.tfvars` preserves the existing behavior. Use `--no-provider-vlans` on a deploy to override it for that run, or set `use_provider_vlans = false` in `terragrunt/terraform.tfvars`. This omits both `provider:network_type` and `provider:segmentation_id` from all five bootstrap networks. Saved runs remember the CLI switch for resume and destroy; changing this setting on existing infrastructure could require replacing networks.

## Runs and networking

Each invocation saves a mostly immutable `runs/RUN_ID/run.json` manifest, image selections in `images.json`, and image-name assignments in `images.tfvars`. The latter is a run artifact; Terragrunt consumes `images.json`. Deployment statuses and unit lists live in `deployments/LAB_ID/state.json`. Logs are separate at `deployments/LAB_ID/logs/{apply,destroy,plan}.log`; retries append. Packer output remains under `logs/packer/`. Failed operations exit nonzero while other selected deployments can finish. Existing runs using the old `run.json` status format are automatically given per-deployment records on first access, without modifying their historical manifest. An SSH config is generated only when requested. Each host uses its OpenStack keypair as `IdentityFile ~/.ssh/KEY_NAME`. Build-only runs create no OpenStack VMs. A saved image selection can be reused via `--images`.

Bootstrap creates five vRack networks per deployment with VLANs `1000 + (N - 1) * 5` through `+4`, where `N` is the deployment ID's three-digit suffix (`001`–`500`). **Prefixes do not isolate VLANs:** `lab-001` and `test-001` collide. Do not reuse suffixes within the same vRack. Use the same scenario when destroying, including after partial failures.

All deployments, whether created through `-c`, `-d`, or `-a`, now record progress independently. `resume RUN_ID` retries only incomplete applies; `destroy RUN_ID` uses each lab's saved unit list. Use `--start-index` and a different prefix or nonoverlapping suffix range for subsequent batches; the CLI does not automatically discover existing VLAN allocations or Terraform states.

GitLab Terraform states remain after normal destroy. With `--delete-states`, the orchestrator deletes only empty states following successful destruction, refusing to delete states that still track managed resources. Glance images and logs remain.

The router gateway helper in `terragrunt/bootstrap/scripts/router_gateway.py` uses openstacksdk. Terraform runs it through `uv run --package attackbed-cli`, so uv must be on PATH for standalone Terragrunt runs.

## Python API

The `attackbed-cli` package exposes functions without argument parsing:

```python
from attackbed import api

images_run = api.build("all")                # returns a run directory
lab_run = api.deploy("demo", copies=2)
api.resume(lab_run.name)                     # resume after a failure
api.destroy(lab_run.name, delete_states=True)
api.plan("demo", copies=1)                   # programmatic Terragrunt plan
```

Functions raise exceptions on operational failure and accept `root=Path(...)` for a
different repository checkout. `build()`, `deploy()` and `resume()` accept an optional
OpenStack SDK `connection=` for reuse and testability. `cli.py` contains the only
command-line `main()`; the runner in `deploy.py` provides `run_deployments(...)`.

Tests: `uv run --package attackbed-cli pytest scripts/attackbed/tests tests/test_router_gateway.py`
from the repository root.


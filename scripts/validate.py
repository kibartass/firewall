#!/usr/bin/env python3
"""Static validation for the CyberRangeCZ sandbox/training repository."""
from __future__ import annotations

import json
import pathlib
import re
import sys

try:
    import yaml
except ImportError:
    print("Missing dependency: PyYAML. Install with: python3 -m pip install PyYAML", file=sys.stderr)
    raise SystemExit(2)

ROOT = pathlib.Path(__file__).resolve().parents[1]
FLAGS = {"flag_iptables", "flag_lkm", "flag_telnet", "flag_web", "flag_pcap", "flag_reverse"}
USER_ACCESS_HOSTS = ("client", "server")


def load_yaml(path: pathlib.Path):
    with path.open(encoding="utf-8") as stream:
        return yaml.safe_load(stream)


def role_names(play: dict) -> list[str]:
    return [r.get("role") if isinstance(r, dict) else r for r in play.get("roles", [])]


def main() -> int:
    errors: list[str] = []
    topology = load_yaml(ROOT / "topology.yml")
    apg = load_yaml(ROOT / "variables.yml")
    playbook = load_yaml(ROOT / "provisioning/playbook.yml")
    gv = load_yaml(ROOT / "provisioning/group_vars/all.yml")
    with (ROOT / "training.json").open(encoding="utf-8") as stream:
        training = json.load(stream)

    # ---- topology -------------------------------------------------------
    if topology.get("name") != "firewall-exploration":
        errors.append("topology.yml: unexpected topology name")
    hosts = {x["name"] for x in topology.get("hosts", [])}
    routers = {x["name"] for x in topology.get("routers", [])}
    if hosts != {"client", "server", "target"}:
        errors.append(f"topology.yml: expected client/server/target hosts, got {sorted(hosts)}")
    if routers != {"router"}:
        errors.append(f"topology.yml: expected router node, got {sorted(routers)}")
    networks = {x["name"]: x for x in topology.get("networks", [])}
    for name in ("server-switch", "client-switch"):
        if networks.get(name, {}).get("accessible_by_user") is not True:
            errors.append(f"topology.yml: {name} must be user-accessible")
    if networks.get("target-switch", {}).get("accessible_by_user") is not False:
        errors.append("topology.yml: target-switch must not be user-accessible")
    maps = {m["host"]: m["ip"] for m in topology.get("net_mappings", [])}
    for host, var in (("client", "lab_client_ip"), ("server", "lab_server_ip"), ("target", "lab_target_ip")):
        if maps.get(host) != gv.get(var):
            errors.append(f"group_vars: {var} ({gv.get(var)}) must equal {host}'s topology.yml address ({maps.get(host)})")
    router_ips = {m["network"]: m["ip"] for m in topology.get("router_mappings", [])}
    for network, var in (("client-switch", "lab_client_gateway"), ("server-switch", "lab_server_gateway"), ("target-switch", "lab_target_gateway")):
        if router_ips.get(network) != gv.get(var):
            errors.append(f"group_vars: {var} ({gv.get(var)}) must equal the router address on {network} ({router_ips.get(network)})")
    for network, var in (("client-switch", "lab_client_cidr"), ("server-switch", "lab_server_cidr"), ("target-switch", "lab_target_cidr")):
        if networks.get(network, {}).get("cidr") != gv.get(var):
            errors.append(f"group_vars: {var} must equal the cidr of {network}")

    # ---- APG variables ----------------------------------------------------
    if set(apg) != FLAGS:
        errors.append(f"variables.yml: expected {sorted(FLAGS)}, got {sorted(apg)}")
    for name, value in apg.items():
        if value.get("type") != "password" or value.get("length") != 6:
            errors.append(f"variables.yml: {name} must be a six-character password variable")

    # ---- training -------------------------------------------------------
    if not training.get("variant_sandboxes"):
        errors.append("training.json: variant_sandboxes must be true")
    used = set()
    orders = [level.get("order") for level in training.get("levels", [])]
    if orders != list(range(len(orders))):
        errors.append(f"training.json: level orders must be 0..n-1, got {orders}")
    for level in training.get("levels", []):
        if level.get("level_type") == "TRAINING_LEVEL":
            variable = level.get("answer_variable_name")
            if not level.get("variant_answers"):
                errors.append(f"training level {level.get('title')}: variant_answers must be true")
            if variable:
                used.add(variable)
                if variable not in apg:
                    errors.append(f"training.json: missing APG variable {variable!r}")
            if level.get("max_score", 0) <= sum(h["hint_penalty"] for h in level.get("hints", [])) - 1:
                errors.append(f"training level {level.get('title')}: hint penalties exceed the score")
    if used != FLAGS:
        errors.append(f"training.json: expected APG references {sorted(FLAGS)}, got {sorted(used)}")
    total = sum(l.get("max_score", 0) for l in training["levels"]) + sum(
        q["points"] for l in training["levels"] for q in l.get("questions", [])
    )
    if total != 100:
        errors.append(f"training.json: total score is {total}, expected 100")
    if training.get("estimated_duration") != sum(l["estimated_duration"] for l in training["levels"]):
        errors.append("training.json: estimated_duration does not equal the sum of the levels")
    for level in training["levels"]:
        for question in level.get("questions", []):
            if sum(1 for c in question["choices"] if c["correct"]) != 1:
                errors.append(f"training.json: question {question['text']!r} needs exactly one correct choice")
    joined = json.dumps(training, ensure_ascii=False)
    if re.search(r"FLAG\{[A-Za-z0-9]{6}\}", joined):
        errors.append("training.json appears to contain literal flags")

    # ---- required files -------------------------------------------------
    required_files = [
        "provisioning/roles/lab_services/files/lab_services.py",
        "provisioning/roles/lab_services/tasks/main.yml",
        "provisioning/roles/lab_services/templates/lab-services.service.j2",
        "provisioning/roles/lab_services/templates/profile-client.json.j2",
        "provisioning/roles/lab_services/templates/profile-server.json.j2",
        "provisioning/roles/lab_services/templates/profile-target.json.j2",
        "provisioning/roles/server/files/lab_probe.py",
        "provisioning/roles/server/templates/probe-config.json.j2",
        "provisioning/roles/server/templates/lab-probe.service.j2",
        "provisioning/roles/router/templates/lab-perimeter-firewall.sh.j2",
        "provisioning/roles/router/templates/lab-perimeter-firewall.service.j2",
        "provisioning/roles/client/templates/lab-check-task1.sh.j2",
        "provisioning/roles/client/templates/lab-check-task2.sh.j2",
        "provisioning/roles/client/files/lkm/hello/hello.c",
        "provisioning/roles/client/files/lkm/hello/Makefile",
        "provisioning/roles/client/files/lkm/labfw/labfw_skeleton.c",
        "provisioning/roles/client/files/lkm/labfw/Makefile",
        "docs/solutions/labfw.c",
        "scripts/test_services.py",
        "scripts/test_templates.py",
    ]
    for rel in required_files:
        if not (ROOT / rel).is_file():
            errors.append(f"missing required file: {rel}")
    for role in ("client", "server", "target", "router", "lab_services"):
        if not (ROOT / f"provisioning/roles/{role}/tasks/main.yml").is_file():
            errors.append(f"missing role tasks: {role}")
    for rel in ("provisioning/roles/client/files/lkm/labfw/Makefile", "docs/solutions/Makefile"):
        path = ROOT / rel
        if path.is_file() and "\n\tmake -C" not in path.read_text(encoding="utf-8"):
            errors.append(f"{rel}: Makefile recipe lines must start with a TAB")

    # ---- playbook -------------------------------------------------------
    play_hosts = {str(p.get("hosts")) for p in playbook if isinstance(p, dict)}
    for expected in ("hosts,routers", "server", "target", "router", "client"):
        if expected not in play_hosts:
            errors.append(f"playbook.yml: missing play for {expected}")
    for endpoint in USER_ACCESS_HOSTS:
        for play in [p for p in playbook if isinstance(p, dict) and p.get("hosts") == endpoint]:
            roles = play.get("roles", [])
            if "user-access" not in role_names(play):
                errors.append(f"playbook.yml: {endpoint} must receive user-access")
            for r in roles:
                if isinstance(r, dict) and r.get("role") == "user-access":
                    if (r.get("user_access_username"), r.get("user_access_password")) != ("seed", "dees"):
                        errors.append(f"playbook.yml: {endpoint} user-access must be seed/dees")
    for endpoint in ("target", "router"):
        for play in [p for p in playbook if isinstance(p, dict) and p.get("hosts") == endpoint]:
            if "user-access" in role_names(play):
                errors.append(f"{endpoint} must not receive trainee user-access")
    profiles = {
        (r.get("lab_service_profile"))
        for p in playbook if isinstance(p, dict)
        for r in p.get("roles", []) if isinstance(r, dict) and r.get("role") == "lab_services"
    }
    if profiles != {"client", "server", "target"}:
        errors.append(f"playbook.yml: lab_services profiles must be client/server/target, got {sorted(map(str, profiles))}")
    if "ansible.builtin.assert" not in (ROOT / "provisioning/playbook.yml").read_text(encoding="utf-8"):
        errors.append("playbook.yml: missing APG flag assertion play")
    assert_text = (ROOT / "provisioning/playbook.yml").read_text(encoding="utf-8")
    for flag in FLAGS:
        if flag not in assert_text:
            errors.append(f"playbook.yml: flag assertion does not mention {flag}")

    # ---- design invariants ------------------------------------------------
    router_fw = (ROOT / "provisioning/roles/router/templates/lab-perimeter-firewall.sh.j2").read_text(encoding="utf-8")
    if "LAB_PERIMETER" not in router_fw or "-I FORWARD 1 -j LAB_PERIMETER" not in router_fw:
        errors.append("router firewall must live in its own LAB_PERIMETER chain hooked into FORWARD")
    for needle in ('--dport "${TELNET_PORT}"', '--dport "${WEB_PORT}"', "--dport 22"):
        if needle not in router_fw:
            errors.append(f"router firewall: missing rule for {needle}")
    router_rules = "\n".join(l for l in router_fw.splitlines() if not l.lstrip().startswith("#"))
    if "${SITE_PORT}" in router_rules or "8080" in router_rules:
        errors.append("router firewall must NOT block the news site (tcp/8080 is used by Task 1)")
    for name, flag in (("lab-check-task1.sh.j2", "flag_iptables"), ("lab-check-task2.sh.j2", "flag_lkm")):
        text = (ROOT / f"provisioning/roles/client/templates/{name}").read_text(encoding="utf-8")
        if flag not in text:
            errors.append(f"{name}: must emit {flag}")
    for rel in ("README.md", "docs/student-brief.md", "training.json", "provisioning/roles/client/tasks/main.yml"):
        path = ROOT / rel
        if path.is_file():
            text = path.read_text(encoding="utf-8")
            if "Password123" in text or "/home/user" in text:
                errors.append(f"{rel}: stale user/Password123 or /home/user reference (must be seed/dees, /home/seed)")

    if errors:
        print("Validation failed:")
        for error in errors:
            print(" - " + error)
        return 1
    print("Validation passed:")
    print(f" - {len(hosts)} hosts and {len(routers)} router defined")
    print(f" - {len(networks)} isolated networks defined")
    print(f" - {len(apg)} per-sandbox APG flags wired to training levels")
    print(" - playbook roles, templates, kernel-module sources and self-checks present")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

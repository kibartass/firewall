#!/usr/bin/env python3
"""Render every Jinja2 template with sample values and check the result."""
from __future__ import annotations

import json
import pathlib
import shlex
import subprocess
import sys

try:
    import jinja2
    import yaml
except ImportError:
    print("Missing dependency. Install with: python3 -m pip install PyYAML Jinja2", file=sys.stderr)
    raise SystemExit(2)

ROOT = pathlib.Path(__file__).resolve().parents[1]
FLAGS = {
    "flag_iptables": "IPT123",
    "flag_lkm": "LKM123",
    "flag_telnet": "TEL123",
    "flag_web": "WEB123",
    "flag_pcap": "PCAP12",
    "flag_reverse": "REV123",
}


def main() -> int:
    errors: list[str] = []
    group_vars = yaml.safe_load((ROOT / "provisioning/group_vars/all.yml").read_text(encoding="utf-8"))
    context = {**group_vars, **FLAGS, "lab_service_profile": "client"}

    env = jinja2.Environment(undefined=jinja2.StrictUndefined, keep_trailing_newline=True)
    env.filters["to_json"] = json.dumps
    env.filters["quote"] = lambda value: shlex.quote(str(value))

    templates = sorted((ROOT / "provisioning/roles").glob("*/templates/*.j2"))
    if not templates:
        errors.append("no templates found")
    for path in templates:
        rel = path.relative_to(ROOT)
        try:
            rendered = env.from_string(path.read_text(encoding="utf-8")).render(**context)
        except jinja2.TemplateError as error:
            errors.append(f"{rel}: template error: {error}")
            continue
        name = path.name
        if name.endswith(".json.j2"):
            try:
                json.loads(rendered)
            except json.JSONDecodeError as error:
                errors.append(f"{rel}: rendered output is not valid JSON: {error}")
        elif name.endswith(".sh.j2") or name.startswith("lab-check-task"):
            if not rendered.startswith("#!/usr/bin/env bash"):
                errors.append(f"{rel}: missing bash shebang")
            result = subprocess.run(["bash", "-n"], input=rendered, text=True, capture_output=True)
            if result.returncode != 0:
                errors.append(f"{rel}: bash syntax error: {result.stderr.strip()}")
        for flag in FLAGS.values():
            if flag in rendered and name.startswith("lab-services"):
                errors.append(f"{rel}: flag leaked into a unit file")

    for profile in ("client", "server", "target"):
        text = env.from_string(
            (ROOT / f"provisioning/roles/lab_services/templates/profile-{profile}.json.j2").read_text(encoding="utf-8")
        ).render(**context)
        services = json.loads(text)["services"]
        if not services:
            errors.append(f"profile-{profile}: no services defined")

    if errors:
        print("Template check failed:")
        for error in errors:
            print(" - " + error)
        return 1
    print(f"Template check passed: {len(templates)} templates rendered and verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

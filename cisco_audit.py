"""Assess Cisco IOS XE management services over trusted SSH or offline evidence."""
import argparse
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from cis_audit import save_assessment

COMMANDS = ("show version", "show ip ssh", "show ip http server status")


def collect(target):
    if not re.fullmatch(r"[A-Za-z0-9_][\w.-]*@[A-Za-z0-9][A-Za-z0-9.-]*", target, re.ASCII):
        raise ValueError("Use user@hostname or user@IPv4-address.")
    ssh = shutil.which("ssh")
    if not ssh:
        raise ValueError("OpenSSH is unavailable. Use --evidence with a saved CLI transcript.")
    args = [ssh, "-F", os.devnull, "-T", "-o", "BatchMode=yes", "-o",
            "StrictHostKeyChecking=yes", "-o", "ForwardAgent=no", "-o",
            "ClearAllForwardings=yes", "-o", "ConnectTimeout=10", target]
    parts = []
    for command in COMMANDS:
        result = subprocess.run(args + [command], capture_output=True, timeout=35, check=False)
        if result.returncode:
            raise ValueError(f"SSH failed while reading '{command}'. Verify the host key, "
                             "SSH key login and read permissions, or use --evidence.")
        parts.append(result.stdout.decode("utf-8", errors="replace"))
    return "\n".join(parts)


def assess(data, target):
    version = re.search(r"(?im)^Cisco IOS XE Software, Version\s+([\w.()-]+)", data)
    if not version:
        raise ValueError("Expected Cisco IOS XE show version evidence from one device.")
    checks = [
        ("ssh-v2", "Management SSH accepts version 2 only",
         r"SSH Enabled - version (2\.0|1\.99|1\.5)", "2.0",
         "Verify SSHv2 access through a second admin session before requiring SSHv2.",
         "Older SSH clients may lose management access."),
        ("plain-http", "Plain HTTP management service disabled",
         r"HTTP server status:\s*(Enabled|Disabled)", "Disabled",
         "Verify HTTPS or SSH administration, then disable the plain HTTP server through change control.",
         "Web consoles and monitoring that use plain HTTP may disconnect."),
    ]
    findings = []
    for ident, title, pattern, expected, guidance, impact in checks:
        matches = {v.lower() for v in re.findall("^" + pattern + r"[ \t]*$", data.replace("\r", ""), re.I | re.M)}
        status = "notchecked"
        evidence = "Missing or inconsistent command output."
        if len(matches) == 1:
            observed = matches.pop()
            status = "pass" if observed == expected.lower() else "fail"
            evidence = f"Observed {observed}. Expected {expected}."
        findings.append(dict(id=ident, title=title, severity="", instance="", status=status,
                             messages=[evidence], guidance=[guidance], impact=[impact]))
    findings.append(dict(id="vendor-advisories", title="Review release against Cisco PSIRT advisories",
                         severity="", instance="", status="notchecked", messages=["Release " + version[1]],
                         guidance=["Compare the exact release, platform and enabled features with your dated offline vendor advisory inventory. Confirm applicability and the vendor's fixed release."],
                         impact=["Firmware upgrades may require a reload or failover."]))
    return dict(schema=1, benchmark="Cisco IOS XE management assessment", version=version[1],
                profile="Original management checks", target=target, scores=[], findings=findings,
                result_id="ios-xe", finished=datetime.now(timezone.utc).isoformat())


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog="For offline use, save output of: " + ", ".join(COMMANDS))
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--ssh", metavar="USER@HOST", help="Existing trusted OpenSSH key login on the management LAN")
    group.add_argument("--evidence", type=Path, help="UTF-8 transcript from one device")
    parser.add_argument("--out", type=Path, help="New report folder (default: unique local folder)")
    args = parser.parse_args()
    try:
        if args.evidence:
            with args.evidence.open("rb") as stream:
                raw = stream.read(4 * 1024 * 1024 + 1)
            if len(raw) > 4 * 1024 * 1024:
                raise ValueError("Transcript exceeds 4 MiB.")
            data = raw.decode("utf-8-sig")
        else:
            data = collect(args.ssh)
        report = assess(data, args.ssh.split("@")[-1] if args.ssh else args.evidence.name)
        if args.out:
            args.out.mkdir(mode=0o700, parents=True)
            output = args.out
        else:
            output = Path(tempfile.mkdtemp(prefix="ios-xe-report-", dir=Path.cwd()))
        save_assessment(report, output)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Audit incomplete: {error}\n")


if __name__ == "__main__":
    main()

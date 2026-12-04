"""Report a local hardening baseline with operating-system facilities only."""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import stat
import subprocess

import windows_native


WINDOWS_CHECKS = (
    ("firewall-domain", "Domain firewall enabled", "(Get-NetFirewallProfile -Name Domain -PolicyStore ActiveStore).Enabled", True, "Administrative traffic may need explicit firewall rules."),
    ("firewall-private", "Private firewall enabled", "(Get-NetFirewallProfile -Name Private -PolicyStore ActiveStore).Enabled", True, "File sharing and network discovery depend on the allowed firewall rules."),
    ("firewall-public", "Public firewall enabled", "(Get-NetFirewallProfile -Name Public -PolicyStore ActiveStore).Enabled", True, "Inbound connections on public networks may be blocked."),
    ("defender-realtime", "Microsoft Defender real-time protection enabled", "(Get-MpComputerStatus).RealTimeProtectionEnabled", True, "Check whether a third-party endpoint protection product owns this setting."),
    ("defender-behavior", "Microsoft Defender behavior monitoring enabled", "(Get-MpComputerStatus).BehaviorMonitorEnabled", True, "Review endpoint protection ownership and application compatibility."),
    ("defender-tamper", "Microsoft Defender tamper protection enabled", "(Get-MpComputerStatus).IsTamperProtected", True, "Manage through the endpoint protection policy owner."),
    ("smb1-server", "SMBv1 server protocol disabled", "(Get-SmbServerConfiguration).EnableSMB1Protocol", False, "Legacy SMB clients may lose access to Windows file shares."),
    ("smb-sign-client", "SMB client requires signing", "(Get-SmbClientConfiguration).RequireSecuritySignature", True, "Older file servers and guest shares may become unreachable."),
    ("smb-sign-server", "SMB server requires signing", "(Get-SmbServerConfiguration).RequireSecuritySignature", True, "Clients that cannot sign SMB sessions may lose access."),
    ("smb-guest-effective", "SMB client disallows guest logons", "(Get-SmbClientConfiguration).EnableInsecureGuestLogons", False, "Guest-only network storage and backups may stop working."),
    ("secure-boot", "Secure Boot enabled", "Confirm-SecureBootUEFI", True, "Firmware changes can affect boot and may trigger BitLocker recovery."),
    ("tpm-ready", "TPM ready", "(Get-Tpm).TpmReady", True, "Review firmware support and recovery keys before changing TPM settings."),
    ("system-encrypted", "System volume BitLocker protection on", "[string](Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus", "On", "Back up the recovery key before enabling or changing drive encryption."),
)

LINUX_CHECKS = (
    ("aslr", "Full address-space randomization", "kernel/randomize_va_space", 2, "Test legacy software that depends on predictable memory layouts."),
    ("dmesg", "Unprivileged kernel log access restricted", "kernel/dmesg_restrict", 1, "Non-admin diagnostic tools may lose access to kernel logs."),
    ("kptr", "Kernel pointers restricted in user-visible interfaces", "kernel/kptr_restrict", 1, "Some profiling and troubleshooting tools may need extra privileges."),
    ("hardlinks", "Protected hard links enabled", "fs/protected_hardlinks", 1, "Legacy shared-directory workflows can be affected."),
    ("symlinks", "Protected symbolic links enabled", "fs/protected_symlinks", 1, "Legacy workflows in shared writable directories can be affected."),
    ("suid-dump", "Privileged process core dumps disabled", "fs/suid_dumpable", 0, "Debugging elevated programs may require a separate controlled workflow."),
    ("ipv4-redirects", "IPv4 redirects disabled for all interfaces", "net/ipv4/conf/all/accept_redirects", 0, "Network routes that depend on ICMP redirects may change."),
    ("ipv4-default-redirects", "IPv4 redirects disabled for new interfaces", "net/ipv4/conf/default/accept_redirects", 0, "The default applies when new interfaces are created."),
    ("ipv4-source-route", "IPv4 source routing disabled for all interfaces", "net/ipv4/conf/all/accept_source_route", 0, "Legacy routing workflows using source-routed traffic may be affected."),
)

MAC_CHECKS = (
    ("filevault", "FileVault enabled", ("/usr/bin/fdesetup", "status"), "FileVault is On.", "FileVault is Off.", "Save a recovery method before changing FileVault."),
    ("sip", "System Integrity Protection enabled", ("/usr/bin/csrutil", "status"), "System Integrity Protection status: enabled.", "System Integrity Protection status: disabled.", "Changes require recovery mode and can affect low-level system software."),
    ("gatekeeper", "Gatekeeper assessments enabled", ("/usr/sbin/spctl", "--status"), "assessments enabled", "assessments disabled", "Review the publisher and source of applications affected by Gatekeeper."),
)


def row(rule_id, title, value, expected, impact, evidence=None):
    if value is None:
        status = "notchecked"
    elif type(value) is not type(expected):
        status = "error"
    else:
        status = "pass" if value == expected else "fail"
    message = evidence or (
        "Setting could not be read. The feature may be unavailable or require elevated read access."
        if value is None else f"Observed: {value}. Expected: {expected}."
    )
    return dict(id=rule_id, title=title, status=status, severity="", instance="",
                messages=[message], guidance=["Review this setting with the relevant policy owner."],
                impact=[impact])


def run_local(command, timeout=20):
    """Read bounded local command output from fixed platform executables."""
    try:
        result = subprocess.run(command, capture_output=True, text=True, errors="replace",
                                timeout=timeout, check=False, env={**os.environ, "LC_ALL": "C"})
        if result.returncode == 0:
            return result.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def windows_checks():
    base = windows_native.audit()["findings"]
    # Run one PowerShell instance and isolate missing modules or failed queries per setting.
    script = ["$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; $r=@{}"]
    for rule_id, _, expression, _, _ in WINDOWS_CHECKS:
        script.append(f"try {{ $r['{rule_id}'] = {expression} }} "
                      f"catch {{ $r['{rule_id}'] = $null }}")
    script.append("$r | ConvertTo-Json -Compress")
    executable = (Path(os.environ.get("SystemRoot", r"C:\Windows")) /
                  "System32/WindowsPowerShell/v1.0/powershell.exe")
    output = run_local([str(executable), "-NoProfile", "-NonInteractive", "-Command",
                        "; ".join(script)], timeout=45)
    try:
        values = json.loads(output) if output else {}
    except ValueError:
        values = {}
    if not isinstance(values, dict):
        values = {}
    if values.get("system-encrypted") not in ("On", "Off"):
        values["system-encrypted"] = None
    return base + [row(rule_id, title, values.get(rule_id), expected, impact)
                   for rule_id, title, _, expected, impact in WINDOWS_CHECKS]


def linux_checks():
    findings = []
    for rule_id, title, path, expected, impact in LINUX_CHECKS:
        try:
            value = int((Path("/proc/sys") / path).read_text(encoding="ascii").strip())
        except (OSError, ValueError):
            value = None
        if rule_id == "kptr" and value == 2:
            findings.append(row(rule_id, title, True, True, impact, "kptr_restrict is 2 (at least 1 required)."))
        else:
            findings.append(row(rule_id, title, value, expected, impact))
    try:
        entry = Path("/etc/shadow").stat()
        protected = entry.st_uid == 0 and not (stat.S_IMODE(entry.st_mode) & 0o037)
    except OSError:
        protected = None
    findings.append(row("shadow-permissions", "Root owns shadow and access is restricted",
                        protected, True, "Preserve access needed by the system authentication stack.",
                        "Checks root ownership and permits, at most, group read access outside the owner."))
    return findings


def mac_checks():
    findings = []
    for rule_id, title, command, on, off, impact in MAC_CHECKS:
        value = run_local(command)
        first_line = value.splitlines()[0].strip() if value else ""
        state = True if first_line == on else False if first_line == off else None
        findings.append(row(rule_id, title, state, True, impact))
    firewall = run_local(("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"))
    state = None
    if firewall:
        for number in (0, 1, 2):
            if firewall.endswith(f"(State = {number})"):
                state = number != 0
    findings.append(row("app-firewall", "Application firewall enabled", state, True,
                        "Review the apps that must accept incoming network traffic."))
    return findings


def audit():
    system = platform.system()
    scanners = {"Windows": windows_checks, "Linux": linux_checks, "Darwin": mac_checks}
    if system not in scanners:
        raise ValueError(f"The offline audit has no local baseline for {system}. "
                         "Supported platforms are Windows, Linux, and macOS.")
    findings = scanners[system]()
    if system == "Linux":
        release = Path("/etc/os-release")
        try:
            system = next((line.partition("=")[2].strip('"') for line in
                           release.read_text(encoding="utf-8").splitlines()
                           if line.startswith("PRETTY_NAME=")), system)
        except (OSError, UnicodeError):
            pass
    return {
        "schema": 1, "result_id": "offline-native", "target": platform.node(),
        "profile": f"{system} · {platform.release()} · original local checks",
        "benchmark": "Offline security configuration baseline",
        "version": f"{len(findings)} implemented checks · no CIS benchmark score",
        "finished": datetime.now(timezone.utc).isoformat(),
        "scores": [], "findings": findings,
    }

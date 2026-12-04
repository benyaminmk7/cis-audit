"""Small, dependency-free Windows configuration baseline."""

import ctypes
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import subprocess
import sys


RULES = {
    "rdp-no-saved-passwords": (
        r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services",
        "DisablePasswordSaving", 1,
        "Prevent saving passwords in Remote Desktop Connection",
        "Users may need to re-enter credentials. This setting applies to the Remote Desktop client.",
        "https://learn.microsoft.com/windows/client-management/mdm/policy-csp-remotedesktopservices",
    ),
    "smb-no-insecure-guest-policy": (
        r"SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation",
        "AllowInsecureGuestAuth", 0,
        "Explicitly block insecure SMB guest authentication",
        "Guest-only NAS devices and SMB shares may stop working. Test backups and mapped drives.",
        "https://learn.microsoft.com/windows-server/storage/file-server/enable-insecure-guest-logons-smb2-and-smb3",
    ),
    "wdigest-no-credentials": (
        r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest",
        "UseLogonCredential", 0,
        "Explicitly disable WDigest credential caching",
        "Legacy applications relying on cached WDigest credentials may prompt again. Restart to verify runtime behavior.",
        "https://learn.microsoft.com/security-updates/securityadvisories/2014/2871997",
    ),
}


def require_windows():
    if sys.platform != "win32":
        raise ValueError("The native Windows baseline runs on Windows 10/11 and Windows Server.")


def read_setting(rule_id):
    import winreg

    key, name, *_ = RULES[rule_id]
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as registry_key:
            return winreg.QueryValueEx(registry_key, name)
    except FileNotFoundError:
        return None


def finding(rule_id):
    import winreg

    _, _, expected, title, impact, source = RULES[rule_id]
    try:
        current = read_setting(rule_id)
        if current is None:
            status, evidence = "notchecked", "Explicit setting absent. Effective default may vary."
        elif current[1] != winreg.REG_DWORD:
            status, evidence = "error", "Unexpected registry value type. Review manually."
        else:
            status = "pass" if current[0] == expected else "fail"
            evidence = f"Configured value {current[0]}; expected {expected}."
    except OSError:
        status, evidence = "error", "Registry inspection failed. Check local read permissions."
    return {
        "id": rule_id, "title": title, "status": status, "severity": "",
        "instance": "", "messages": [evidence], "guidance": [source],
        "impact": [impact],
    }


def audit():
    require_windows()
    return {
        "schema": 1, "result_id": "windows-native", "target": platform.node(),
        "profile": f"Explicit local settings · Windows {platform.version()}",
        "benchmark": "Windows configuration baseline",
        "version": "Native preview 0.2 · three policy checks",
        "finished": datetime.now(timezone.utc).isoformat(),
        "scores": [], "findings": [finding(rule_id) for rule_id in RULES],
    }


def review(rule_ids):
    print("Review each affected setting and confirm that you own its local policy.")
    if not sys.stdin.isatty():
        print("Run from an interactive terminal to approve changes.")
        return None
    approved = []
    for rule_id in rule_ids:
        key, name, expected, title, impact, source = RULES[rule_id]
        print(f"\n{title}\nHKLM\\{key}\\{name} -> {expected}\n{impact}\n{source}")
        if input(f"Type APPLY {rule_id} to request this change: ") == f"APPLY {rule_id}":
            approved.append(rule_id)
    return approved


def managed_machine():
    script = (
        "$ErrorActionPreference='Stop';"
        "$cs=Get-CimInstance Win32_ComputerSystem;"
        "$info=dsregcmd.exe /status | Out-String;"
        "if ($LASTEXITCODE -ne 0 -or $info -notmatch '(?m)^\\s*AzureAdJoined\\s*:') { exit 2 };"
        "if ($cs.PartOfDomain -or $info -match '(?mi)^\\s*(AzureAdJoined|EnterpriseJoined|WorkplaceJoined)\\s*:\\s*YES' "
        "-or @(Get-ChildItem HKLM:\\SOFTWARE\\Microsoft\\Provisioning\\OMADM\\Accounts "
        "-ErrorAction SilentlyContinue).Count -gt 0) { exit 3 }; exit 0"
    )
    executable = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    result = subprocess.run([str(executable), "-NoProfile", "-NonInteractive", "-Command", script],
                            timeout=25, capture_output=True, check=False)
    return result.returncode != 0


def apply_one(rule_id, backups):
    import winreg

    path, name, expected, *_ = RULES[rule_id]
    access = winreg.KEY_READ | winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY
    current = read_setting(rule_id)
    if current is not None and current[1] != winreg.REG_DWORD:
        raise ValueError(f"{rule_id} has an unexpected registry type.")
    if current == (expected, winreg.REG_DWORD):
        return
    # Create a fresh backup before the write, preserving an absent value as null.
    backup = backups / f"{rule_id}.json"
    with backup.open("x", encoding="utf-8") as stream:
        json.dump({"id": rule_id, "previous": None if current is None else current[0],
                   "applied": expected}, stream, indent=2)
        stream.flush()
        os.fsync(stream.fileno())
    if read_setting(rule_id) != current:
        raise ValueError(f"{rule_id} changed during review. Audit again.")
    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, path, 0, access) as registry_key:
        winreg.SetValueEx(registry_key, name, 0, winreg.REG_DWORD, expected)
    if read_setting(rule_id) != (expected, winreg.REG_DWORD):
        raise ValueError(f"{rule_id} failed verification. See {backup}.")


def apply(args, save):
    require_windows()
    if not sys.stdin.isatty():
        raise ValueError("Apply requires an interactive PowerShell or Command Prompt.")
    rule_ids = list(dict.fromkeys(args.rules))
    if managed_machine():
        raise ValueError("A managed device was detected or management status could not be verified. "
                         "Use your organization's approved policy channel.")
    approved = review(rule_ids)
    if not approved:
        print("No changes selected.")
        return
    if not ctypes.windll.shell32.IsUserAnAdmin():
        # Arguments select only built-in rules. The elevated session reviews each rule again.
        command = [str(Path(__file__).with_name("cis_audit.py").resolve()), "windows-fix",
                   *approved, "--out", str(args.out.resolve())]
        result = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", sys.executable, subprocess.list2cmdline(command), None, 1
        )
        if result <= 32:
            raise ValueError("Administrator approval was canceled or elevation failed.")
        print("Review and confirm again in the administrator window.")
        return
    args.out.mkdir(mode=0o700, parents=True)
    backups = args.out / "backups"
    backups.mkdir()
    failures = []
    for rule_id in approved:
        try:
            apply_one(rule_id, backups)
            print(f"Verified: {rule_id}")
        except (OSError, ValueError) as error:
            failures.append(rule_id)
            print(f"Failed: {rule_id}: {error}", file=sys.stderr)
    save(audit(), args.out)
    if failures:
        raise ValueError("Some changes did not complete. Review the post-change report and backups.")

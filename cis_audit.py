#!/usr/bin/env python3
"""Generate local compliance reports from XCCDF or ARF assessments."""
import argparse
from collections import Counter
from hashlib import sha256
from html import escape
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from xml.etree import ElementTree as ET

import offline_audit
import windows_native

NAMESPACES = {f"{{http://checklists.nist.gov/xccdf/{v}}}" for v in ("1.1", "1.2")}
STATES = ("pass", "fail", "fixed", "error", "unknown", "notchecked", "notapplicable",
          "notselected", "informational")
IMPACTS = {
    "ssh": "Remote shell, automation, and emergency access may be interrupted.",
    "firewall": "Management, monitoring, and application traffic may be blocked.",
    "password": "Sign-in, service accounts, or unattended jobs may be affected.",
    "audit": "Log volume, storage, and forwarding behavior may change.",
    "smb": "File shares, backup agents, and legacy SMB clients may lose connectivity.",
    "rdp": "Remote Desktop clients and administrative access may be affected.",
    "ntlm": "Legacy Windows authentication and service integrations may fail.",
    "mount": "Application paths, boot, and storage availability may change.",
    "crypto": "Legacy TLS clients and integrations may lose connectivity.",
}


def node_text(node):
    return "" if node is None else " ".join(" ".join(node.itertext()).split())


def read_results(path, result_id):
    with path.open("rb") as stream:
        data = stream.read(64 * 1024 * 1024 + 1)
    if len(data) > 64 * 1024 * 1024:
        raise ValueError("XML exceeds the 64 MiB limit.")
    # Decode explicitly so markup checks cannot be bypassed with another encoding.
    encoding = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    xml = data.decode(encoding)
    if "\x00" in xml or any(token in xml for token in ("<!DOCTYPE", "<!ENTITY")):
        raise ValueError("XML with DTDs, entities, or unsupported encoding is refused.")
    root = ET.fromstring(xml)
    results = [item for ns in NAMESPACES for item in root.iter(ns + "TestResult")]
    if result_id:
        results = [item for item in results if item.get("id") == result_id]
    if len(results) != 1:
        ids = [item.get("id", "(missing ID)") for item in results]
        raise ValueError(f"Expected one XCCDF TestResult; found {len(results)}. "
                         f"Use --result-id when results have distinct IDs. {ids}")
    result = results[0]
    ns = result.tag.split("}")[0] + "}"
    reference = result.find(ns + "benchmark")
    benchmark_id = "" if reference is None else reference.get("id", "")
    benchmarks = [item for item in root.iter(ns + "Benchmark")
                  if result in item.findall(ns + "TestResult")]
    if not benchmarks and benchmark_id:
        benchmarks = [item for item in root.iter(ns + "Benchmark")
                      if item.get("id") == benchmark_id]
    benchmark = benchmarks[0] if len(benchmarks) == 1 else None
    definitions = {} if benchmark is None else {
        rule.get("id"): rule for rule in benchmark.iter(ns + "Rule")
    }

    findings = []
    for item in result.findall(ns + "rule-result"):
        rule_id = item.get("idref", "(missing rule ID)")
        definition = definitions.get(rule_id)
        title = rule_id
        guidance = []
        if definition is not None:
            title = node_text(definition.find(ns + "title")) or rule_id
            guidance = [node_text(n) for n in definition.findall(ns + "fixtext")]
        status = node_text(item.find(ns + "result"))
        context = f"{title} {rule_id}".lower()
        impacts = [value for keyword, value in IMPACTS.items() if keyword in context]
        findings.append({
            "id": rule_id, "title": title, "status": status if status in STATES else "unknown",
            "severity": item.get("severity", ""), "instance": node_text(item.find(ns + "instance")),
            "messages": [node_text(n) for n in item.findall(ns + "message")],
            "guidance": [value for value in guidance if value],
            "impact": impacts or ["Review affected services, policy ownership, and rollback."],
        })
    if not findings:
        raise ValueError("TestResult contains no rule results.")
    profile = result.find(ns + "profile")
    return {
        "schema": 1, "source_sha256": sha256(data).hexdigest(),
        "result_id": result.get("id", ""), "finished": result.get("end-time", ""),
        "target": node_text(result.find(ns + "target")),
        "profile": "" if profile is None else profile.get("idref", ""),
        "benchmark": (node_text(benchmark.find(ns + "title")) if benchmark is not None
                      else benchmark_id or "(benchmark metadata unavailable)"),
        "version": "" if benchmark is None else node_text(benchmark.find(ns + "version")),
        "scores": [{"model": item.get("system", "unspecified"),
                    "value": node_text(item), "maximum": item.get("maximum", "unspecified")}
                   for item in result.findall(ns + "score")],
        "findings": findings,
    }


def metrics(findings):
    counts = Counter(item["status"] for item in findings)
    passed = counts["pass"] + counts["fixed"]
    evaluated = passed + counts["fail"]
    in_scope = len(findings) - counts["notapplicable"] - counts["notselected"]
    return {
        "counts": dict(counts), "evaluated": evaluated, "in_scope": in_scope,
        "unresolved": in_scope - evaluated,
        "pass_rate": round(100 * passed / evaluated, 1) if evaluated else None,
        "coverage": round(100 * evaluated / in_scope, 1) if in_scope else None,
    }


def render(report):
    def h(value):
        return escape(str(value))

    def pct(value):
        return "Unavailable" if value is None else f"{value}%"

    summary = report["summary"]
    score_rows = "".join(
        f"<li><strong>{h(s['value'])} / {h(s['maximum'])}</strong> · {h(s['model'])}</li>"
        for s in report["scores"]
    ) or "<li>Unavailable in the source result.</li>"
    rows = []
    order = {"fail": 0, "error": 1, "unknown": 2, "notchecked": 3}
    for item in sorted(report["findings"], key=lambda r: order.get(r["status"], 4)):
        detail = item["messages"] + item["guidance"]
        if item["status"] in ("fail", "notchecked"):
            detail += ["Potential impact · " + impact for impact in item["impact"]]
        if item["status"] not in ("pass", "fail", "fixed", "notselected", "notapplicable"):
            detail += ["Review the corresponding benchmark recommendation and collect evidence."]
        notes = "".join(f"<p>{h(value)}</p>" for value in detail)
        rows.append(f"<tr data-status='{h(item['status'])}'><td><strong>{h(item['title'])}</strong>"
                    f"<small>{h(item['id'])} {h(item['instance'])}</small></td>"
                    f"<td><span class='{h(item['status'])}'>{h(item['status'])}</span></td>"
                    f"<td>{h(item['severity'])}</td><td>{notes}</td></tr>")
    options = "".join(f"<option>{h(status)}</option>" for status in STATES
                      if summary["counts"].get(status))
    counts = " · ".join(f"{n} {status}" for status, n in sorted(summary["counts"].items()))
    return f"""<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>Benchmark assessment</title><style>
*{{box-sizing:border-box}}body{{margin:0;background:#eef2f5;color:#192b38;font:15px/1.55 system-ui}}
main{{max-width:1210px;margin:auto;padding:38px 22px}}header{{background:#122635;color:#fff;padding:30px;border-radius:18px}}
h1{{margin:.25em 0;font-size:clamp(25px,4vw,42px);line-height:1.15}}h2{{margin:.15em 0 .4em}}
header p{{margin:.5em 0;overflow-wrap:anywhere;color:#d5e4ef}}.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;margin-top:16px}}
section{{background:#fff;padding:18px;border:1px solid #d6e0e8;border-radius:13px;margin-top:14px}}
.cards section{{margin:0}}.metric{{font-size:30px;font-weight:720}}.muted,small{{color:#4a5d6d}}
small{{display:block;overflow-wrap:anywhere}}ul{{padding-left:20px;overflow-wrap:anywhere}}label{{display:inline-block;margin:0 12px 10px 0}}
input,select{{padding:8px;border:1px solid #748692;border-radius:6px;font:inherit}}table{{width:100%;border-collapse:collapse;text-align:left}}
td,th{{padding:12px;border-bottom:1px solid #dce5ec;vertical-align:top;overflow-wrap:anywhere}}
td:first-child{{min-width:210px}}td p{{margin:0 0 8px}}.scroll{{overflow:auto}}td span{{padding:4px 8px;border-radius:20px;background:#eaf0f4;white-space:nowrap}}
.fail,.error{{color:#9e2321;background:#ffeded}}.pass,.fixed{{color:#145d45;background:#e4f4eb}}
@media print{{body{{background:white}}main{{padding:0}}label{{display:none}}tr{{break-inside:avoid}}}}
</style><main><header><div>Security configuration assessment</div>
<h1>{h(report['benchmark'])}</h1><p>{h(report['version'])} · {h(report['profile'])}</p>
<p>{h(report['target'])} · {h(report['finished'])}</p></header><div class="cards">
<section>Evaluated pass rate<div class="metric">{pct(summary['pass_rate'])}</div><small>Pass and fixed over evaluated results</small></section>
<section>Result coverage<div class="metric">{pct(summary['coverage'])}</div><small>{summary['evaluated']} of {summary['in_scope']} in-scope result rows</small></section>
<section>Unresolved<div class="metric">{summary['unresolved']}</div><small>Manual review, scanner errors, or incomplete evidence</small></section></div>
<section><h2>Scanner-reported score</h2><ul>{score_rows}</ul>
<p class="muted">Coverage applies to rows present in the source. Controls absent from the result and benchmark-version differences require a separate reconciliation.</p></section>
<section><h2>Findings</h2><p id="counts">{h(counts)}</p>
<label>Search <input id="query" type="search" placeholder="Title, rule ID, or evidence"></label>
<label>Status <select id="status"><option value="">All results</option>{options}</select></label>
<div class="scroll"><table><thead><tr><th>Recommendation</th><th>Status</th><th>Severity</th><th>Evidence and remediation</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table></div></section></main>
<script>
const search = document.getElementById('query');
const status = document.getElementById('status');
function filter() {{
  for (const row of document.querySelectorAll('tbody tr')) {{
    row.hidden = (status.value && row.dataset.status !== status.value) ||
      !row.textContent.toLowerCase().includes(search.value.toLowerCase().trim());
  }}
}}
search.addEventListener('input', filter);
status.addEventListener('change', filter);
</script></html>"""


def run_oscap(args, output):
    if platform.system() != "Linux":
        raise ValueError("The local OpenSCAP adapter supports Linux. Use import on this platform.")
    executable = shutil.which("oscap")
    if not executable:
        raise ValueError("Install OpenSCAP and provide trusted SCAP content for this OS.")
    content = args.content.resolve(strict=True)
    raw = output / "results.xml"
    command = [executable, "xccdf", "eval", "--profile", args.profile,
               "--results", str(raw.resolve())]
    if args.tailoring:
        command += ["--tailoring-file", str(args.tailoring.resolve(strict=True))]
    command.append(str(content))
    result = subprocess.run(command, timeout=args.timeout, check=False)
    if result.returncode not in (0, 2) or not raw.is_file():
        raise ValueError(f"OpenSCAP evaluation failed with exit {result.returncode}.")
    return executable, raw


def run_cis_cat(args, output):
    if platform.system() != "Windows":
        raise ValueError("The interactive CIS-CAT adapter requires Windows.")
    assessor = args.assessor_dir.resolve(strict=True)
    if not (assessor / "Assessor-CLI.bat").is_file():
        raise ValueError("Expected Assessor-CLI.bat in the trusted Assessor directory.")
    env = os.environ.copy()
    env["CIS_AUDIT_REPORT_DIR"] = str(output.resolve())
    cmd = Path(env["SystemRoot"]) / "System32" / "cmd.exe"
    # Keep the command constant. The report path is quoted at CMD expansion time.
    command = f'"{cmd}" /d /v:off /c Assessor-CLI.bat -i -rd "%CIS_AUDIT_REPORT_DIR%"'
    result = subprocess.run(command, executable=str(cmd), cwd=assessor, env=env,
                            timeout=args.timeout, check=False)
    reports = [path for path in output.glob("*.xml") if path.is_file()]
    candidates = []
    for path in reports:
        try:
            read_results(path, args.result_id)
        except (ValueError, ET.ParseError):
            continue
        candidates.append(path)
    if result.returncode or len(candidates) != 1:
        raise ValueError(f"CIS-CAT exited {result.returncode}, with {len(candidates)} "
                         "unambiguous XCCDF result files. Inspect the XML and use import.")
    return candidates[0]


def remediation(executable, raw, report, args, output):
    failed = [row for row in report["findings"] if row["status"] == "fail"]
    if not failed:
        return None
    print(f"{len(failed)} failed rows. Possible impacts include:")
    for impact in sorted({impact for row in failed for impact in row["impact"]}):
        print(" -", impact)
    print("Rule-specific scanner guidance is available in report.html when supplied by content.")
    if not sys.stdin.isatty() or input("Generate a Bash fix plan for review? [y/N] ").lower() != "y":
        return None
    plan = output / "remediation.sh"
    subprocess.run([executable, "xccdf", "generate", "fix", "--fix-type", "bash",
                    "--result-id", report["result_id"], "--output", str(plan.resolve()),
                    str(raw.resolve())], timeout=args.timeout, check=True)
    if not plan.is_file() or not plan.stat().st_size:
        raise ValueError("Scanner did not produce a remediation plan.")
    plan_bytes = plan.read_bytes()
    print(f"Review {plan.resolve()} in another terminal. It can include multiple changes and "
          "may omit findings with no Bash fix. The impact list is advisory. "
          "Arrange a rollback and test access before applying.")
    digest = sha256(plan_bytes).hexdigest()
    print(f"Plan SHA-256: {digest}")
    if input(f"Run the reviewed plan on this host? Type APPLY {digest[:12]}: ") != f"APPLY {digest[:12]}":
        return None
    if plan.read_bytes() != plan_bytes:
        raise ValueError("Remediation plan changed during review. Start a fresh review.")
    initial = subprocess.run(["/bin/bash", "-n"], input=plan_bytes, timeout=30, check=False)
    if initial.returncode:
        raise ValueError("Remediation plan failed Bash syntax validation.")
    result = subprocess.run(["/bin/bash", "-s"], input=plan_bytes,
                            timeout=args.timeout, check=False)
    print(f"Remediation exited {result.returncode}. Running a fresh audit.")
    return result.returncode


def save_report(raw, result_id, output):
    return save_assessment(read_results(raw, result_id), output)


def save_assessment(report, output):
    report["summary"] = metrics(report["findings"])
    (output / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (output / "report.html").write_text(render(report), encoding="utf-8")
    print(f"Report: {(output / 'report.html').resolve()}")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    importer = modes.add_parser("import", help="Render an existing XCCDF or ARF result")
    importer.add_argument("results", type=Path)
    importer.add_argument("--result-id")
    scan = modes.add_parser("scan", help="Audit the local Linux host using OpenSCAP")
    scan.add_argument("--content", required=True, type=Path)
    scan.add_argument("--profile", required=True)
    scan.add_argument("--tailoring", type=Path)
    scan.add_argument("--timeout", type=int, default=1800)
    scan.add_argument("--review-fixes", action="store_true")
    windows = modes.add_parser("scan-windows", help="Launch the trusted CIS-CAT CLI interactively")
    windows.add_argument("--assessor-dir", required=True, type=Path)
    windows.add_argument("--timeout", type=int, default=1800)
    windows.add_argument("--result-id")
    native = modes.add_parser("windows", help="Run the free native Windows baseline and open the report")
    local = modes.add_parser("audit", help="Scan Windows, Linux or macOS offline with built-in checks")
    local.add_argument("--open", action="store_true", help="Open the local report in a browser")
    fix = modes.add_parser("windows-fix", help="Review and apply selected native Windows settings")
    fix.add_argument("rules", nargs="+", choices=list(windows_native.RULES))
    for mode in (scan, windows, importer, native, local, fix):
        mode.add_argument("--out", required=mode not in (native, local), type=Path, help="New report directory")
    args = parser.parse_args()
    try:
        if args.mode == "windows-fix":
            windows_native.apply(args, save_assessment)
            return 0
        if args.mode in ("windows", "audit"):
            import tempfile
            from datetime import datetime
            if args.mode == "windows":
                windows_native.require_windows()
            report = offline_audit.audit()
            if args.out is None:
                root = Path.home() / "cis-audit-reports"
                root.mkdir(exist_ok=True)
                args.out = Path(tempfile.mkdtemp(prefix=datetime.now().strftime("%Y%m%d-%H%M%S-"),
                                                dir=root))
            else:
                args.out.mkdir(parents=True, exist_ok=False, mode=0o700)
            save_assessment(report, args.out)
            if args.mode == "windows" or args.open:
                import webbrowser
                try:
                    webbrowser.open((args.out / "report.html").resolve().as_uri())
                except (OSError, webbrowser.Error):
                    print("Open the report at the path printed above.")
            if args.mode == "audit":
                return 0
            candidates = [row["id"] for row in report["findings"]
                          if row["id"] in windows_native.RULES
                          and row["status"] in ("fail", "notchecked")]
            if candidates and sys.stdin.isatty():
                print("The report is ready. Review a proposed change for each selected local setting.")
                if input("Review available changes? [y/N] ").strip().lower() == "y":
                    args.rules = candidates
                    args.out = args.out / "after"
                    windows_native.apply(args, save_assessment)
            return 0
        if args.mode in ("scan", "scan-windows") and args.timeout < 1:
            raise ValueError("--timeout must be a positive number of seconds.")
        if args.mode == "scan-windows" and not (args.assessor_dir / "Assessor-CLI.bat").is_file():
            raise ValueError("CIS-CAT Pro's Assessor-CLI.bat was not found. For the free native "
                             "Windows baseline, run: py -3 cis_audit.py windows")
        args.out.mkdir(parents=True, exist_ok=False, mode=0o700)
        if args.mode == "import":
            save_report(args.results, args.result_id, args.out)
        elif args.mode == "scan-windows":
            if not sys.stdin.isatty():
                raise ValueError("CIS-CAT interactive mode requires a terminal.")
            save_report(run_cis_cat(args, args.out), args.result_id, args.out)
        else:
            executable, raw = run_oscap(args, args.out)
            report = save_report(raw, None, args.out)
            if args.review_fixes:
                status = remediation(executable, raw, report, args, args.out)
                if status is not None:
                    after = args.out / "after"
                    after.mkdir(mode=0o700)
                    _, post_results = run_oscap(args, after)
                    save_report(post_results, None, after)
                    return 1 if status else 0
        return 0
    except (ValueError, OSError, ET.ParseError, EOFError, subprocess.SubprocessError) as error:
        if isinstance(error, FileExistsError):
            print("Choose a new --out directory. Existing reports are kept.", file=sys.stderr)
        else:
            print(f"Error: {error}", file=sys.stderr)
        if args.mode == "scan" and args.review_fixes:
            print("If remediation was started, changes may have been partially applied. "
                  "Review the host and run a fresh audit.", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Interrupted. If changes were started, inspect the host and re-audit.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())

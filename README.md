# CIS Audit

## Review a local benchmark collection

On Windows open `Review-Benchmarks.cmd`. It searches the current user's Videos/cis
folder recursively. Choose a PDF and the profile labels required for the asset.
Level 2 can inherit Level 1. Select both when the benchmark defines inheritance.
For tenant and switch reviews, enter the tenant or device identifier and use
read-only evidence collected from that asset. Open the PDF page beside the
finding, record the observation, then choose Pass, Fail or N/A. A decision needs
evidence. Filter to Fail to build the change roadmap. Use **Save review copy**
to retain your changes before closing the browser. Review copies include local
PDF paths and asset evidence. Treat them as private.

The repository includes SHA-256 keyed page references for the 18 supplied
PDF editions. Python 3.9+ suffices for those editions. Open the source PDF
link to see the recommendation title and procedure. Optional private indexes
add the titles inline. To index additional PDFs,
run the following once on an offline workstation with Poppler's pdftotext on PATH.
Copy the resulting private-index folder to other workstations using those same
PDFs. Keep these indexes out of public releases.

```powershell
py -3 benchmark_review.py "$HOME\Videos\cis" --index-only
```

On Linux, use `python3 benchmark_review.py /path/to/pdfs --local` for
read-only file ownership and mode checks on the matching distribution and
benchmark edition. Each of the four supplied Linux editions has four mapped
file checks. Other recommendations start pending. Cloud service reviews need
dated tenant exports or administrator evidence. Local PDF indexing and review
work without a connection to the service. Changes to live cloud tenants need
a separate authenticated management connection.

The pass rate is an unweighted review metric. It excludes legacy Not Scored
rows and rows without a pass/fail decision. Completion and pending counts
appear alongside it. Authoritative engine scores are available in the existing
XCCDF import workflow when present in the input. The coverage CSV records
detected recommendation bodies and source headings. A missing impact heading
requires site-specific analysis. PDF revisions, layouts and completeness require
verification against the source before claiming benchmark conformance.



Run a supported scanner, preserve its benchmark score, and generate a searchable offline HTML report and structured JSON from one Python entry point. Python 3.9 or later. The script has no Python package dependencies.

## Offline audit

The repository and Python 3.9+ are sufficient to run the local baseline.
No scanner download, cloud service, account, Python package, or internet access
is needed after obtaining the repository. Runs read-only by default.

```sh
python3 cis_audit.py audit --out reports/local
```

On Windows, use `py -3 .\cis_audit.py audit --out .\reports\local`, or
double-click `Start-Windows.cmd` to open the report and optionally review fixes.
To open the report on macOS or Linux, add `--open`. The report and JSON
stay on the audited device. An unavailable setting is shown as unresolved.

| Local baseline | Coverage in this release |
| --- | --- |
| Windows | 16 configured or effective settings covering firewall profiles, Defender, SMB, credential storage, BitLocker, TPM, and Secure Boot. |
| Linux | 10 runtime kernel, network, and shadow-file permission checks. |
| macOS | 4 checks for FileVault, System Integrity Protection, Gatekeeper, and the application firewall. |

These are original hardening checks. The pass rate reflects those checks.
A complete CIS-profile audit, installed-app audits, and appliances require
additional assessment content and collectors. Controls that need human
judgment remain manual. Some local Windows reads need administrator
privileges. Run a read-only audit elevated if needed to fill those gaps.

## Quick start on Windows

Install Python 3.9 or later, open this folder, and double-click **Start-Windows.cmd**.
The local baseline opens a report in your browser and saves it under
`%USERPROFILE%\cis-audit-reports`. It runs the Windows baseline above. Three explicit registry settings
for SMB guest authentication, WDigest credentials, and saved Remote Desktop
passwords are eligible for guided remediation. Missing values remain unresolved because effective defaults can
differ by Windows release. This baseline has no CIS score.

Choose whether to review changes after the report opens. The script displays
the value and likely impact before asking for each approval. An administrator
prompt follows only when a change is selected. The elevated session repeats
the review, saves the original DWORD or records that it was absent, applies
the selected values, and generates a new report for the three remediable settings. Managed or unverified devices
require changes through their policy owner. On a local device, use the backups
in the `after/backups` folder to recover the previous values through your
approved change process. Before reversing a change, verify it has not since
been modified by another administrator or policy. To avoid any change, answer
no when asked to review.

To perform a full Windows CIS benchmark assessment, use the separately
licensed scanner workflow below or import compatible assessor output. Existing
free assessment tools include [Wazuh SCA](https://documentation.wazuh.com/current/user-manual/capabilities/sec-config-assessment/available-sca-policies.html)
for a managed endpoint fleet and OpenSCAP with compatible Linux profiles.
The source project ships original checks and a synthetic fixture. It does
not include every vendor benchmark or automatically resolve manual controls.

## Try the report

```sh
python3 cis_audit.py import examples/sample.xml --out reports/demo
```

On Windows, use `py -3` in place of `python3`. Open `reports/demo/report.html`. The example is synthetic and demonstrates a failed check, an unresolved check, a pass, and a rule outside scope.

## Audit a real system

| Target | Assessment path | Remediation |
| --- | --- | --- |
| Windows 10, Windows 11, Windows Server | Use a CIS-CAT Pro build and benchmark matching edition, release and role. The script launches interactive assessment on Windows; importing ARF also works. | Review report guidance and apply approved policy through the responsible GPO, Intune, or local policy owner. |
| Ubuntu 22.04 or 24.04 LTS | Use Canonical USG and import XML, or scan using OpenSCAP with compatible content. | OpenSCAP can generate a reviewable Bash plan for failed rules with fixes. For USG-owned content, use Canonical’s tailored fix workflow. |
| Other Linux distros | Use compatible OpenSCAP content for the exact distribution and release, or import an assessor export. | Same OpenSCAP workflow when compatible Bash fixes exist. |
| macOS, appliances, cloud, applications, and other targets | Assess with a platform-appropriate tool. Import results when that tool exports XCCDF 1.1 or 1.2 TestResult XML, including ARF. | Follow the platform owner's change workflow. |

### Windows 10

From an elevated terminal, use a trusted Windows CIS-CAT Pro Assessor package containing `Assessor-CLI.bat`. Select the matching Windows 10 benchmark and profile in its menu.

```powershell
py -3 .\cis_audit.py scan-windows --assessor-dir 'C:\Tools\CIS-CAT' --out .\reports\win10
```

If you use the CIS-CAT GUI or a different Assessor workflow, export the ARF XML and import it directly.

```powershell
py -3 .\cis_audit.py import 'C:\Assessments\win10-arf.xml' --out .\reports\win10-import
```

For domain-managed hosts, check policy precedence before changing a setting. Use `gpresult /h gpresult.html` to identify the applied policies, pilot changes in a test OU, and verify domain sign-in, remote access, and applications after policy refresh. Back up the affected GPO before editing. Pro requires SecureSuite membership. Confirm the benchmark and profile available in your entitled package.

### Ubuntu 22.04 or 24.04 with USG

Install [Canonical USG and the appropriate benchmark package](https://documentation.ubuntu.com/security/compliance/usg/). Choose Server or Workstation and the intended level. The XML report is written under `/var/lib/usg/`.

```sh
sudo usg audit cis_level1_server
sudo python3 cis_audit.py import /var/lib/usg/RESULT.xml --out reports/ubuntu
```

Replace `RESULT.xml` with the actual file identified by USG. Compare the report’s benchmark version to the PDF you intend to use. Canonical’s content package and the latest CIS PDF can differ in version.

### Linux with OpenSCAP

Install your distribution’s OpenSCAP scanner package. Get trusted, compatible SCAP content for your release. Use `oscap info /path/to/benchmark-ds.xml` to find the complete profile ID. Use a trusted local clone and private output path when running elevated.

```sh
sudo python3 cis_audit.py scan --content /path/to/benchmark-ds.xml \
  --profile PROFILE_ID --out reports/linux
```

The scan is read-only with respect to hardening settings. Add `--tailoring approved-tailoring.xml` for a local tailoring file. For an interactive remediation review, add `--review-fixes` to a fresh scan with a new output directory. The script displays likely impact areas, asks whether to generate the plan, and waits for typed approval tied to its SHA-256 digest before running the Bash bytes reviewed. It saves a fresh assessment under `after/` if execution returns, including on a nonzero Bash exit. A timeout or interruption can leave partial changes. Use a test host, snapshot or approved backups, a maintenance window, and working console access. Rollback is specific to the plan and host.

Generated fixes may include several changes or omit controls without a Bash fix. Review the actual script and compare it with the failed rule IDs. SSH restrictions can affect admin access, firewall changes can affect monitoring and traffic, and mount or authentication changes can affect service startup. Imported results can describe another host and only generate reports.

## Score and coverage

- **Scanner-reported score** preserves every scoring model, value, and maximum supplied in the result.
- **Evaluated pass rate** is `(pass + fixed) / (pass + fixed + fail)`. It is an unweighted percentage of result rows.
- **Result coverage** is `(pass + fixed + fail) / (all rows − notselected − notapplicable)`. Result instances are counted individually. If the denominator is zero the metric is unavailable.
- Compare the selected profile’s recommendation list with the report by **benchmark version, profile, and rule ID**. Track missing and manual recommendations separately, record dated evidence and exceptions, and have the owner review applicability. A complete checklist includes controls absent from the scan result and controls a person must verify.
- For an import containing multiple distinct result IDs, select one with `--result-id ID`. Reports and raw evidence can contain hostnames and sensitive configuration data. Keep them out of commits and control access to their output directories. Exit code 0 means a report was produced successfully, while the report contains the compliance outcome.

## Content and licensing

CIS publishes a [benchmark catalog](https://portal.cisecurity.org/benchmarks) covering operating systems, network devices, cloud services, databases, and applications. Obtain benchmark documents and machine-readable assessment content under the relevant [CIS terms](https://www.cisecurity.org/terms-of-use-for-non-member-cis-products) or your membership agreement. A PDF is the reference checklist. Automated scoring requires an assessment engine and checks for the target profile. This repository ships original code and a synthetic fixture. The code is Apache-2.0. Third-party content retains its own licensing.

## Development

```sh
python3 -m unittest discover -s tests -v
```

CI runs the parser and report tests plus a CLI smoke test on Windows, Linux, and macOS. Live assessment adapters require separately installed vendor tooling and suitable content. See [CIS-CAT CLI documentation](https://ciscat-assessor.docs.cisecurity.org/en/latest/CLI/) and the [OpenSCAP manual](https://static.open-scap.org/openscap-1.3/oscap_user_manual.html).

To publish the included Git history after authenticating with GitHub CLI, run `gh repo create cis-audit --private --source . --remote origin --push` from the repository root.

## Cisco IOS XE management assessment

Run `python cisco_audit.py --ssh auditor@switch.example.org` from the management network using a read-only account. The system OpenSSH client must already trust the verified switch host key and have a working default identity or agent key. Collection runs only `show version`, `show ip ssh`, and `show ip http server status`. It requires no Internet access. For a fully disconnected review, save these three outputs from one device into a UTF-8 text file and run `python cisco_audit.py --evidence switch.txt`. The HTML and JSON report include SSH protocol and plain HTTP status, remediation considerations, and the IOS XE release for manual advisory review. This collector has been tested against synthetic transcripts. IOS XR, NX-OS, and ASA need separate collectors.

The attached project's release inventory is indexed in `benchmark-scope.csv`. Each row identifies a requested release. Recommendation-level coverage remains unverified until the profile inventory, implemented checks, and target evidence have been reconciled.

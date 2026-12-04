"""Build an offline, evidence-backed review of a locally held benchmark PDF."""
import argparse
import hashlib
import html
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import webbrowser

BASE = Path(__file__).resolve().parent
HEAD = re.compile(r"(\d+(?:\.\d+)*)\s+(.+?)\s*\((Automated|Manual|Scored|Not Scored)\)", re.I)
PROFILE = re.compile(r"^[ \t]*Profile Applicability:[ \t]*$(.*?)^[ \t]*(?:Description|References):[ \t]*$", re.M | re.S)
SECTIONS = ("Audit", "Remediation", "Impact")


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def extract(text):
    pages = text.split("\f")
    rules = []
    ids = set()
    for number, page in enumerate(pages, 1):
        profiles = PROFILE.search(page)
        if profiles is None:
            if re.search(r"^\s*Profile Applicability:\s*$", page, re.M):
                raise ValueError(f"Unrecognized profile on PDF page {number}")
            continue
        heading = HEAD.fullmatch(" ".join(page[:profiles.start()].split()))
        if not heading or heading[1] in ids:
            raise ValueError(f"Unrecognized or duplicate recommendation on PDF page {number}")
        ids.add(heading[1])
        labels = [line.strip(" \t•●") for line in profiles[1].splitlines() if line.strip(" \t•●")]
        if not labels:
            raise ValueError(f"No profile on PDF page {number}")
        rules.append(dict(id=heading[1], title=heading[2], kind=heading[3], profiles=labels, page=number))
    if not rules:
        raise ValueError("No recognizable recommendation bodies found in this PDF.")
    for i, rule in enumerate(rules):
        end = rules[i+1]["page"] - 1 if i+1 < len(rules) else len(pages)
        sections = {}
        for page_number in range(rule["page"], end + 1):
            page = pages[page_number - 1]
            if re.match(r"\s*Appendix\b", page, re.I):
                break
            for key in SECTIONS:
                if re.search(r"^[ \t]*" + key + r":[ \t]*$", page, re.M):
                    sections.setdefault(key, page_number)
        rule["sections"] = sections
    return rules


def index_pdf(pdf):
    exe = shutil.which("pdftotext")
    if not exe:
        raise ValueError("This PDF has no bundled index. Index it once on a computer with "
                         "Poppler pdftotext installed. Copy the resulting private-index folder here.")
    result = subprocess.run([exe, "-layout", "-enc", "UTF-8", str(pdf.resolve()), "-"],
                            stdout=subprocess.PIPE, timeout=300, check=True)
    return extract(result.stdout.decode("utf-8"))


def local_metadata(benchmark_hash):
    mappings = json.loads((BASE / "linux_file_rules.json").read_text(encoding="utf-8"))
    pack = mappings.get(benchmark_hash)
    if not pack or platform.system() != "Linux":
        return {}
    release = {}
    for line in Path("/etc/os-release").read_text().splitlines():
        key, _, value = line.partition("=")
        release[key] = value.strip('"')
    if release.get("ID") not in pack["os"] or release.get("VERSION_ID", "").split(".")[0] != pack["major"]:
        return {}
    observations = {}
    for ident, path, exact in pack["files"]:
        try:
            s = os.lstat(path)
            mode = stat.S_IMODE(s.st_mode)
            evidence = f"{path} mode {mode:04o}, uid {s.st_uid}, gid {s.st_gid}"
            if not stat.S_ISREG(s.st_mode):
                observations[ident] = ("Pending", "Review file type. " + evidence)
                continue
            perms = mode == 0o644 if exact else mode & ~0o644 == 0
            passed = s.st_uid == s.st_gid == 0 and perms
            observations[ident] = ("Pass" if passed else "Fail", evidence)
        except OSError as err:
            observations[ident] = ("Pending", str(err))
    return observations


def choose(items, prompt):
    for i, item in enumerate(items, 1):
        print(f"{i:3}  {item}")
    index = int(input(prompt))
    if not 1 <= index <= len(items):
        raise ValueError("Selection outside the displayed list")
    return items[index-1]


def write_review(pdf, rules, target, profiles, observations, output):
    esc = lambda s: html.escape(str(s), quote=True)
    def link(page, label):
        return f'<a href="{esc(pdf.resolve().as_uri())}#page={page}" target="_blank" rel="noopener">{esc(label)} · p{page}</a>'
    rows = []
    for r in rules:
        if not set(profiles).intersection(r["profiles"]):
            continue
        status, evidence = observations.get(r["id"], ("Pending", ""))
        options = "".join(f'<option{" selected" if x == status else ""}>{x}</option>'
                          for x in ("Pending", "Pass", "Fail", "N/A"))
        links = [link(r["page"], "Recommendation")]
        for key in SECTIONS:
            if key in r["sections"]:
                links.append(link(r["sections"][key], key))
        impact = "" if "Impact" in r["sections"] else "<small>Impact needs a site-specific review.</small>"
        rows.append(f'<article data-scored="{int(r["kind"].lower() != "not scored")}"><h3>{esc(r["id"])} &nbsp; {esc(r["title"])}</h3>'
                    f'<small>{esc(r["kind"])} · {esc(", ".join(r["profiles"]))}</small><nav>{" &nbsp; ".join(links)}</nav>{impact}'
                    f'<label>Finding <select>{options}</select></label><label>Evidence or exclusion rationale'
                    f'<textarea>{esc(evidence)}</textarea></label><label>Change plan, dependencies, impact, rollback and retest'
                    f'<textarea></textarea></label></article>')
    if not rows:
        raise ValueError("No recommendations match the chosen profile labels.")
    template = (BASE / "review_template.html").read_text(encoding="utf-8")
    fields = dict(rows="".join(rows), target=esc(target), benchmark=esc(pdf.stem),
                  profiles=esc(", ".join(profiles)), digest=digest(pdf))
    output.parent.mkdir(exist_ok=True, parents=True)
    with output.open("x", encoding="utf-8") as stream:
        stream.write(re.sub(r"@@(\w+)@@", lambda m: fields[m[1]], template))


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder", nargs="?", type=Path, default=Path.home() / "Videos" / "cis")
    p.add_argument("--pdf", help="Exact filename within the folder")
    p.add_argument("--profile", action="append", help="Exact profile label. Repeat to combine labels.")
    p.add_argument("--target", help="Asset identifier. Omit for a prompted review.")
    p.add_argument("--local", action="store_true", help="Read supported file metadata on this host")
    p.add_argument("--out", type=Path)
    p.add_argument("--index-dir", type=Path, default=BASE / "private-index")
    p.add_argument("--index-only", action="store_true")
    args = p.parse_args(argv)
    files = sorted(path for path in args.folder.rglob("*") if path.is_file() and path.suffix.lower() == ".pdf")
    if not files:
        raise ValueError(f"No PDFs found under {args.folder}")
    if not args.index_only:
        matches = [f for f in files if f.name == args.pdf] if args.pdf else []
        if args.pdf and len(matches) != 1:
            raise ValueError("Expected exactly one PDF with the selected filename.")
        files = matches or [choose(files, "Benchmark number: ")]
    page_map = json.loads((BASE / "benchmark_pages.json").read_text(encoding="utf-8"))
    errors = 0
    for pdf in files:
        fingerprint = digest(pdf)
        cache = args.index_dir / (fingerprint + ".json")
        try:
            if cache.exists():
                rules = json.loads(cache.read_text(encoding="utf-8"))
            elif fingerprint in page_map and not args.index_only:
                rules = page_map[fingerprint]
                for rule in rules:
                    rule["title"] = "Open recommendation in source PDF"
            else:
                rules = index_pdf(pdf)
                args.index_dir.mkdir(parents=True, exist_ok=True)
                with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=args.index_dir, delete=False) as tmp:
                    json.dump(rules, tmp, ensure_ascii=False)
                os.replace(tmp.name, cache)
        except (ValueError, OSError, subprocess.SubprocessError) as err:
            print(f"{pdf.name}: {err}", file=sys.stderr)
            errors += 1
            continue
        print(f"{pdf.name} — {len(rules)} indexed recommendations")
        if args.index_only:
            continue
        labels = sorted({s for r in rules for s in r["profiles"]})
        if args.profile:
            profiles = args.profile
        else:
            print("Select all labels required by your benchmark profile definition, including inherited levels.")
            for i, label in enumerate(labels, 1):
                print(f"{i:3}  {label}")
            indexes = [int(x) for x in input("Profile numbers, comma separated: ").split(",")]
            if any(i < 1 or i > len(labels) for i in indexes):
                raise ValueError("Unknown profile number")
            profiles = [labels[i-1] for i in indexes]
        if set(profiles) - set(labels):
            raise ValueError("Unknown profile. Available labels: " + ", ".join(labels))
        target = platform.node() if args.local else args.target or input("Asset name or tenant ID: ").strip()
        if not target or (args.local and args.target):
            raise ValueError("Supply an asset identifier for manual review. --local uses the actual hostname.")
        observations = local_metadata(fingerprint) if args.local else {}
        output = args.out or Path(tempfile.mkdtemp(prefix="cis-review-")) / "review.html"
        write_review(pdf, rules, target, profiles, observations, output)
        print(output.resolve())
        if not args.out:
            webbrowser.open(output.resolve().as_uri())
    return int(bool(errors))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, EOFError, ValueError, subprocess.SubprocessError) as err:
        sys.exit(f"Review could not finish: {err}")

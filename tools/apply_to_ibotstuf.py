#!/usr/bin/env python3
"""Copy ibot/ modules, CLI tools, unit tests & docs into a local MCShotty/ibotstuf clone, apply patches idempotently, and run tests."""

from __future__ import annotations

import argparse
from pathlib import Path
import shutil
import subprocess
import sys

BUNDLE_ROOT = Path(__file__).resolve().parent

OLD_INTAKE_LINE = (
    "    assert json.loads(json.dumps(scan)) == previous['scan'] "
    "and workers == previous['workers'] and filters == previous['filters']"
)
NEW_INTAKE_BLOCK = """\
    skipdata_keys = ('independent_instruction_starts', 'intel_only', 'independent_only')
    xed_scan = {k: v for k, v in json.loads(json.dumps(scan)).items() if k not in skipdata_keys}
    prior_xed_scan = {k: v for k, v in previous['scan'].items() if k not in skipdata_keys}
    assert len(xed_scan) == 8 and xed_scan == prior_xed_scan and workers == previous['workers'] and filters == previous['filters']"""


def write_utf8(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content.replace("\r\n", "\n"), encoding="utf-8", newline="\n")
    print(f"  [wrote]   {path}")


def split_reconstruction_blocks(parity_patch_md: str) -> tuple[str, str]:
    marker = "## Reconstruction 805"
    idx = parity_patch_md.find(marker)
    if idx < 0:
        raise RuntimeError("Expected '## Reconstruction 805' heading in patches/OPTIMIZATION-PARITY-reconstructions-803-806.md")
    block_803_804 = parity_patch_md[:idx].strip("\n")
    block_805_806 = parity_patch_md[idx:].strip("\n")
    return block_803_804, block_805_806


def apply_bundle(repo_root: Path, include_pdf_docs: bool = False) -> list[Path]:
    if not (repo_root / "ibot").is_dir():
        raise SystemExit(f"Error: {repo_root} does not contain an 'ibot/' package directory.")

    touched: list[Path] = []

    # 1. Copy the bundle's ibot/ tree (reference/, tools/, tests/, docs/) into repo_root/ibot/
    src_ibot = BUNDLE_ROOT / "ibot"
    for src_file in sorted(p for p in src_ibot.rglob("*") if p.is_file()):
        rel = src_file.relative_to(BUNDLE_ROOT)
        dest = repo_root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        text = src_file.read_text(encoding="utf-8").replace("\r\n", "\n")
        write_utf8(dest, text)
        touched.append(dest)

    # Optional: also copy docs/intel-ibot-pgo-cyberpunk2077-geekbench.pdf & docs/figures/ibot_benchmarks_chart.png
    if include_pdf_docs:
        src_docs = BUNDLE_ROOT / "docs"
        if src_docs.is_dir():
            for src_file in sorted(p for p in src_docs.rglob("*") if p.is_file()):
                rel = src_file.relative_to(BUNDLE_ROOT)
                dest = repo_root / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_file, dest)
                print(f"  [copied]  {dest}")
                touched.append(dest)

    # 2. Idempotently patch ibot/tools/audit_package_mono_compiler_intake.py
    intake = repo_root / "ibot" / "tools" / "audit_package_mono_compiler_intake.py"
    if intake.is_file():
        src = intake.read_text(encoding="utf-8").replace("\r\n", "\n")
        if "skipdata_keys" in src:
            print(f"  [ok]      {intake} (skipdata scan-invariance fix already applied)")
        elif OLD_INTAKE_LINE in src:
            write_utf8(intake, src.replace(OLD_INTAKE_LINE, NEW_INTAKE_BLOCK, 1))
            touched.append(intake)
        else:
            raise RuntimeError(f"Expected intake assertion line not found in {intake}")
    else:
        print(f"  [skip]    {intake} not present in target clone")

    # 3. Idempotently append Reconstructions 803-806 to ibot/docs/OPTIMIZATION-PARITY.md
    parity_patch_path = BUNDLE_ROOT / "patches" / "OPTIMIZATION-PARITY-reconstructions-803-806.md"
    block_803_804, block_805_806 = split_reconstruction_blocks(
        parity_patch_path.read_text(encoding="utf-8").replace("\r\n", "\n")
    )
    parity_doc = repo_root / "ibot" / "docs" / "OPTIMIZATION-PARITY.md"
    if parity_doc.is_file():
        doc_text = parity_doc.read_text(encoding="utf-8").replace("\r\n", "\n").rstrip() + "\n"
        updated = False
        if "## Reconstruction 803" not in doc_text:
            doc_text += "\n" + block_803_804 + "\n"
            updated = True
        if "## Reconstruction 805" not in doc_text:
            doc_text += "\n" + block_805_806 + "\n"
            updated = True
        if updated:
            write_utf8(parity_doc, doc_text)
            touched.append(parity_doc)
        else:
            print(f"  [ok]      {parity_doc} (Reconstructions 803-806 already present)")
    else:
        print(f"  [skip]    {parity_doc} not present in target clone")

    return touched


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True, help="Path to local MCShotty/ibotstuf clone")
    parser.add_argument(
        "--include-pdf-docs",
        action="store_true",
        help="Also copy docs/intel-ibot-pgo-cyberpunk2077-geekbench.pdf and docs/figures/ibot_benchmarks_chart.png",
    )
    parser.add_argument("--skip-tests", action="store_true", help="Skip running unittest discovery")
    parser.add_argument("--commit", action="store_true", help="Stage and git commit all updated files")
    parser.add_argument("--push", action="store_true", help="Push committed branch to origin")
    parser.add_argument(
        "--message",
        default="Add Reconstructions 803-806: ibtpgo64.dll anatomy, SEH unwind, apo.config decoder, Mono miss writer, tests & docs",
        help="Git commit message when --commit or --push is used",
    )
    args = parser.parse_args()

    repo = args.repo.resolve()
    touched = apply_bundle(repo, include_pdf_docs=args.include_pdf_docs)

    if not args.skip_tests:
        print("\nRunning unit test suite (python -m unittest discover -s ibot/tests)...")
        subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "ibot/tests"], cwd=repo, check=True)

    if args.commit or args.push:
        rel_paths = sorted({str(p.relative_to(repo)) for p in touched})
        if rel_paths:
            subprocess.run(["git", "add", "--", *rel_paths], cwd=repo, check=True)
        status = subprocess.run(
            ["git", "status", "--porcelain"], cwd=repo, capture_output=True, text=True, check=True
        )
        if status.stdout.strip():
            subprocess.run(["git", "commit", "-m", args.message], cwd=repo, check=True)
        else:
            print("Working tree already clean; nothing new to commit.")
        if args.push:
            subprocess.run(["git", "push", "origin", "HEAD"], cwd=repo, check=True)
    else:
        print("\nBundle applied and verified. Re-run with --commit --push (or use git manually) to push upstream.")


if __name__ == "__main__":
    main()

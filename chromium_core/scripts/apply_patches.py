#!/usr/bin/env python3
# Copyright 2026 The Antidetect Chromium Authors
# SPDX-License-Identifier: BSD-3-Clause
"""Patch series verifier, dry-run checker, applier, and rollback tool for Chromium 158."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

DEFAULT_PATCHES_DIR = Path(__file__).resolve().parents[1] / "patches"

_DIFF_GIT_RE = re.compile(r"^diff --git a/(.+) b/(.+)$")
_HUNK_HEADER_RE = re.compile(
    r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$"
)


def parse_series_file(patches_dir: Path) -> tuple[list[str], list[str]]:
    """Parse `<patches_dir>/series`, ignoring blank lines and `#` comments.

    Returns `(entries, duplicate_entries)`.
    """
    series_path = Path(patches_dir) / "series"
    if not series_path.is_file():
        raise FileNotFoundError(f"series file not found: {series_path}")

    entries: list[str] = []
    seen: set[str] = set()
    duplicates: list[str] = []
    for raw_line in series_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line in seen:
            duplicates.append(line)
        else:
            seen.add(line)
        entries.append(line)
    return entries, duplicates


def parse_and_validate_patch(
    patch_path: Path,
    *,
    require_bsd_header: bool = True,
) -> dict[str, Any]:
    """Strictly parse a unified diff patch file and verify headers and hunk line counts."""
    path = Path(patch_path)
    errors: list[str] = []
    if not path.is_file():
        return {
            "patch": path.name,
            "path": str(path),
            "ok": False,
            "has_bsd_header": False,
            "targets": [],
            "hunk_count": 0,
            "errors": [f"patch file does not exist: {path}"],
        }

    lines = path.read_text(encoding="utf-8").splitlines()
    first_diff_idx = -1
    for idx, line in enumerate(lines):
        if line.startswith("diff --git "):
            first_diff_idx = idx
            break

    if first_diff_idx == -1:
        return {
            "patch": path.name,
            "path": str(path),
            "ok": False,
            "has_bsd_header": False,
            "targets": [],
            "hunk_count": 0,
            "errors": ["no 'diff --git' header found"],
        }

    preamble = "\n".join(lines[:first_diff_idx])
    has_bsd_header = "BSD-3-Clause" in preamble
    if require_bsd_header and not has_bsd_header:
        errors.append("missing BSD-3-Clause license header in patch preamble")

    targets: list[str] = []
    seen_targets: set[str] = set()
    total_hunks = 0

    i = first_diff_idx
    n = len(lines)
    while i < n:
        line = lines[i]
        m_diff = _DIFF_GIT_RE.match(line)
        if not m_diff:
            errors.append(
                f"line {i + 1}: expected 'diff --git a/... b/...', got {line!r}"
            )
            break

        old_path, new_path = m_diff.group(1), m_diff.group(2)
        target_path = new_path if new_path != "/dev/null" else old_path
        if target_path in seen_targets:
            errors.append(
                f"line {i + 1}: duplicate target path within patch: {target_path}"
            )
        else:
            seen_targets.add(target_path)
            targets.append(target_path)
        i += 1

        # Optional git extended headers before --- / +++
        saw_old_hdr = False
        saw_new_hdr = False
        is_new_file = False
        while i < n and not lines[i].startswith("diff --git "):
            cur = lines[i]
            if cur.startswith("new file mode "):
                is_new_file = True
                i += 1
                continue
            if cur.startswith(
                (
                    "deleted file mode ",
                    "old mode ",
                    "new mode ",
                    "index ",
                    "similarity index ",
                    "rename from ",
                    "rename to ",
                    "copy from ",
                    "copy to ",
                )
            ):
                i += 1
                continue
            if cur.startswith("--- "):
                expected_old = "/dev/null" if is_new_file else f"a/{old_path}"
                actual_old = cur[4:].strip()
                if actual_old != expected_old and not (
                    actual_old == "/dev/null" and is_new_file
                ):
                    errors.append(
                        f"line {i + 1}: expected '--- {expected_old}', got {cur!r}"
                    )
                saw_old_hdr = True
                i += 1
                continue
            if cur.startswith("+++ "):
                actual_new = cur[4:].strip()
                expected_new = f"b/{new_path}"
                if actual_new != expected_new and actual_new != "/dev/null":
                    errors.append(
                        f"line {i + 1}: expected '+++ {expected_new}', got {cur!r}"
                    )
                saw_new_hdr = True
                i += 1
                break
            break

        if not saw_old_hdr or not saw_new_hdr:
            errors.append(
                f"target {target_path}: missing unified diff '---'/'+++' headers"
            )
            # Advance to next diff --git
            while i < n and not lines[i].startswith("diff --git "):
                i += 1
            continue

        file_hunks = 0
        while i < n and not lines[i].startswith("diff --git "):
            hunk_line = lines[i]
            m_hunk = _HUNK_HEADER_RE.match(hunk_line)
            if not m_hunk:
                errors.append(
                    f"line {i + 1}: expected hunk header '@@ ... @@' for {target_path}, got {hunk_line!r}"
                )
                while i < n and not lines[i].startswith("diff --git "):
                    i += 1
                break

            expected_old_count = int(m_hunk.group(2)) if m_hunk.group(2) is not None else 1
            expected_new_count = int(m_hunk.group(4)) if m_hunk.group(4) is not None else 1
            hunk_start_line = i + 1
            i += 1

            actual_old_count = 0
            actual_new_count = 0
            while i < n:
                body_line = lines[i]
                if body_line.startswith("diff --git ") or body_line.startswith("@@ "):
                    break
                if body_line.startswith("\\ No newline at end of file"):
                    i += 1
                    continue
                if body_line.startswith("+"):
                    actual_new_count += 1
                elif body_line.startswith("-"):
                    actual_old_count += 1
                elif body_line.startswith(" "):
                    actual_old_count += 1
                    actual_new_count += 1
                else:
                    errors.append(
                        f"line {i + 1}: invalid hunk body prefix in {target_path}: {body_line!r}"
                    )
                    i += 1
                    break
                i += 1

            if actual_old_count != expected_old_count or actual_new_count != expected_new_count:
                errors.append(
                    f"line {hunk_start_line} ({target_path}): hunk line count mismatch: "
                    f"header says -{expected_old_count}/+{expected_new_count}, "
                    f"body has -{actual_old_count}/+{actual_new_count}"
                )
            file_hunks += 1
            total_hunks += 1

        if file_hunks == 0:
            errors.append(f"target {target_path}: file diff contains zero hunks")

    return {
        "patch": path.name,
        "path": str(path),
        "ok": len(errors) == 0,
        "has_bsd_header": has_bsd_header,
        "targets": targets,
        "hunk_count": total_hunks,
        "errors": errors,
    }


def verify_series(
    patches_dir: Path,
    *,
    require_bsd_header: bool = True,
) -> dict[str, Any]:
    """Validate `series` integrity, patch syntax/hunk counts, orphans, and target uniqueness."""
    pdir = Path(patches_dir)
    errors: list[str] = []
    try:
        entries, duplicate_entries = parse_series_file(pdir)
    except FileNotFoundError as exc:
        return {
            "ok": False,
            "mode": "verify-series",
            "patches_dir": str(pdir),
            "series_count": 0,
            "total_hunks": 0,
            "total_targets": 0,
            "patches": [],
            "orphan_patches": [],
            "duplicate_entries": [],
            "duplicate_targets": [],
            "errors": [str(exc)],
        }

    if not entries:
        errors.append("series file contains no patch entries")
    if duplicate_entries:
        errors.append(f"duplicate entries in series: {duplicate_entries}")

    listed_set = set(entries)
    orphan_patches = sorted(
        p.name for p in pdir.glob("*.patch") if p.name not in listed_set
    )
    if orphan_patches:
        errors.append(f"orphan patch files not listed in series: {orphan_patches}")

    patch_results: list[dict[str, Any]] = []
    target_owners: dict[str, list[str]] = {}
    total_hunks = 0
    for entry in entries:
        res = parse_and_validate_patch(
            pdir / entry,
            require_bsd_header=require_bsd_header,
        )
        patch_results.append(res)
        total_hunks += int(res["hunk_count"])
        if not res["ok"]:
            for err in res["errors"]:
                errors.append(f"{entry}: {err}")
        for target in res["targets"]:
            target_owners.setdefault(target, []).append(entry)

    duplicate_targets = [
        {"target": target, "patches": owners}
        for target, owners in sorted(target_owners.items())
        if len(owners) > 1
    ]
    if duplicate_targets:
        errors.append(
            "duplicate target paths across patches: "
            + ", ".join(f"{d['target']} ({', '.join(d['patches'])})" for d in duplicate_targets)
        )

    return {
        "ok": len(errors) == 0,
        "mode": "verify-series",
        "patches_dir": str(pdir),
        "series_count": len(entries),
        "total_hunks": total_hunks,
        "total_targets": len(target_owners),
        "patches": patch_results,
        "orphan_patches": orphan_patches,
        "duplicate_entries": duplicate_entries,
        "duplicate_targets": duplicate_targets,
        "errors": errors,
    }


def _run_git_apply(
    chromium_src: Path,
    patch_paths: list[Path],
    *,
    check: bool = False,
    reverse: bool = False,
) -> subprocess.CompletedProcess[str]:
    cmd = ["git", "-C", str(chromium_src), "apply"]
    if check:
        cmd.append("--check")
    if reverse:
        cmd.append("-R")
    cmd.extend(str(p.resolve()) for p in patch_paths)
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def _validate_chromium_src(chromium_src: Path) -> str | None:
    src = Path(chromium_src)
    if not src.is_dir():
        return f"chromium source directory does not exist: {src}"
    return None


def dry_run_patches(
    patches_dir: Path,
    chromium_src: Path,
    *,
    require_bsd_header: bool = True,
) -> dict[str, Any]:
    """Check whether all patches in `series` apply cleanly via `git apply --check`."""
    pdir = Path(patches_dir)
    src = Path(chromium_src)
    src_err = _validate_chromium_src(src)
    if src_err:
        return {
            "ok": False,
            "mode": "dry-run",
            "patches_dir": str(pdir),
            "chromium_src": str(src),
            "checked": [],
            "conflicts": [{"patch": "", "returncode": 2, "stderr": src_err}],
        }

    verification = verify_series(pdir, require_bsd_header=require_bsd_header)
    if not verification["ok"]:
        return {
            "ok": False,
            "mode": "dry-run",
            "patches_dir": str(pdir),
            "chromium_src": str(src),
            "checked": [],
            "conflicts": [
                {"patch": "series", "returncode": 1, "stderr": "; ".join(verification["errors"])}
            ],
        }

    entries, _ = parse_series_file(pdir)
    patch_paths = [pdir / e for e in entries]
    cumulative = _run_git_apply(src, patch_paths, check=True)
    if cumulative.returncode == 0:
        return {
            "ok": True,
            "mode": "dry-run",
            "patches_dir": str(pdir),
            "chromium_src": str(src),
            "checked": entries,
            "conflicts": [],
        }

    # Pinpoint exact failing patches cumulatively
    conflicts: list[dict[str, Any]] = []
    passed_prefix: list[Path] = []
    checked_ok: list[str] = []
    for entry, ppath in zip(entries, patch_paths):
        trial = _run_git_apply(src, [*passed_prefix, ppath], check=True)
        if trial.returncode == 0:
            passed_prefix.append(ppath)
            checked_ok.append(entry)
        else:
            conflicts.append(
                {
                    "patch": entry,
                    "returncode": trial.returncode,
                    "stderr": trial.stderr.strip(),
                }
            )
    return {
        "ok": False,
        "mode": "dry-run",
        "patches_dir": str(pdir),
        "chromium_src": str(src),
        "checked": checked_ok,
        "conflicts": conflicts,
    }


def apply_patches(
    patches_dir: Path,
    chromium_src: Path,
    *,
    require_bsd_header: bool = True,
) -> dict[str, Any]:
    """Apply patches in series order with automatic rollback on partial failure."""
    pdir = Path(patches_dir)
    src = Path(chromium_src)
    src_err = _validate_chromium_src(src)
    if src_err:
        return {
            "ok": False,
            "mode": "apply",
            "patches_dir": str(pdir),
            "chromium_src": str(src),
            "applied": [],
            "failed_patch": None,
            "stderr": src_err,
            "rolled_back": [],
            "rollback_errors": [],
        }

    verification = verify_series(pdir, require_bsd_header=require_bsd_header)
    if not verification["ok"]:
        return {
            "ok": False,
            "mode": "apply",
            "patches_dir": str(pdir),
            "chromium_src": str(src),
            "applied": [],
            "failed_patch": "series",
            "stderr": "; ".join(verification["errors"]),
            "rolled_back": [],
            "rollback_errors": [],
        }

    entries, _ = parse_series_file(pdir)
    applied: list[str] = []
    for entry in entries:
        ppath = pdir / entry
        proc = _run_git_apply(src, [ppath], check=False, reverse=False)
        if proc.returncode == 0:
            applied.append(entry)
            continue

        # Partial failure: roll back all previously applied patches in reverse order.
        rolled_back: list[str] = []
        rollback_errors: list[dict[str, Any]] = []
        for prev_entry in reversed(applied):
            rev = _run_git_apply(src, [pdir / prev_entry], check=False, reverse=True)
            if rev.returncode == 0:
                rolled_back.append(prev_entry)
            else:
                rollback_errors.append(
                    {
                        "patch": prev_entry,
                        "returncode": rev.returncode,
                        "stderr": rev.stderr.strip(),
                    }
                )
        return {
            "ok": False,
            "mode": "apply",
            "patches_dir": str(pdir),
            "chromium_src": str(src),
            "applied": [],
            "failed_patch": entry,
            "returncode": proc.returncode,
            "stderr": proc.stderr.strip(),
            "rolled_back": rolled_back,
            "rollback_errors": rollback_errors,
        }

    return {
        "ok": True,
        "mode": "apply",
        "patches_dir": str(pdir),
        "chromium_src": str(src),
        "applied": applied,
        "failed_patch": None,
        "stderr": "",
        "rolled_back": [],
        "rollback_errors": [],
    }


def rollback_patches(
    patches_dir: Path,
    chromium_src: Path,
) -> dict[str, Any]:
    """Revert patches in reverse `series` order via `git apply -R`."""
    pdir = Path(patches_dir)
    src = Path(chromium_src)
    src_err = _validate_chromium_src(src)
    if src_err:
        return {
            "ok": False,
            "mode": "rollback",
            "patches_dir": str(pdir),
            "chromium_src": str(src),
            "rolled_back": [],
            "errors": [{"patch": "", "returncode": 2, "stderr": src_err}],
        }

    try:
        entries, _ = parse_series_file(pdir)
    except FileNotFoundError as exc:
        return {
            "ok": False,
            "mode": "rollback",
            "patches_dir": str(pdir),
            "chromium_src": str(src),
            "rolled_back": [],
            "errors": [{"patch": "series", "returncode": 1, "stderr": str(exc)}],
        }

    rolled_back: list[str] = []
    errors: list[dict[str, Any]] = []
    for entry in reversed(entries):
        ppath = pdir / entry
        if not ppath.is_file():
            errors.append(
                {"patch": entry, "returncode": 1, "stderr": f"missing patch file: {ppath}"}
            )
            continue
        rev = _run_git_apply(src, [ppath], check=False, reverse=True)
        if rev.returncode == 0:
            rolled_back.append(entry)
        else:
            errors.append(
                {"patch": entry, "returncode": rev.returncode, "stderr": rev.stderr.strip()}
            )

    return {
        "ok": len(errors) == 0,
        "mode": "rollback",
        "patches_dir": str(pdir),
        "chromium_src": str(src),
        "rolled_back": rolled_back,
        "errors": errors,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify, dry-run, apply, or roll back Chromium 158 antidetect patches."
    )
    parser.add_argument(
        "--patches-dir",
        type=Path,
        default=DEFAULT_PATCHES_DIR,
        help="Directory containing `series` and `.patch` files.",
    )
    parser.add_argument(
        "--chromium-src",
        type=Path,
        default=None,
        help="Path to Chromium `src/` checkout (required for --dry-run/--apply/--rollback).",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--verify-series",
        action="store_true",
        help="Validate `series` integrity, unified diff syntax, hunk counts, and target uniqueness.",
    )
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="Verify patches apply cleanly with `git apply --check`.",
    )
    mode.add_argument(
        "--apply",
        action="store_true",
        help="Apply patches in `series` order with automatic rollback on failure.",
    )
    mode.add_argument(
        "--rollback",
        action="store_true",
        help="Revert patches in reverse `series` order via `git apply -R`.",
    )
    parser.add_argument(
        "--allow-missing-bsd-header",
        action="store_true",
        help="Skip BSD-3-Clause preamble check (useful for synthetic test fixtures).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print structured JSON result to stdout.",
    )
    return parser


def _format_human(result: dict[str, Any]) -> str:
    mode = result.get("mode", "unknown")
    status = "PASS" if result.get("ok") else "FAIL"
    lines = [f"[apply_patches:{mode}] {status}"]
    if mode == "verify-series":
        lines.append(
            f"  series={result.get('series_count')} targets={result.get('total_targets')} "
            f"hunks={result.get('total_hunks')}"
        )
        for err in result.get("errors", []):
            lines.append(f"  ERROR: {err}")
    elif mode == "dry-run":
        lines.append(f"  checked={len(result.get('checked', []))}")
        for conflict in result.get("conflicts", []):
            lines.append(f"  CONFLICT ({conflict['patch']}): {conflict['stderr']}")
    elif mode == "apply":
        if result.get("ok"):
            lines.append(f"  applied={len(result.get('applied', []))} patches")
        else:
            lines.append(
                f"  FAILED ({result.get('failed_patch')}): {result.get('stderr')}"
            )
            lines.append(f"  rolled_back={result.get('rolled_back')}")
    elif mode == "rollback":
        lines.append(f"  rolled_back={len(result.get('rolled_back', []))} patches")
        for err in result.get("errors", []):
            lines.append(f"  ERROR ({err['patch']}): {err['stderr']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    require_bsd = not args.allow_missing_bsd_header

    if args.verify_series:
        result = verify_series(args.patches_dir, require_bsd_header=require_bsd)
    else:
        if args.chromium_src is None:
            parser.error("--chromium-src is required for --dry-run, --apply, and --rollback")
        if args.dry_run:
            result = dry_run_patches(
                args.patches_dir,
                args.chromium_src,
                require_bsd_header=require_bsd,
            )
        elif args.apply:
            result = apply_patches(
                args.patches_dir,
                args.chromium_src,
                require_bsd_header=require_bsd,
            )
        else:
            result = rollback_patches(args.patches_dir, args.chromium_src)

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(_format_human(result))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Scan the reviewed source lockfile inventory with pinned Trivy and evaluate it."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import evaluate_trivy
import weekly_inventory
import weekly_status

EVALUATOR = SCRIPT_DIR / "evaluate_trivy.py"
INVENTORY = SCRIPT_DIR / "inventory.json"
DEFAULT_REGISTER = ".security/vulnerabilities.json"
TRIVY_IMAGE_PATTERN = re.compile(
    r"^[a-z0-9][a-z0-9._/-]*(?::[A-Za-z0-9_][A-Za-z0-9._-]*)?@sha256:[0-9a-f]{64}$"
)
FATAL_GLOBAL_STAGES = {
    "source_revision_unavailable",
    "source_revision_mismatch",
    "source_worktree_dirty",
    "register_invalid",
    "scanner_image_unpinned",
    "scanner_runtime_missing",
}


def sanitize_line(value, limit=600):
    text = str(value)
    text = "".join(
        char if 0x20 <= ord(char) < 0x7F else " " for char in text
    )
    text = " ".join(text.split())
    return text[:limit]


def resolve_runtime(preference):
    if preference == "auto":
        candidate = shutil.which("podman") or shutil.which("docker")
        return candidate
    return shutil.which(preference)


def valid_trivy_image(image):
    return isinstance(image, str) and bool(TRIVY_IMAGE_PATTERN.fullmatch(image))


def prepare_scan_dir(temp_root, scan_root):
    temp_resolved = temp_root.resolve()
    scan_resolved = scan_root.resolve()
    if not scan_resolved.is_relative_to(temp_resolved) or scan_resolved == temp_resolved:
        raise OSError("scan directory must be a child of the job temp root")
    if scan_root.exists():
        shutil.rmtree(scan_root)
    source_dir = scan_root / "source"
    work_dir = scan_root / "work"
    reports_dir = scan_root / "reports"
    source_dir.mkdir(parents=True)
    work_dir.mkdir(parents=True)
    reports_dir.mkdir(parents=True)
    return source_dir, work_dir, reports_dir


def stage_subject(source_dir, subject):
    target = source_dir / subject["path"]
    if not target.resolve().is_relative_to(source_dir.resolve()):
        raise OSError("subject path escapes the scan staging root")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(subject["bytes"])
    if hashlib.sha256(target.read_bytes()).hexdigest() != subject["sha256"]:
        raise OSError("staged lockfile digest changed")
    return target


def scanner_command(
    runtime,
    image,
    source_dir,
    work_dir,
    reports_dir,
    cache_dir,
    subject,
    report_path,
):
    command = [
        runtime,
        "run",
        "--rm",
        "--volume",
        f"{source_dir}:/source:ro",
        "--volume",
        f"{work_dir}:/work:rw",
        "--volume",
        f"{reports_dir}:/reports:rw",
        "--volume",
        f"{cache_dir}:/cache:rw",
        "--workdir",
        "/work",
        "--env",
        "TRIVY_CACHE_DIR=/cache",
        image,
        "fs",
        "--config",
        "",
        "--ignorefile",
        "",
        "--secret-config",
        "",
        "--skip-vex-repo-update",
        "--skip-version-check",
        "--disable-telemetry",
        "--scanners",
        "vuln",
        "--no-progress",
        "--format",
        "json",
        "--output",
        f"/reports/{report_path.name}",
    ]
    if subject["include_dev"]:
        command.append("--include-dev-deps")
    command.append(f"/source/{subject['path']}")
    return command


def verify_report_coverage(report_path, subject, scan_name):
    try:
        report = evaluate_trivy.read_json(report_path, "Trivy report")
    except evaluate_trivy.InputError:
        return None, 0, "report_invalid", "report is missing or is not valid UTF-8 JSON"
    if not isinstance(report, dict):
        return None, 0, "report_invalid", "report root is not an object"
    if report.get("ArtifactName") != scan_name:
        return None, 0, "report_invalid", "report ArtifactName does not match the staged lockfile path"
    results = report.get("Results")
    if results is None:
        return None, 0, "coverage_missing", "report has no Results for the lockfile"
    if not isinstance(results, list):
        return None, 0, "report_invalid", "report Results is not an array"
    if any(not isinstance(item, dict) for item in results):
        return None, 0, "report_invalid", "report Results contains a non-object entry"
    matching = [
        item
        for item in results
        if item.get("Type") == subject["trivy_type"]
        and item.get("Target") == subject["trivy_target"]
    ]
    if not matching:
        return None, 0, "coverage_missing", "no Trivy result for the expected language ecosystem and target"
    packages = 0
    for item in matching:
        entries = item.get("Packages")
        if not isinstance(entries, list):
            return None, 0, "coverage_missing", "expected ecosystem result has no package inventory"
        packages += len(entries)
    if packages < 1:
        return None, 0, "coverage_missing", "expected ecosystem result has zero parsed packages"
    return report, packages, None, None


def evaluate_subject(subject, report_path, triage_path, register_path, scan_name):
    subject_id = f"source@{subject['commit']}:{subject['path']}@sha256:{subject['sha256']}"
    command = [
        sys.executable,
        str(EVALUATOR),
        "--report",
        str(report_path),
        "--register",
        str(register_path),
        "--artifact",
        subject["artifact"],
        "--subject",
        subject_id,
        "--scan-name",
        scan_name,
        "--output",
        str(triage_path),
    ]
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, "evaluation_failed", f"cannot run canonical evaluator: {exc}"
    if result.returncode not in (0, 1):
        return (
            None,
            "evaluation_failed",
            sanitize_line(result.stderr or result.stdout or "canonical evaluator exited operatively"),
        )
    try:
        findings = evaluate_trivy.read_json(triage_path, "triage result")
    except evaluate_trivy.InputError:
        return None, "evaluation_failed", "evaluator did not produce a readable triage result"
    if not isinstance(findings, list):
        return None, "evaluation_failed", "triage result is not an array"
    attention = []
    for item in findings:
        if not isinstance(item, dict) or type(item.get("attention")) is not bool:
            return None, "evaluation_failed", "triage result contains an invalid finding entry"
        if item["attention"]:
            if item.get("severity") not in {"HIGH", "CRITICAL"}:
                return None, "evaluation_failed", "triage attention entry has an unexpected severity"
            attention.append(item)
    if result.returncode == 1 and not attention:
        return None, "evaluation_failed", "evaluator exited 1 without a verified attention finding"
    if result.returncode == 0 and attention:
        return None, "evaluation_failed", "evaluator exited 0 with an attention finding"
    high = sum(1 for item in attention if item["severity"] == "HIGH")
    critical = sum(1 for item in attention if item["severity"] == "CRITICAL")
    return (high, critical), None, None


def check_register(repo_root, register_path):
    try:
        if register_path.is_symlink() or not register_path.is_file():
            return False, "exception register is missing or is a symbolic link"
        resolved = register_path.resolve(strict=True)
        if not resolved.is_relative_to(repo_root.resolve()):
            return False, "exception register is outside the repository"
        register = evaluate_trivy.read_json(register_path, "exception register")
        evaluate_trivy.exception_lookup(register)
    except OSError:
        return False, "exception register cannot be read"
    except evaluate_trivy.InputError as exc:
        return False, sanitize_line(str(exc))
    return True, None


def subject_from_error(base, stage):
    return weekly_status.make_subject(
        artifact=base["artifact"],
        ecosystem=base["ecosystem"],
        path=base["path"],
        sha256=base.get("sha256"),
        status="error",
        error_stage=stage,
    )


def log_detail(details, message):
    safe = sanitize_line(message)
    details.append(safe)
    print(f"weekly-monitoring: {safe}", file=sys.stderr)


def render_summary(status):
    lines = [
        f"Weekly vulnerability scan for `{status['branch_ref']}` at `{status['commit']}`",
        "",
        f"- Scan completed: {'yes' if status['scan_completed'] else 'no'}",
        f"- Operational failure: {'yes' if status['operational_failure'] else 'no'}",
        f"- Actionable HIGH/CRITICAL findings: {status['actionable_findings']}",
    ]
    if status["failure_stages"]:
        lines.append(
            "- Failure stages: "
            + ", ".join(f"`{stage}`" for stage in status["failure_stages"])
        )
    if status["subjects"]:
        lines.extend(
            [
                "",
                "| Artifact | Lockfile | SHA-256 | Status | Packages | Actionable | Failure |",
                "| --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for subject in status["subjects"]:
            digest = subject["sha256"] or "unavailable"
            lines.append(
                f"| `{subject['artifact']}` | `{subject['path']}` | `{digest}` | "
                f"`{subject['status']}` | {subject['packages_scanned']} | "
                f"{subject['actionable_findings']} | "
                f"{('`' + subject['error_stage'] + '`') if subject['error_stage'] else 'none'} |"
            )
    return "\n".join(lines) + "\n"


def write_status(status, status_output, details):
    rendered = json.dumps(status, sort_keys=True, separators=(",", ":")) + "\n"
    summary = render_summary(status)
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        try:
            with open(step_summary, "a", encoding="utf-8") as handle:
                handle.write(summary + "\n")
        except OSError as exc:
            log_detail(details, f"cannot append step summary: {sanitize_line(exc)}")
    if status_output is not None:
        try:
            status_output.parent.mkdir(parents=True, exist_ok=True)
            status_output.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            log_detail(details, f"cannot write sanitized status: {sanitize_line(exc)}")
            return False
    print(summary, end="")
    return True


def run_scan(args):
    details = []
    branch_ref = args.branch_ref
    if not weekly_status.is_valid_branch_ref(branch_ref):
        log_detail(details, "branch ref is not a canonical refs/heads branch name")
        return None, details, 2
    temp_root = Path(args.temp_root or os.environ.get("RUNNER_TEMP") or tempfile.gettempdir())
    temp_root.mkdir(parents=True, exist_ok=True)
    cache_dir = Path(args.cache_dir) if args.cache_dir else temp_root / "weekly-trivy-cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    repo_root = Path(args.repo_root).resolve()
    inventory_path = Path(args.inventory)
    register_path = repo_root / DEFAULT_REGISTER if args.register is None else Path(args.register)
    if not register_path.is_absolute():
        register_path = repo_root / register_path

    try:
        inventory = weekly_inventory.load_inventory(inventory_path)
    except weekly_inventory.InventoryError as exc:
        log_detail(details, f"inventory_invalid: {exc}")
        commit = None
        if weekly_status.is_valid_commit(args.expected_commit):
            commit = args.expected_commit
        else:
            try:
                commit = weekly_inventory.current_commit(repo_root)
            except weekly_inventory.InventoryError:
                commit = "0" * 40
        status = weekly_status.build_status(
            branch_ref, commit, [], ["inventory_invalid"]
        )
        return status, details, 1

    verified = weekly_inventory.verify_inventory(
        repo_root,
        inventory,
        expected_commit=args.expected_commit if args.expected_commit else None,
    )
    for message in verified["details"]:
        log_detail(details, message)
    commit = verified["commit"]
    if commit is None:
        if weekly_status.is_valid_commit(args.expected_commit):
            commit = args.expected_commit
        else:
            log_detail(details, "source_revision_unavailable: cannot bind scan to a commit")
            return None, details, 1

    subject_results = []
    base_by_artifact = {}
    for subject in inventory["source_subjects"]:
        base_by_artifact[subject["artifact"]] = subject
    for error in verified["subject_errors"]:
        base = base_by_artifact[error["artifact"]]
        subject_results.append(subject_from_error(base, error["error_stage"]))

    loaded = verified["loaded"]
    global_errors = list(verified["global_errors"])
    fatal = [stage for stage in global_errors if stage in FATAL_GLOBAL_STAGES]

    if not fatal:
        register_ok, register_detail = check_register(repo_root, register_path)
        if not register_ok:
            global_errors.append("register_invalid")
            fatal.append("register_invalid")
            log_detail(details, f"register_invalid: {register_detail}")
        if not valid_trivy_image(args.trivy_image):
            global_errors.append("scanner_image_unpinned")
            fatal.append("scanner_image_unpinned")
            log_detail(details, "scanner_image_unpinned: Trivy image must include an exact sha256 digest")
        runtime = resolve_runtime(args.container_runtime)
        if runtime is None:
            global_errors.append("scanner_runtime_missing")
            fatal.append("scanner_runtime_missing")
            log_detail(details, "scanner_runtime_missing: neither podman nor docker is available")
    else:
        runtime = None

    if fatal:
        first_fatal = sorted(set(fatal))[0]
        for subject in loaded:
            subject_results.append(subject_from_error(subject, first_fatal))
        status = weekly_status.build_status(
            branch_ref, commit, subject_results, global_errors
        )
        return status, details, weekly_status.exit_code(status)

    try:
        source_dir, work_dir, reports_dir = prepare_scan_dir(
            temp_root, temp_root / "weekly-scan"
        )
    except OSError as exc:
        global_errors.append("inventory_scan_root_invalid")
        log_detail(details, f"inventory_scan_root_invalid: {sanitize_line(exc)}")
        for subject in loaded:
            subject_results.append(
                subject_from_error(subject, "inventory_scan_root_invalid")
            )
        status = weekly_status.build_status(
            branch_ref, commit, subject_results, global_errors
        )
        return status, details, weekly_status.exit_code(status)

    for index, subject in enumerate(loaded):
        base = {
            "artifact": subject["artifact"],
            "ecosystem": subject["ecosystem"],
            "path": subject["path"],
        }
        try:
            stage_subject(source_dir, subject)
        except OSError as exc:
            log_detail(details, f"staging_failed: {subject['path']}: {sanitize_line(exc)}")
            subject_results.append(subject_from_error(subject, "staging_failed"))
            continue
        report_path = reports_dir / f"report-{index:02d}.json"
        triage_path = reports_dir / f"triage-{index:02d}.json"
        scan_name = f"/source/{subject['path']}"
        command = scanner_command(
            runtime,
            args.trivy_image,
            source_dir,
            work_dir,
            reports_dir,
            cache_dir,
            subject,
            report_path,
        )
        try:
            scan = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=args.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            log_detail(details, f"scanner_failed: {subject['path']}: Trivy timed out")
            subject_results.append(subject_from_error(subject, "scanner_failed"))
            continue
        except OSError as exc:
            log_detail(details, f"scanner_failed: {subject['path']}: {sanitize_line(exc)}")
            subject_results.append(subject_from_error(subject, "scanner_failed"))
            continue
        if scan.returncode != 0:
            raw_output = scan.stderr or scan.stdout or "Trivy exited nonzero"
            output = sanitize_line(raw_output[-800:])
            log_detail(details, f"scanner_failed: {subject['path']}: {output}")
            subject_results.append(subject_from_error(subject, "scanner_failed"))
            continue
        _, packages, coverage_stage, coverage_detail = verify_report_coverage(
            report_path, subject, scan_name
        )
        if coverage_stage is not None:
            log_detail(details, f"{coverage_stage}: {subject['path']}: {coverage_detail}")
            subject_results.append(subject_from_error(subject, coverage_stage))
            continue
        evaluation, eval_stage, eval_detail = evaluate_subject(
            {
                **subject,
                "commit": commit,
            },
            report_path,
            triage_path,
            register_path,
            scan_name,
        )
        if eval_stage is not None:
            log_detail(details, f"{eval_stage}: {subject['path']}: {eval_detail}")
            subject_results.append(subject_from_error(subject, eval_stage))
            continue
        high, critical = evaluation
        actionable = high + critical
        subject_results.append(
            weekly_status.make_subject(
                artifact=subject["artifact"],
                ecosystem=subject["ecosystem"],
                path=subject["path"],
                sha256=subject["sha256"],
                status="findings" if actionable else "clean",
                packages_scanned=packages,
                actionable_findings=actionable,
                high=high,
                critical=critical,
                error_stage=None,
            )
        )

    status = weekly_status.build_status(
        branch_ref, commit, subject_results, global_errors
    )
    return status, details, weekly_status.exit_code(status)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", required=True, type=Path)
    parser.add_argument("--inventory", type=Path, default=INVENTORY)
    parser.add_argument("--register", type=Path, default=None)
    parser.add_argument("--trivy-image", required=True)
    parser.add_argument("--branch-ref", required=True)
    parser.add_argument("--expected-commit", default=None)
    parser.add_argument("--temp-root", default=None)
    parser.add_argument("--cache-dir", default=None)
    parser.add_argument(
        "--container-runtime",
        choices=("auto", "podman", "docker"),
        default="auto",
    )
    parser.add_argument("--timeout-seconds", type=int, default=300)
    parser.add_argument("--status-output", type=Path, required=True)
    args = parser.parse_args(argv)
    if not args.inventory.is_absolute():
        args.inventory = Path(args.repo_root) / args.inventory
    status, details, status_code = run_scan(args)
    if status is None:
        return 1
    if not write_status(status, args.status_output, details):
        return 1
    return status_code


if __name__ == "__main__":
    sys.exit(main())

"""Schema and builders for the sanitized weekly vulnerability status."""

import re

STATUS_SCHEMA_VERSION = 1

STATUS_FIELDS = {
    "schema",
    "branch_ref",
    "commit",
    "scan_completed",
    "vulnerabilities_found",
    "operational_failure",
    "actionable_findings",
    "subjects",
    "failure_stages",
}

SUBJECT_FIELDS = {
    "artifact",
    "ecosystem",
    "path",
    "sha256",
    "status",
    "packages_scanned",
    "actionable_findings",
    "high",
    "critical",
    "error_stage",
}

ECOSYSTEMS = {"pnpm", "cargo"}
SUBJECT_STATUSES = {"clean", "findings", "error"}

FAILURE_STAGES = {
    "inventory_invalid": "the reviewed inventory could not be loaded or validated",
    "inventory_missing_tracked_lockfile": "an inventoried lockfile is missing from the scanned commit",
    "inventory_missing_tracked_manifest": "an inventoried manifest is missing from the scanned commit",
    "inventory_invalid_lockfile": "an inventoried lockfile is unreadable or has an unexpected format",
    "inventory_unreviewed_tracked_lockfile": "a tracked lockfile is not classified in the reviewed inventory",
    "inventory_excluded_missing": "a lockfile listed as excluded is missing from the scanned commit",
    "inventory_symlink_rejected": "an inventoried lockfile is a symbolic link",
    "inventory_scan_root_invalid": "the scan staging directory could not be prepared",
    "source_revision_unavailable": "the scanned commit could not be resolved",
    "source_revision_mismatch": "the checkout commit does not match the event commit",
    "source_worktree_dirty": "an inventoried lockfile or manifest differs from the scanned commit",
    "register_invalid": "the exception register is invalid",
    "scanner_image_unpinned": "the Trivy image is not pinned by sha256 digest",
    "scanner_runtime_missing": "no compatible container runtime is available",
    "staging_failed": "the verified lockfile could not be staged",
    "scanner_failed": "Trivy could not complete the scan",
    "report_invalid": "Trivy did not produce a valid JSON report",
    "coverage_missing": "the report did not cover the expected ecosystem and packages",
    "evaluation_failed": "the canonical evaluator failed or returned unverified findings",
    "published_artifacts_not_implemented": "published artifact entries are present but this source-only slice has no artifact scanner",
    "scan_job_failed_before_status": "the scan job failed before publishing sanitized status",
    "scan_job_failed_after_status": "the scan job failed after publishing status",
}

BRANCH_REF_PATTERN = re.compile(r"^refs/heads/[A-Za-z0-9._/-]+$")
ARTIFACT_PATTERN = re.compile(r"^[a-z0-9][a-z0-9/_-]*$")
RELATIVE_PATH_PATTERN = re.compile(r"^[A-Za-z0-9._/-]+$")
COMMIT_PATTERN = re.compile(r"^[0-9a-f]{40}$")
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


class StatusError(ValueError):
    pass


def is_valid_branch_ref(value):
    if not isinstance(value, str) or not BRANCH_REF_PATTERN.fullmatch(value):
        return False
    if ".." in value or "//" in value:
        return False
    name = value[len("refs/heads/") :]
    return bool(name) and not name.startswith("/") and not name.endswith("/")


def is_safe_relative_path(value):
    if not isinstance(value, str) or not RELATIVE_PATH_PATTERN.fullmatch(value):
        return False
    if value.startswith("/") or value.endswith("/") or "//" in value:
        return False
    parts = value.split("/")
    return all(part not in {"", ".", ".."} for part in parts)


def is_valid_commit(value):
    return isinstance(value, str) and bool(COMMIT_PATTERN.fullmatch(value))


def _require_bool(value, field):
    if type(value) is not bool:
        raise StatusError(f"{field} must be a boolean")


def _require_int(value, field):
    if type(value) is not int or value < 0:
        raise StatusError(f"{field} must be a non-negative integer")


def validate_subject(item, index):
    where = f"subjects[{index}]"
    if not isinstance(item, dict) or set(item) != SUBJECT_FIELDS:
        raise StatusError(f"{where} must contain exactly the subject fields")
    artifact = item["artifact"]
    if not isinstance(artifact, str) or not ARTIFACT_PATTERN.fullmatch(artifact):
        raise StatusError(f"{where}.artifact is not a safe artifact key")
    ecosystem = item["ecosystem"]
    if ecosystem not in ECOSYSTEMS:
        raise StatusError(f"{where}.ecosystem is not supported")
    path = item["path"]
    if not is_safe_relative_path(path):
        raise StatusError(f"{where}.path is not a safe relative path")
    digest = item["sha256"]
    if digest is not None and (
        not isinstance(digest, str) or not SHA256_PATTERN.fullmatch(digest)
    ):
        raise StatusError(f"{where}.sha256 must be null or a lowercase sha256 digest")
    state = item["status"]
    if state not in SUBJECT_STATUSES:
        raise StatusError(f"{where}.status is not a known scan state")
    for field in ("packages_scanned", "actionable_findings", "high", "critical"):
        _require_int(item[field], f"{where}.{field}")
    if item["high"] + item["critical"] != item["actionable_findings"]:
        raise StatusError(f"{where} severity counts do not match actionable findings")
    error_stage = item["error_stage"]
    if state == "error":
        if error_stage not in FAILURE_STAGES:
            raise StatusError(f"{where}.error_stage is not a known failure stage")
    else:
        if error_stage is not None:
            raise StatusError(f"{where}.error_stage must be null for a completed subject")
        if digest is None:
            raise StatusError(f"{where}.sha256 is required for a completed subject")
        if item["packages_scanned"] < 1:
            raise StatusError(f"{where}.packages_scanned must be positive")
        if state == "clean" and item["actionable_findings"] != 0:
            raise StatusError(f"{where} clean subject has actionable findings")
        if state == "findings" and item["actionable_findings"] < 1:
            raise StatusError(f"{where} findings subject has no actionable findings")
    if state == "error" and item["actionable_findings"] != 0:
        raise StatusError(f"{where} failed subject cannot carry completed findings")


def validate_status(data, expected_branch_ref=None, expected_commit=None):
    if not isinstance(data, dict) or set(data) != STATUS_FIELDS:
        raise StatusError("status must contain exactly the status fields")
    if type(data["schema"]) is not int or data["schema"] != STATUS_SCHEMA_VERSION:
        raise StatusError(f"status schema must be {STATUS_SCHEMA_VERSION}")
    if not is_valid_branch_ref(data["branch_ref"]):
        raise StatusError("status branch_ref is not a canonical branch ref")
    if not is_valid_commit(data["commit"]):
        raise StatusError("status commit must be a 40-character lowercase commit")
    if expected_branch_ref is not None and data["branch_ref"] != expected_branch_ref:
        raise StatusError("status branch_ref does not match the workflow ref")
    if expected_commit is not None and data["commit"] != expected_commit:
        raise StatusError("status commit does not match the workflow commit")
    _require_bool(data["scan_completed"], "scan_completed")
    _require_bool(data["operational_failure"], "operational_failure")
    _require_int(data["actionable_findings"], "actionable_findings")
    subjects = data["subjects"]
    if not isinstance(subjects, list):
        raise StatusError("subjects must be an array")
    for index, subject in enumerate(subjects):
        validate_subject(subject, index)
    stages = data["failure_stages"]
    if not isinstance(stages, list):
        raise StatusError("failure_stages must be an array")
    if any(not isinstance(stage, str) or stage not in FAILURE_STAGES for stage in stages):
        raise StatusError("failure_stages contains an unknown stage")
    if stages != sorted(set(stages)):
        raise StatusError("failure_stages must be unique and sorted")
    subject_errors = {
        subject["error_stage"] for subject in subjects if subject["status"] == "error"
    }
    if not subject_errors.issubset(set(stages)):
        raise StatusError("failure_stages must include every subject error stage")
    if bool(stages) != data["operational_failure"]:
        raise StatusError("operational_failure must match the presence of failure stages")
    if data["scan_completed"] == data["operational_failure"]:
        raise StatusError("scan_completed must be the opposite of operational_failure")
    if any(subject["status"] == "error" for subject in subjects) and not data["operational_failure"]:
        raise StatusError("a failed subject requires operational_failure")
    actionable = sum(subject["actionable_findings"] for subject in subjects)
    if actionable != data["actionable_findings"]:
        raise StatusError("actionable_findings must equal the subject total")
    found = data["vulnerabilities_found"]
    if found is not None:
        _require_bool(found, "vulnerabilities_found")
        if found != (actionable > 0):
            raise StatusError("vulnerabilities_found must match actionable findings")
    else:
        if not data["operational_failure"]:
            raise StatusError("vulnerabilities_found may be null only on an operational failure")
        if actionable > 0:
            raise StatusError("vulnerabilities_found cannot be null when findings were confirmed")
    return data


def make_subject(
    *,
    artifact,
    ecosystem,
    path,
    sha256,
    status,
    packages_scanned=0,
    actionable_findings=0,
    high=0,
    critical=0,
    error_stage=None,
):
    return {
        "artifact": artifact,
        "ecosystem": ecosystem,
        "path": path,
        "sha256": sha256,
        "status": status,
        "packages_scanned": packages_scanned,
        "actionable_findings": actionable_findings,
        "high": high,
        "critical": critical,
        "error_stage": error_stage,
    }


def build_status(branch_ref, commit, subjects, global_failure_stages=()):
    subjects = sorted(subjects, key=lambda item: item["artifact"])
    stages = set(global_failure_stages)
    for subject in subjects:
        if subject["status"] == "error":
            stages.add(subject["error_stage"])
    stages = sorted(stages)
    actionable = sum(subject["actionable_findings"] for subject in subjects)
    evaluated = any(subject["status"] in {"clean", "findings"} for subject in subjects)
    vulnerabilities_found = (actionable > 0) if evaluated else None
    data = {
        "schema": STATUS_SCHEMA_VERSION,
        "branch_ref": branch_ref,
        "commit": commit,
        "scan_completed": not stages,
        "vulnerabilities_found": vulnerabilities_found,
        "operational_failure": bool(stages),
        "actionable_findings": actionable,
        "subjects": subjects,
        "failure_stages": stages,
    }
    return validate_status(data)


def fallback_status(branch_ref, commit, stage="scan_job_failed_before_status"):
    data = {
        "schema": STATUS_SCHEMA_VERSION,
        "branch_ref": branch_ref,
        "commit": commit,
        "scan_completed": False,
        "vulnerabilities_found": None,
        "operational_failure": True,
        "actionable_findings": 0,
        "subjects": [],
        "failure_stages": [stage],
    }
    return validate_status(data)


def mark_operational_failure(data, stage="scan_job_failed_after_status"):
    if stage not in FAILURE_STAGES:
        raise StatusError("unknown failure stage")
    updated = dict(data)
    updated["failure_stages"] = sorted(set(data["failure_stages"]) | {stage})
    updated["scan_completed"] = False
    updated["operational_failure"] = True
    if updated["actionable_findings"] > 0 and updated["vulnerabilities_found"] is None:
        updated["vulnerabilities_found"] = True
    return validate_status(updated)


def failure_description(stage):
    return FAILURE_STAGES.get(stage, "unclassified operational failure")


def exit_code(data):
    return 1 if data["operational_failure"] else 0

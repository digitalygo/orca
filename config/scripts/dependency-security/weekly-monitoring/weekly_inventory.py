"""Validate the reviewed source inventory and bind every subject to its content digest."""

import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

import weekly_status

INVENTORY_FIELDS = {
    "schema_version",
    "scope",
    "source_subjects",
    "excluded_lockfiles",
    "unscanned_inventory",
    "published_artifacts",
}
SCOPE_FIELDS = {"kind", "distribution", "releases", "branch_policy"}
SUBJECT_FIELDS = {
    "artifact",
    "path",
    "manifest",
    "ecosystem",
    "trivy_type",
    "trivy_target",
    "lockfile_version",
    "include_dev",
    "coverage",
}
EXCLUDED_FIELDS = {"path", "ecosystem", "reason"}
UNSCANNED_FIELDS = {"scope", "ecosystem", "status", "detail", "next_step"}
PUBLISHED_FIELDS = {"artifact", "release", "platform", "subject", "scan_input", "scan_name"}

UNSCANNED_STATUSES = {
    "excluded_non_distributed",
    "no_committed_lockfile",
    "scanner_unsupported",
    "runtime_pin",
    "bundled_binary",
    "published_artifact_pending_hook",
}
EXPECTED_LOCKFILE_VERSIONS = {"pnpm": "9.0", "cargo": "4"}
LOCKFILE_NAMES = {
    "pnpm-lock.yaml",
    "Cargo.lock",
    "Gemfile.lock",
    "Podfile.lock",
    "Package.resolved",
    "gradle.lockfile",
    "package-lock.json",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "go.sum",
    "composer.lock",
    "uv.lock",
    "poetry.lock",
}


class InventoryError(ValueError):
    pass


def _unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InventoryError("inventory contains a duplicate JSON key")
        result[key] = value
    return result


def _text(value, where, *, allow_empty=False):
    if not isinstance(value, str) or value != value.strip() or (not value and not allow_empty):
        raise InventoryError(f"{where} must be a trimmed nonempty string")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise InventoryError(f"{where} must not contain control characters")
    return value


def _object(value, where, fields):
    if not isinstance(value, dict) or set(value) != fields:
        raise InventoryError(f"{where} has missing or unrecognized fields")
    return value


def validate_inventory(data):
    _object(data, "inventory", INVENTORY_FIELDS)
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise InventoryError("inventory schema_version must be 1")
    scope = _object(data["scope"], "scope", SCOPE_FIELDS)
    if _text(scope["kind"], "scope.kind") != "trusted-default-branch-source":
        raise InventoryError("scope.kind must be trusted-default-branch-source")
    if _text(scope["releases"], "scope.releases") != "none":
        raise InventoryError("scope.releases must be none for this source-only slice")
    _text(scope["distribution"], "scope.distribution")
    _text(scope["branch_policy"], "scope.branch_policy")

    subjects = data["source_subjects"]
    if not isinstance(subjects, list) or not subjects:
        raise InventoryError("source_subjects must be a nonempty array")
    seen_artifacts = set()
    seen_paths = set()
    for index, raw in enumerate(subjects):
        where = f"source_subjects[{index}]"
        item = _object(raw, where, SUBJECT_FIELDS)
        artifact = _text(item["artifact"], f"{where}.artifact")
        if not weekly_status.ARTIFACT_PATTERN.fullmatch(artifact):
            raise InventoryError(f"{where}.artifact is not a safe artifact key")
        path = _text(item["path"], f"{where}.path")
        manifest = _text(item["manifest"], f"{where}.manifest")
        if not weekly_status.is_safe_relative_path(path):
            raise InventoryError(f"{where}.path is not a safe relative path")
        if not weekly_status.is_safe_relative_path(manifest):
            raise InventoryError(f"{where}.manifest is not a safe relative path")
        ecosystem = _text(item["ecosystem"], f"{where}.ecosystem")
        if ecosystem not in EXPECTED_LOCKFILE_VERSIONS:
            raise InventoryError(f"{where}.ecosystem is not scanner-supported in this slice")
        if _text(item["trivy_type"], f"{where}.trivy_type") != ecosystem:
            raise InventoryError(f"{where}.trivy_type must match ecosystem")
        if _text(item["trivy_target"], f"{where}.trivy_target") != Path(path).name:
            raise InventoryError(f"{where}.trivy_target must equal the lockfile basename")
        if _text(item["lockfile_version"], f"{where}.lockfile_version") != EXPECTED_LOCKFILE_VERSIONS[ecosystem]:
            raise InventoryError(f"{where}.lockfile_version is not the reviewed lock format for {ecosystem}")
        if type(item["include_dev"]) is not bool:
            raise InventoryError(f"{where}.include_dev must be a boolean")
        _text(item["coverage"], f"{where}.coverage")
        if artifact in seen_artifacts or path in seen_paths:
            raise InventoryError(f"{where} duplicates an artifact or path")
        seen_artifacts.add(artifact)
        seen_paths.add(path)

    excluded = data["excluded_lockfiles"]
    if not isinstance(excluded, list):
        raise InventoryError("excluded_lockfiles must be an array")
    excluded_paths = set()
    for index, raw in enumerate(excluded):
        where = f"excluded_lockfiles[{index}]"
        item = _object(raw, where, EXCLUDED_FIELDS)
        path = _text(item["path"], f"{where}.path")
        if not weekly_status.is_safe_relative_path(path):
            raise InventoryError(f"{where}.path is not a safe relative path")
        _text(item["ecosystem"], f"{where}.ecosystem")
        _text(item["reason"], f"{where}.reason")
        if path in excluded_paths or path in seen_paths:
            raise InventoryError(f"{where} duplicates a source or excluded path")
        excluded_paths.add(path)

    unscanned = data["unscanned_inventory"]
    if not isinstance(unscanned, list):
        raise InventoryError("unscanned_inventory must be an array")
    for index, raw in enumerate(unscanned):
        where = f"unscanned_inventory[{index}]"
        item = _object(raw, where, UNSCANNED_FIELDS)
        for field in ("scope", "ecosystem", "detail", "next_step"):
            _text(item[field], f"{where}.{field}")
        status = _text(item["status"], f"{where}.status")
        if status not in UNSCANNED_STATUSES:
            raise InventoryError(f"{where}.status is not a known unscanned classification")

    published = data["published_artifacts"]
    if not isinstance(published, list):
        raise InventoryError("published_artifacts must be an array")
    published_artifacts = set()
    for index, raw in enumerate(published):
        where = f"published_artifacts[{index}]"
        item = _object(raw, where, PUBLISHED_FIELDS)
        artifact = _text(item["artifact"], f"{where}.artifact")
        if not weekly_status.ARTIFACT_PATTERN.fullmatch(artifact):
            raise InventoryError(f"{where}.artifact is not a safe artifact key")
        if artifact in published_artifacts or artifact in seen_artifacts:
            raise InventoryError(f"{where} duplicates an artifact")
        published_artifacts.add(artifact)
        for field in ("release", "platform", "subject", "scan_input", "scan_name"):
            _text(item[field], f"{where}.{field}")
    return data


def load_inventory(path):
    try:
        data = json.loads(
            Path(path).read_text(encoding="utf-8"), object_pairs_hook=_unique_keys
        )
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise InventoryError("cannot read inventory as UTF-8 JSON") from exc
    return validate_inventory(data)


def _git(repo_root, *args):
    result = subprocess.run(
        ["git", "-C", str(repo_root), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="strict",
        check=False,
    )
    return result


def current_commit(repo_root):
    result = _git(repo_root, "rev-parse", "--verify", "HEAD")
    if result.returncode != 0:
        raise InventoryError("cannot resolve the scanned commit")
    commit = result.stdout.strip()
    if not weekly_status.is_valid_commit(commit):
        raise InventoryError("resolved commit is not a 40-character lowercase SHA-1")
    return commit


def tracked_files(repo_root):
    result = subprocess.run(
        ["git", "-C", str(repo_root), "ls-files", "-z"],
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        raise InventoryError("cannot list tracked files")
    paths = []
    for raw in result.stdout.split(b"\0"):
        if not raw:
            continue
        try:
            paths.append(raw.decode("utf-8"))
        except UnicodeDecodeError:
            paths.append(os.fsdecode(raw))
    return sorted(paths)


def _validate_lockfile_bytes(data, ecosystem, version):
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return "lockfile is not valid UTF-8"
    if "\0" in text:
        return "lockfile contains a NUL byte"
    lines = text.splitlines()
    if ecosystem == "pnpm":
        version_pattern = re.compile(
            rf"^lockfileVersion:\s*['\"]?{re.escape(version)}['\"]?\s*$"
        )
        if not any(version_pattern.fullmatch(line) for line in lines):
            return f"lockfileVersion is not {version}"
        try:
            packages_start = lines.index("packages:")
        except ValueError:
            return "packages section is missing"
        entries = 0
        for line in lines[packages_start + 1 :]:
            if line and not line.startswith(" "):
                break
            if re.match(r"^  [^ ]", line):
                entries += 1
        if entries < 1:
            return "packages section has no entries"
        return None
    if ecosystem == "cargo":
        if not any(line.strip() == f"version = {version}" for line in lines):
            return f"Cargo.lock version is not {version}"
        if not any(line.strip() == "[[package]]" for line in lines):
            return "Cargo.lock has no package entries"
        return None
    return "ecosystem format is not implemented"


def _safe_read_subject(repo_root, root_resolved, subject):
    relative = subject["path"]
    candidate = repo_root / relative
    try:
        resolved = candidate.resolve(strict=True)
    except OSError:
        return None, None, "inventory_missing_tracked_lockfile", relative
    if not resolved.is_relative_to(root_resolved):
        return None, None, "inventory_scan_root_invalid", relative
    if candidate.is_symlink():
        return None, None, "inventory_symlink_rejected", relative
    if not resolved.is_file():
        return None, None, "inventory_missing_tracked_lockfile", relative
    try:
        data = resolved.read_bytes()
    except OSError:
        return None, None, "inventory_invalid_lockfile", relative
    problem = _validate_lockfile_bytes(data, subject["ecosystem"], subject["lockfile_version"])
    if problem is not None:
        return None, None, "inventory_invalid_lockfile", f"{relative}: {problem}"
    digest = hashlib.sha256(data).hexdigest()
    return digest, data, None, None


def verify_inventory(repo_root, inventory, expected_commit=None):
    repo_root = Path(repo_root)
    root_resolved = repo_root.resolve()
    result = {
        "commit": None,
        "loaded": [],
        "subject_errors": [],
        "global_errors": [],
        "details": [],
    }

    try:
        commit = current_commit(repo_root)
    except InventoryError:
        result["global_errors"].append("source_revision_unavailable")
        result["details"].append("cannot resolve the scanned commit")
        return result
    result["commit"] = commit
    if expected_commit is not None and commit != expected_commit:
        result["global_errors"].append("source_revision_mismatch")
        result["details"].append(
            "the checkout commit does not match the event commit"
        )

    try:
        tracked = set(tracked_files(repo_root))
    except InventoryError:
        result["global_errors"].append("inventory_invalid")
        result["details"].append("cannot list tracked files")
        return result

    source_paths = {subject["path"] for subject in inventory["source_subjects"]}
    manifest_paths = {subject["manifest"] for subject in inventory["source_subjects"]}
    excluded_paths = {entry["path"] for entry in inventory["excluded_lockfiles"]}
    diff = _git(repo_root, "diff", "--name-only", "HEAD", "--")
    if diff.returncode == 0:
        changed = {line for line in diff.stdout.splitlines() if line}
        relevant_changes = sorted(changed & (source_paths | manifest_paths))
        if relevant_changes:
            result["global_errors"].append("source_worktree_dirty")
            result["details"].append(
                f"inventoried file differs from the scanned commit: {relevant_changes[0]}"
            )
    else:
        result["global_errors"].append("source_revision_unavailable")
        result["details"].append("cannot compare the worktree with the scanned commit")

    expected_lockfiles = source_paths | excluded_paths
    discovered_lockfiles = {
        path for path in tracked if Path(path).name in LOCKFILE_NAMES
    }
    for path in sorted(discovered_lockfiles - expected_lockfiles):
        result["global_errors"].append("inventory_unreviewed_tracked_lockfile")
        result["details"].append(f"unreviewed tracked lockfile: {path}")
    for entry in inventory["excluded_lockfiles"]:
        if entry["path"] not in tracked:
            result["global_errors"].append("inventory_excluded_missing")
            result["details"].append(f"excluded lockfile is not tracked: {entry['path']}")

    for subject in inventory["source_subjects"]:
        base_error = {
            "artifact": subject["artifact"],
            "path": subject["path"],
            "ecosystem": subject["ecosystem"],
        }
        if subject["path"] not in tracked:
            result["subject_errors"].append(
                {**base_error, "error_stage": "inventory_missing_tracked_lockfile"}
            )
            result["details"].append(f"inventoried lockfile is not tracked: {subject['path']}")
            continue
        if subject["manifest"] not in tracked:
            result["subject_errors"].append(
                {**base_error, "error_stage": "inventory_missing_tracked_manifest"}
            )
            result["details"].append(f"inventoried manifest is not tracked: {subject['manifest']}")
            continue
        manifest = repo_root / subject["manifest"]
        if manifest.is_symlink() or not manifest.is_file():
            result["subject_errors"].append(
                {**base_error, "error_stage": "inventory_missing_tracked_manifest"}
            )
            result["details"].append(f"inventoried manifest is unavailable: {subject['manifest']}")
            continue
        digest, data, stage, detail = _safe_read_subject(
            repo_root, root_resolved, subject
        )
        if stage is not None:
            result["subject_errors"].append({**base_error, "error_stage": stage})
            result["details"].append(detail)
            continue
        loaded = dict(subject)
        loaded["sha256"] = digest
        loaded["bytes"] = data
        result["loaded"].append(loaded)

    if inventory["published_artifacts"]:
        result["global_errors"].append("published_artifacts_not_implemented")
        result["details"].append(
            "published_artifacts is nonempty; extend the source-only scanner before adding release artifacts"
        )
    return result

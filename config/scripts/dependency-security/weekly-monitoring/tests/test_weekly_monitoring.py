# Guards parser and security boundaries: evaluator policy decisions, inventory integrity,
# report coverage, sanitized issue rendering, and the GitHub issue wire protocol.
import contextlib
import copy
import hashlib
import http.server
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import types
import unittest
import urllib.parse
from datetime import date
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = SCRIPT_DIR.parents[3]
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import evaluate_trivy
import weekly_inventory
import weekly_report
import weekly_scan
import weekly_status

EVALUATOR = SCRIPT_DIR / "evaluate_trivy.py"
REPORT_SCRIPT = SCRIPT_DIR / "weekly_report.py"
COMMIT = "a" * 40
OTHER_COMMIT = "b" * 40
DIGEST = "c" * 64
ARTIFACT = "source/root-pnpm"
SUBJECT = f"source@{COMMIT}:pnpm-lock.yaml@sha256:{DIGEST}"
SCAN_NAME = "/source/pnpm-lock.yaml"
TARGET = "pnpm-lock.yaml"
PACKAGE_TYPE = "pnpm"
VULN_ID = "CVE-2099-12345"


def finding_vuln(
    vulnerability_id=VULN_ID,
    package="example-package",
    installed="1.0.0",
    severity="HIGH",
    fixed="",
):
    return {
        "VulnerabilityID": vulnerability_id,
        "PkgName": package,
        "InstalledVersion": installed,
        "Severity": severity,
        "FixedVersion": fixed,
    }


def trivy_report(vulns=None, artifact_name=SCAN_NAME, target=TARGET, package_type=PACKAGE_TYPE):
    results = []
    if vulns is not None:
        results.append(
            {
                "Target": target,
                "Type": package_type,
                "Vulnerabilities": vulns,
                "Packages": [{"Name": "example-package", "Version": "1.0.0"}],
            }
        )
    return {
        "SchemaVersion": 2,
        "ArtifactName": artifact_name,
        "ArtifactType": "filesystem",
        "Results": results,
    }


def exception_record(**overrides):
    record = {
        "id": VULN_ID,
        "artifact": ARTIFACT,
        "subject": SUBJECT,
        "target": TARGET,
        "package_type": PACKAGE_TYPE,
        "package": "example-package",
        "installed_version": "1.0.0",
        "status": "risk_accepted",
        "severity": "HIGH",
        "fixed_version": "",
        "reason": "Reviewed risk acceptance for offline test.",
        "evidence": "Offline test evidence reference.",
        "owner": "Test maintainers",
        "approval": "Offline test approval reference.",
        "expires": "2099-01-01",
    }
    record.update(overrides)
    return record


class EvaluatorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def run_evaluator(self, report, register, *, artifact=ARTIFACT, subject=SUBJECT, scan_name=SCAN_NAME):
        report_path = self.root / "report.json"
        register_path = self.root / "register.json"
        output_path = self.root / "triage.json"
        report_path.write_text(json.dumps(report), encoding="utf-8")
        register_path.write_text(json.dumps(register), encoding="utf-8")
        if output_path.exists():
            output_path.unlink()
        result = subprocess.run(
            [
                sys.executable,
                str(EVALUATOR),
                "--report",
                str(report_path),
                "--register",
                str(register_path),
                "--artifact",
                artifact,
                "--subject",
                subject,
                "--scan-name",
                scan_name,
                "--output",
                str(output_path),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        triage = None
        if output_path.exists():
            triage = json.loads(output_path.read_text(encoding="utf-8"))
        return result, triage

    def test_new_unfixed_high_finding_alerts_and_exits_one(self):
        result, triage = self.run_evaluator(
            trivy_report([finding_vuln(fixed="")]), {"version": 1, "exceptions": []}
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(len(triage), 1)
        self.assertEqual(triage[0]["disposition"], "unreviewed")
        self.assertTrue(triage[0]["attention"])
        self.assertEqual(triage[0]["fixed_version"], "")

    def test_valid_risk_acceptance_suppresses_alert(self):
        result, triage = self.run_evaluator(
            trivy_report([finding_vuln()]),
            {"version": 1, "exceptions": [exception_record()]},
        )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(triage[0]["disposition"], "risk_accepted")
        self.assertFalse(triage[0]["attention"])

    def test_expiry_boundary_reopens_at_start_of_expires_date(self):
        report = trivy_report([finding_vuln()])
        register = {"version": 1, "exceptions": [exception_record(expires="2030-01-08")]}
        before = evaluate_trivy.evaluate(
            report, register, ARTIFACT, SUBJECT, SCAN_NAME, date(2030, 1, 7)
        )
        on_expiry = evaluate_trivy.evaluate(
            report, register, ARTIFACT, SUBJECT, SCAN_NAME, date(2030, 1, 8)
        )
        self.assertEqual(before[0]["disposition"], "risk_accepted")
        self.assertFalse(before[0]["attention"])
        self.assertEqual(on_expiry[0]["disposition"], "exception_expired")
        self.assertTrue(on_expiry[0]["attention"])
        result, triage = self.run_evaluator(
            report,
            {"version": 1, "exceptions": [exception_record(expires="2000-01-01")]},
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(triage[0]["disposition"], "exception_expired")

    def test_newly_available_fix_reopens_alert(self):
        result, triage = self.run_evaluator(
            trivy_report([finding_vuln(fixed="1.2.3")]),
            {"version": 1, "exceptions": [exception_record(fixed_version="")]},
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(triage[0]["disposition"], "fixed_version_changed")
        self.assertTrue(triage[0]["attention"])

    def test_scope_and_severity_changes_reopen_alert(self):
        report = trivy_report([finding_vuln()])
        register = {"version": 1, "exceptions": [exception_record()]}
        fields = {
            "artifact": ARTIFACT + "-other",
            "subject": SUBJECT + "-other",
            "target": TARGET + "-other",
            "package_type": PACKAGE_TYPE + "-other",
            "id": VULN_ID + "-other",
            "package": "example-package-other",
            "installed_version": "2.0.0",
        }
        for field, value in fields.items():
            with self.subTest(field=field):
                changed_register = {"version": 1, "exceptions": [exception_record(**{field: value})]}
                findings = evaluate_trivy.evaluate(
                    report,
                    changed_register,
                    ARTIFACT,
                    SUBJECT,
                    SCAN_NAME,
                    date(2026, 12, 25),
                )
                self.assertEqual(findings[0]["disposition"], "unreviewed")
                self.assertTrue(findings[0]["attention"])
        severity_changed = evaluate_trivy.evaluate(
            report,
            {"version": 1, "exceptions": [exception_record(severity="MEDIUM")]},
            ARTIFACT,
            SUBJECT,
            SCAN_NAME,
            date(2026, 12, 25),
        )
        self.assertEqual(severity_changed[0]["disposition"], "severity_changed")
        self.assertTrue(severity_changed[0]["attention"])

    def test_low_and_medium_unreviewed_do_not_alert(self):
        for severity in ("LOW", "MEDIUM"):
            with self.subTest(severity=severity):
                result, triage = self.run_evaluator(
                    trivy_report([finding_vuln(severity=severity)]),
                    {"version": 1, "exceptions": []},
                )
                self.assertEqual(result.returncode, 0)
                self.assertEqual(triage[0]["severity"], severity)
                self.assertEqual(triage[0]["disposition"], "unreviewed")
                self.assertFalse(triage[0]["attention"])

    def test_operational_validation_failures_exit_two(self):
        result, triage = self.run_evaluator(
            trivy_report([finding_vuln()]), {"version": 2, "exceptions": []}
        )
        self.assertEqual(result.returncode, 2)
        self.assertIsNone(triage)
        modified = trivy_report([finding_vuln()])
        modified["Results"][0]["ExperimentalModifiedFindings"] = [{"ID": "filtered"}]
        result, triage = self.run_evaluator(
            modified, {"version": 1, "exceptions": []}
        )
        self.assertEqual(result.returncode, 2)
        self.assertIsNone(triage)

    def test_scan_name_override_binds_published_subject(self):
        report = trivy_report([finding_vuln()], artifact_name=SCAN_NAME)
        subject = "example-release-1.2.3.tar.gz@sha256:" + "d" * 64
        register = {
            "version": 1,
            "exceptions": [exception_record(subject=subject)],
        }
        result, triage = self.run_evaluator(
            report,
            register,
            subject=subject,
            scan_name=SCAN_NAME,
        )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(triage[0]["subject"], subject)
        self.assertEqual(triage[0]["disposition"], "risk_accepted")


    def test_evaluator_rejects_malformed_reports_registers_and_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            duplicate = root / "duplicate.json"
            duplicate.write_text('{"version": 1, "version": 1}', encoding="utf-8")
            with self.assertRaises(evaluate_trivy.InputError):
                evaluate_trivy.read_json(duplicate, "register")
            invalid_utf8 = root / "invalid.json"
            invalid_utf8.write_bytes(b"\xff\xfe")
            with self.assertRaises(evaluate_trivy.InputError):
                evaluate_trivy.read_json(invalid_utf8, "register")
            with self.assertRaises(evaluate_trivy.InputError):
                evaluate_trivy.read_json(root / "missing.json", "register")
        base_report = trivy_report([finding_vuln()])
        register = {"version": 1, "exceptions": []}
        malformed_reports = [
            [],
            {**base_report, "SchemaVersion": 1},
            {**base_report, "ArtifactName": "/source/other"},
            {**base_report, "ArtifactType": ""},
            {**base_report, "Results": "not-an-array"},
            {**base_report, "Results": [1]},
            {
                **base_report,
                "Results": [
                    {
                        "Target": TARGET,
                        "Type": PACKAGE_TYPE,
                        "Vulnerabilities": [1],
                    }
                ],
            },
            {
                **base_report,
                "Results": [
                    {
                        "Type": PACKAGE_TYPE,
                        "Vulnerabilities": [finding_vuln()],
                    }
                ],
            },
            {
                **base_report,
                "Results": [
                    {
                        "Target": TARGET,
                        "Vulnerabilities": [finding_vuln()],
                    }
                ],
            },
        ]
        for overrides in (
            {"VulnerabilityID": " "},
            {"PkgName": ""},
            {"InstalledVersion": " 1.0.0"},
            {"Severity": "SEVERE"},
            {"FixedVersion": " 1.2.3"},
        ):
            vuln = finding_vuln()
            vuln.update(overrides)
            malformed_reports.append(trivy_report([vuln]))
        for report in malformed_reports:
            with self.subTest(report=report):
                with self.assertRaises(evaluate_trivy.InputError):
                    evaluate_trivy.evaluate(
                        report,
                        register,
                        ARTIFACT,
                        SUBJECT,
                        SCAN_NAME,
                        date(2026, 12, 25),
                    )
        valid_exception = exception_record()
        missing_approval = dict(valid_exception)
        missing_approval.pop("approval")
        malformed_registers = {
            "register-not-object": [],
            "version": {"version": 2, "exceptions": []},
            "extra-register-field": {
                "version": 1,
                "exceptions": [],
                "extra": True,
            },
            "exceptions-not-list": {"version": 1, "exceptions": {}},
            "exception-not-object": {"version": 1, "exceptions": [[]]},
            "bad-status": {"version": 1, "exceptions": [exception_record(status="accepted")]},
            "missing-approval": {"version": 1, "exceptions": [missing_approval]},
            "unexpected-approval": {
                "version": 1,
                "exceptions": [exception_record(status="not_affected")],
            },
            "extra-exception-field": {
                "version": 1,
                "exceptions": [{**valid_exception, "extra": "value"}],
            },
            "empty-reason": {
                "version": 1,
                "exceptions": [{**valid_exception, "reason": ""}],
            },
            "bad-severity": {
                "version": 1,
                "exceptions": [{**valid_exception, "severity": "SEVERE"}],
            },
            "bad-date-format": {
                "version": 1,
                "exceptions": [{**valid_exception, "expires": "not-a-date"}],
            },
            "non-padded-date": {
                "version": 1,
                "exceptions": [{**valid_exception, "expires": "2030-2-1"}],
            },
            "duplicate-scope": {
                "version": 1,
                "exceptions": [valid_exception, exception_record()],
            },
        }
        for name, malformed_register in malformed_registers.items():
            with self.subTest(register_case=name):
                with self.assertRaises(evaluate_trivy.InputError):
                    evaluate_trivy.evaluate(
                        base_report,
                        malformed_register,
                        ARTIFACT,
                        SUBJECT,
                        SCAN_NAME,
                        date(2026, 12, 25),
                    )

    def test_evaluator_cli_protects_inputs_and_reports_write_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report_path = root / "report.json"
            register_path = root / "register.json"
            report_path.write_text(
                json.dumps(trivy_report([finding_vuln()])), encoding="utf-8"
            )
            register_path.write_text(
                json.dumps({"version": 1, "exceptions": []}), encoding="utf-8"
            )
            command = [
                sys.executable,
                str(EVALUATOR),
                "--report",
                str(report_path),
                "--register",
                str(register_path),
                "--artifact",
                ARTIFACT,
                "--subject",
                SUBJECT,
                "--scan-name",
                SCAN_NAME,
            ]
            for target in (report_path, register_path):
                with self.subTest(target=target.name):
                    before = target.read_text(encoding="utf-8")
                    result = subprocess.run(
                        command + ["--output", str(target)],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        check=False,
                    )
                    self.assertEqual(result.returncode, 2)
                    self.assertIn("output must not overwrite", result.stderr)
                    self.assertEqual(target.read_text(encoding="utf-8"), before)
            result = subprocess.run(
                command + ["--output", str(root / "missing-dir" / "triage.json")],
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("cannot read or write policy files", result.stderr)


def write_repo_file(root, relative, content):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def init_git_repo(root):
    subprocess.run(["git", "-C", str(root), "init", "-q", "-b", "main"], check=True)
    subprocess.run(
        ["git", "-C", str(root), "config", "user.name", "Test"],
        check=True,
    )
    subprocess.run(
        ["git", "-C", str(root), "config", "user.email", "test@example.com"],
        check=True,
    )
    subprocess.run(
        ["git", "-C", str(root), "config", "commit.gpgsign", "false"],
        check=True,
    )


def commit_all(root, message="fixture"):
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(root), "commit", "-q", "-m", message], check=True
    )
    return subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def fixture_inventory(path="pnpm-lock.yaml", manifest="package.json", published=None):
    return {
        "schema_version": 1,
        "scope": {
            "kind": "trusted-default-branch-source",
            "distribution": "offline fixture",
            "releases": "none",
            "branch_policy": "default branch only",
        },
        "source_subjects": [
            {
                "artifact": "source/root-pnpm",
                "path": path,
                "manifest": manifest,
                "ecosystem": "pnpm",
                "trivy_type": "pnpm",
                "trivy_target": Path(path).name,
                "lockfile_version": "9.0",
                "include_dev": True,
                "coverage": "offline fixture",
            }
        ],
        "excluded_lockfiles": [],
        "unscanned_inventory": [],
        "published_artifacts": published or [],
    }


VALID_PNPM_LOCK = (
    "lockfileVersion: '9.0'\n"
    "packages:\n"
    "  'example-package@1.0.0':\n"
    "    resolution: {integrity: sha512-example}\n"
)


class InventoryTests(unittest.TestCase):
    def test_reviewed_inventory_verifies_current_checkout(self):
        inventory = weekly_inventory.load_inventory(SCRIPT_DIR / "inventory.json")
        commit = weekly_inventory.current_commit(REPO_ROOT)
        verified = weekly_inventory.verify_inventory(
            REPO_ROOT, inventory, expected_commit=commit
        )
        self.assertEqual(verified["commit"], commit)
        self.assertEqual(verified["global_errors"], [])
        self.assertEqual(verified["subject_errors"], [])
        loaded = {item["artifact"]: item for item in verified["loaded"]}
        expected = {
            item["artifact"]: item for item in inventory["source_subjects"]
        }
        self.assertEqual(set(loaded), set(expected))
        for artifact, item in loaded.items():
            data = (REPO_ROOT / item["path"]).read_bytes()
            self.assertEqual(item["sha256"], hashlib.sha256(data).hexdigest())
            self.assertEqual(item["path"], expected[artifact]["path"])

    def test_register_is_valid_policy_json(self):
        register = evaluate_trivy.read_json(
            REPO_ROOT / ".security/vulnerabilities.json", "exception register"
        )
        lookup = evaluate_trivy.exception_lookup(register)
        self.assertIsInstance(lookup, dict)

    def test_inventory_rejects_unreviewed_and_missing_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            init_git_repo(root)
            write_repo_file(root, "package.json", "{}\n")
            write_repo_file(root, "pnpm-lock.yaml", VALID_PNPM_LOCK)
            write_repo_file(root, "extra/pnpm-lock.yaml", VALID_PNPM_LOCK)
            commit = commit_all(root)
            inventory = weekly_inventory.validate_inventory(fixture_inventory())
            verified = weekly_inventory.verify_inventory(
                root, inventory, expected_commit=commit
            )
            self.assertIn(
                "inventory_unreviewed_tracked_lockfile",
                verified["global_errors"],
            )
            self.assertEqual(len(verified["loaded"]), 1)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            init_git_repo(root)
            write_repo_file(root, "package.json", "{}\n")
            commit = commit_all(root)
            inventory = weekly_inventory.validate_inventory(fixture_inventory())
            verified = weekly_inventory.verify_inventory(
                root, inventory, expected_commit=commit
            )
            self.assertEqual(
                [item["error_stage"] for item in verified["subject_errors"]],
                ["inventory_missing_tracked_lockfile"],
            )
            self.assertEqual(verified["loaded"], [])

    def test_inventory_rejects_bad_format_symlink_and_dirty_revision(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            init_git_repo(root)
            write_repo_file(root, "package.json", "{}\n")
            write_repo_file(root, "pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n")
            commit = commit_all(root)
            inventory = weekly_inventory.validate_inventory(fixture_inventory())
            verified = weekly_inventory.verify_inventory(
                root, inventory, expected_commit=commit
            )
            self.assertEqual(
                [item["error_stage"] for item in verified["subject_errors"]],
                ["inventory_invalid_lockfile"],
            )
            write_repo_file(root, "pnpm-lock.yaml", VALID_PNPM_LOCK)
            verified = weekly_inventory.verify_inventory(
                root, inventory, expected_commit=commit
            )
            self.assertIn("source_worktree_dirty", verified["global_errors"])
            verified = weekly_inventory.verify_inventory(
                root, inventory, expected_commit="9" * 40
            )
            self.assertIn("source_revision_mismatch", verified["global_errors"])

        if os.name != "nt":
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                init_git_repo(root)
                write_repo_file(root, "package.json", "{}\n")
                (root / "real-lock.yaml").write_text(VALID_PNPM_LOCK, encoding="utf-8")
                os.symlink("real-lock.yaml", root / "pnpm-lock.yaml")
                commit = commit_all(root)
                inventory = weekly_inventory.validate_inventory(fixture_inventory())
                verified = weekly_inventory.verify_inventory(
                    root, inventory, expected_commit=commit
                )
                self.assertEqual(
                    [item["error_stage"] for item in verified["subject_errors"]],
                    ["inventory_symlink_rejected"],
                )

    def test_published_artifacts_hook_fails_closed(self):
        published = [
            {
                "artifact": "release/linux-x64",
                "release": "v1.0.0",
                "platform": "linux-x64",
                "subject": "ghcr.io/example/app@sha256:" + "1" * 64,
                "scan_input": "published SBOM or immutable artifact",
                "scan_name": "example-image",
            }
        ]
        inventory = weekly_inventory.validate_inventory(
            fixture_inventory(published=published)
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            init_git_repo(root)
            write_repo_file(root, "package.json", "{}\n")
            write_repo_file(root, "pnpm-lock.yaml", VALID_PNPM_LOCK)
            commit = commit_all(root)
            verified = weekly_inventory.verify_inventory(
                root, inventory, expected_commit=commit
            )
            self.assertIn(
                "published_artifacts_not_implemented", verified["global_errors"]
            )


    def test_inventory_schema_rejects_unsafe_unrecognized_and_duplicate_fields(self):
        base = fixture_inventory()
        cases = {
            "schema": lambda d: d.update(schema_version=2),
            "unknown-top": lambda d: d.update(extra=True),
            "scope-fields": lambda d: d["scope"].pop("branch_policy"),
            "scope-kind": lambda d: d["scope"].update(kind="untrusted"),
            "scope-releases": lambda d: d["scope"].update(releases="all"),
            "scope-distribution": lambda d: d["scope"].update(distribution=""),
            "scope-control": lambda d: d["scope"].update(
                branch_policy="main\nother"
            ),
            "empty-subjects": lambda d: d.update(source_subjects=[]),
            "subject-fields": lambda d: d["source_subjects"][0].pop("coverage"),
            "subject-control": lambda d: d["source_subjects"][0].update(
                coverage="offline\nfixture"
            ),
            "artifact": lambda d: d["source_subjects"][0].update(
                artifact="Bad Artifact"
            ),
            "path": lambda d: d["source_subjects"][0].update(
                path="../pnpm-lock.yaml"
            ),
            "manifest": lambda d: d["source_subjects"][0].update(
                manifest="/abs/package.json"
            ),
            "ecosystem": lambda d: d["source_subjects"][0].update(ecosystem="npm"),
            "trivy-type": lambda d: d["source_subjects"][0].update(
                trivy_type="cargo"
            ),
            "trivy-target": lambda d: d["source_subjects"][0].update(
                trivy_target="other.lock"
            ),
            "lockfile-version": lambda d: d["source_subjects"][0].update(
                lockfile_version="10.0"
            ),
            "include-dev": lambda d: d["source_subjects"][0].update(
                include_dev="yes"
            ),
            "duplicate-artifact": lambda d: d["source_subjects"].append(
                {**d["source_subjects"][0], "path": "other/pnpm-lock.yaml"}
            ),
            "duplicate-path": lambda d: d["source_subjects"].append(
                {**d["source_subjects"][0], "artifact": "source/other"}
            ),
            "excluded-not-list": lambda d: d.update(excluded_lockfiles={}),
            "excluded-path": lambda d: d.update(
                excluded_lockfiles=[
                    {
                        "path": "../Gemfile.lock",
                        "ecosystem": "ruby",
                        "reason": "outside repository",
                    }
                ]
            ),
            "excluded-duplicate-source": lambda d: d.update(
                excluded_lockfiles=[
                    {
                        "path": "pnpm-lock.yaml",
                        "ecosystem": "pnpm",
                        "reason": "duplicate source path",
                    }
                ]
            ),
            "excluded-duplicate-entry": lambda d: d.update(
                excluded_lockfiles=[
                    {
                        "path": "docs/site/pnpm-lock.yaml",
                        "ecosystem": "pnpm",
                        "reason": "duplicate entry",
                    },
                    {
                        "path": "docs/site/pnpm-lock.yaml",
                        "ecosystem": "pnpm",
                        "reason": "duplicate entry",
                    },
                ]
            ),
            "unscanned-not-list": lambda d: d.update(unscanned_inventory={}),
            "unscanned-fields": lambda d: d.update(
                unscanned_inventory=[{"scope": "mobile"}]
            ),
            "unscanned-status": lambda d: d.update(
                unscanned_inventory=[
                    {
                        "scope": "mobile",
                        "ecosystem": "gradle",
                        "status": "unknown_classification",
                        "detail": "no lockfile",
                        "next_step": "add lockfile",
                    }
                ]
            ),
            "unscanned-control": lambda d: d.update(
                unscanned_inventory=[
                    {
                        "scope": "mobile",
                        "ecosystem": "gradle",
                        "status": "excluded_non_distributed",
                        "detail": "no\nlockfile",
                        "next_step": "add lockfile",
                    }
                ]
            ),
            "published-not-list": lambda d: d.update(published_artifacts={}),
            "published-fields": lambda d: d.update(
                published_artifacts=[{"artifact": "release/app"}]
            ),
            "published-artifact": lambda d: d.update(
                published_artifacts=[
                    {
                        "artifact": "Bad Artifact",
                        "release": "v1.0.0",
                        "platform": "linux-x64",
                        "subject": "sha256:" + "1" * 64,
                        "scan_input": "sbom",
                        "scan_name": "app",
                    }
                ]
            ),
            "published-duplicate-source": lambda d: d.update(
                published_artifacts=[
                    {
                        "artifact": "source/root-pnpm",
                        "release": "v1.0.0",
                        "platform": "linux-x64",
                        "subject": "sha256:" + "1" * 64,
                        "scan_input": "sbom",
                        "scan_name": "app",
                    }
                ]
            ),
            "published-control": lambda d: d.update(
                published_artifacts=[
                    {
                        "artifact": "release/app",
                        "release": "v1.0.0",
                        "platform": "linux-x64",
                        "subject": "sha256:" + "1" * 64,
                        "scan_input": "bad\nsbom",
                        "scan_name": "app",
                    }
                ]
            ),
        }
        for name, mutate in cases.items():
            data = copy.deepcopy(base)
            mutate(data)
            with self.subTest(case=name):
                with self.assertRaises(weekly_inventory.InventoryError):
                    weekly_inventory.validate_inventory(data)

    def test_inventory_loader_rejects_duplicate_keys_and_unreadable_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            duplicate = root / "duplicate.json"
            duplicate.write_text(
                '{"schema_version": 1, "schema_version": 1}', encoding="utf-8"
            )
            with self.assertRaises(weekly_inventory.InventoryError):
                weekly_inventory.load_inventory(duplicate)
            invalid_utf8 = root / "invalid.json"
            invalid_utf8.write_bytes(b"\xff\xfe")
            with self.assertRaises(weekly_inventory.InventoryError):
                weekly_inventory.load_inventory(invalid_utf8)
            with self.assertRaises(weekly_inventory.InventoryError):
                weekly_inventory.load_inventory(root / "missing.json")

    def test_lockfile_validation_rejects_corrupt_and_unsupported_formats(self):
        cases = [
            (b"\xff\xfe", "pnpm", "9.0", "UTF-8"),
            (VALID_PNPM_LOCK.encode("utf-8") + b"\0", "pnpm", "9.0", "NUL"),
            (
                b"lockfileVersion: '10.0'\npackages:\n  'a@1': {}\n",
                "pnpm",
                "9.0",
                "lockfileVersion",
            ),
            (
                b"lockfileVersion: '9.0'\n",
                "pnpm",
                "9.0",
                "packages section is missing",
            ),
            (b"version = 3\n[[package]]\n", "cargo", "4", "Cargo.lock version"),
            (b"version = 4\n", "cargo", "4", "no package entries"),
            (VALID_PNPM_LOCK.encode("utf-8"), "npm", "1", "not implemented"),
        ]
        for data, ecosystem, version, expected in cases:
            with self.subTest(expected=expected):
                problem = weekly_inventory._validate_lockfile_bytes(
                    data, ecosystem, version
                )
                self.assertIsNotNone(problem)
                self.assertIn(expected, problem)
        self.assertIsNone(
            weekly_inventory._validate_lockfile_bytes(
                VALID_CARGO_LOCK.encode("utf-8"), "cargo", "4"
            )
        )

    def test_inventory_rejects_lockfile_symlink_escaping_repository(self):
        if os.name == "nt":
            self.skipTest("symbolic link fixtures require POSIX semantics")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            init_git_repo(root)
            write_repo_file(root, "package.json", "{}\n")
            outside = root.parent / (root.name + "-outside-lock.yaml")
            outside.write_text(VALID_PNPM_LOCK, encoding="utf-8")
            try:
                os.symlink(outside, root / "pnpm-lock.yaml")
                commit = commit_all(root)
                inventory = weekly_inventory.validate_inventory(fixture_inventory())
                verified = weekly_inventory.verify_inventory(
                    root, inventory, expected_commit=commit
                )
                self.assertEqual(
                    [item["error_stage"] for item in verified["subject_errors"]],
                    ["inventory_scan_root_invalid"],
                )
            finally:
                outside.unlink(missing_ok=True)


def clean_subject(artifact="source/root-pnpm", **overrides):
    record = weekly_status.make_subject(
        artifact=artifact,
        ecosystem="pnpm",
        path="pnpm-lock.yaml",
        sha256=DIGEST,
        status="clean",
        packages_scanned=12,
    )
    record.update(overrides)
    return record


def finding_subject(artifact="source/root-pnpm", high=1, critical=0):
    return weekly_status.make_subject(
        artifact=artifact,
        ecosystem="pnpm",
        path="pnpm-lock.yaml",
        sha256=DIGEST,
        status="findings",
        packages_scanned=12,
        actionable_findings=high + critical,
        high=high,
        critical=critical,
    )


def error_subject(artifact="source/mobile-pnpm", stage="coverage_missing"):
    return weekly_status.make_subject(
        artifact=artifact,
        ecosystem="pnpm",
        path="mobile/pnpm-lock.yaml",
        sha256=DIGEST,
        status="error",
        error_stage=stage,
    )


class ScanLogicTests(unittest.TestCase):
    def subject(self):
        return {
            "artifact": ARTIFACT,
            "path": "pnpm-lock.yaml",
            "ecosystem": "pnpm",
            "trivy_type": "pnpm",
            "trivy_target": TARGET,
            "include_dev": True,
            "sha256": DIGEST,
            "commit": COMMIT,
        }

    def test_report_coverage_rejects_missing_ecosystem_or_packages(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report_path = root / "report.json"
            subject = self.subject()
            report_path.write_text(
                json.dumps(trivy_report([finding_vuln()])), encoding="utf-8"
            )
            _, packages, stage, _ = weekly_scan.verify_report_coverage(
                report_path, subject, SCAN_NAME
            )
            self.assertEqual(packages, 1)
            self.assertIsNone(stage)

            cases = [
                (
                    {**trivy_report([finding_vuln()]), "Results": []},
                    "coverage_missing",
                ),
                (
                    trivy_report([finding_vuln()], package_type="cargo"),
                    "coverage_missing",
                ),
                (
                    {
                        **trivy_report([finding_vuln()]),
                        "Results": [
                            {
                                "Target": TARGET,
                                "Type": "pnpm",
                                "Vulnerabilities": [],
                                "Packages": [],
                            }
                        ],
                    },
                    "coverage_missing",
                ),
                (
                    trivy_report([finding_vuln()], artifact_name="/source/other"),
                    "report_invalid",
                ),
                ([], "report_invalid"),
                (
                    {**trivy_report([finding_vuln()]), "Results": None},
                    "coverage_missing",
                ),
                (
                    {**trivy_report([finding_vuln()]), "Results": "not-an-array"},
                    "report_invalid",
                ),
                (
                    {**trivy_report([finding_vuln()]), "Results": ["not-an-object"]},
                    "report_invalid",
                ),
                (
                    {
                        "SchemaVersion": 2,
                        "ArtifactName": SCAN_NAME,
                        "ArtifactType": "filesystem",
                        "Results": [
                            {
                                "Target": TARGET,
                                "Type": PACKAGE_TYPE,
                                "Vulnerabilities": [],
                            }
                        ],
                    },
                    "coverage_missing",
                ),
                (
                    {
                        "SchemaVersion": 2,
                        "ArtifactName": SCAN_NAME,
                        "ArtifactType": "filesystem",
                        "Results": [
                            {
                                "Target": TARGET,
                                "Type": PACKAGE_TYPE,
                                "Packages": "not-an-array",
                            }
                        ],
                    },
                    "coverage_missing",
                ),
            ]
            for payload, expected_stage in cases:
                with self.subTest(expected_stage=expected_stage, payload=payload):
                    report_path.write_text(json.dumps(payload), encoding="utf-8")
                    _, _, stage, _ = weekly_scan.verify_report_coverage(
                        report_path, subject, SCAN_NAME
                    )
                    self.assertEqual(stage, expected_stage)
            report_path.write_text("{not-json", encoding="utf-8")
            _, _, stage, _ = weekly_scan.verify_report_coverage(
                report_path, subject, SCAN_NAME
            )
            self.assertEqual(stage, "report_invalid")

    def test_evaluate_subject_confirms_findings_with_real_evaluator(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report_path = root / "report.json"
            triage_path = root / "triage.json"
            register_path = root / "register.json"
            report_path.write_text(
                json.dumps(trivy_report([finding_vuln()])), encoding="utf-8"
            )
            register_path.write_text(
                json.dumps({"version": 1, "exceptions": []}), encoding="utf-8"
            )
            evaluation, stage, _ = weekly_scan.evaluate_subject(
                self.subject(), report_path, triage_path, register_path, SCAN_NAME
            )
            self.assertIsNone(stage)
            self.assertEqual(evaluation, (1, 0))
            self.assertTrue(triage_path.exists())
            triage_path.unlink()
            register_path.write_text(
                json.dumps({"version": 2, "exceptions": []}), encoding="utf-8"
            )
            evaluation, stage, _ = weekly_scan.evaluate_subject(
                self.subject(), report_path, triage_path, register_path, SCAN_NAME
            )
            self.assertIsNone(evaluation)
            self.assertEqual(stage, "evaluation_failed")
            self.assertFalse(triage_path.exists())


TRIVY_IMAGE = "aquasec/trivy:0.76.1@sha256:" + "e" * 64
VALID_CARGO_LOCK = (
    "version = 4\n"
    "\n"
    "[[package]]\n"
    'name = "example-crate"\n'
    'version = "0.1.0"\n'
)


def scan_subject(
    artifact,
    path,
    *,
    ecosystem="pnpm",
    include_dev=True,
    manifest=None,
):
    if manifest is None:
        manifest = (
            "package.json"
            if ecosystem == "pnpm"
            else str(Path(path).with_name("Cargo.toml"))
        )
    return {
        "artifact": artifact,
        "path": path,
        "manifest": manifest,
        "ecosystem": ecosystem,
        "trivy_type": ecosystem,
        "trivy_target": Path(path).name,
        "lockfile_version": "9.0" if ecosystem == "pnpm" else "4",
        "include_dev": include_dev,
        "coverage": "offline fixture",
    }


def scan_inventory(subjects):
    inventory = fixture_inventory()
    inventory["source_subjects"] = subjects
    return inventory


def setup_scan_checkout(root, subjects, extra_files=None):
    root.mkdir(parents=True, exist_ok=True)
    init_git_repo(root)
    for subject in subjects:
        if subject["ecosystem"] == "pnpm":
            write_repo_file(root, subject["manifest"], "{}\n")
            write_repo_file(root, subject["path"], VALID_PNPM_LOCK)
        else:
            write_repo_file(
                root,
                subject["manifest"],
                '[package]\nname = "example-crate"\nversion = "0.1.0"\n',
            )
            write_repo_file(root, subject["path"], VALID_CARGO_LOCK)
    write_repo_file(
        root,
        ".security/vulnerabilities.json",
        json.dumps({"version": 1, "exceptions": []}) + "\n",
    )
    for relative, content in (extra_files or {}).items():
        if isinstance(content, bytes):
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        else:
            write_repo_file(root, relative, content)
    return commit_all(root)


def write_scan_inventory(path, subjects):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(scan_inventory(subjects)) + "\n", encoding="utf-8")
    return path


FAKE_RUNTIME_SCRIPT = """import json
import sys
import time
from pathlib import Path

scenario = json.loads(Path(__SCENARIO__).read_text(encoding="utf-8"))
log_path = Path(__LOG__)
args = sys.argv[1:]
with log_path.open("a", encoding="utf-8") as handle:
    handle.write(json.dumps(args) + "\\n")
volumes = {}
for index, value in enumerate(args):
    if value == "--volume":
        host, container, _mode = args[index + 1].split(":", 2)
        volumes[container] = host
relative = args[-1][len("/source/"):]
action = scenario.get(relative, {"exit": 70, "stderr": "unmapped synthetic subject"})
if action.get("sleep"):
    time.sleep(action["sleep"])
if action.get("stdout"):
    sys.stdout.write(action["stdout"])
if action.get("stderr"):
    sys.stderr.write(action["stderr"])
if action.get("exit", 0) != 0:
    raise SystemExit(action["exit"])
output = Path(volumes["/reports"]) / Path(args[args.index("--output") + 1]).name
if "raw" in action:
    output.write_text(action["raw"], encoding="utf-8")
elif "report" in action:
    output.write_text(json.dumps(action["report"]), encoding="utf-8")
"""


def make_fake_runtime(bin_dir, scenario_path, log_path):
    bin_dir.mkdir(parents=True, exist_ok=True)
    runtime = bin_dir / "podman"
    script = FAKE_RUNTIME_SCRIPT.replace(
        "__SCENARIO__", json.dumps(str(scenario_path))
    ).replace("__LOG__", json.dumps(str(log_path)))
    runtime.write_text("#!" + sys.executable + "\n" + script, encoding="utf-8")
    runtime.chmod(0o755)
    return runtime


def scan_runtime_fixture(temp_root, scenario):
    temp_root.mkdir(parents=True, exist_ok=True)
    scenario_path = temp_root / "scanner-scenario.json"
    scenario_path.write_text(json.dumps(scenario), encoding="utf-8")
    log_path = temp_root / "scanner-invocations.jsonl"
    runtime = make_fake_runtime(temp_root / "bin", scenario_path, log_path)
    return runtime, log_path


@contextlib.contextmanager
def modified_environment(**updates):
    previous = {key: os.environ.get(key) for key in updates}
    try:
        for key, value in updates.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        yield
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def scan_namespace(
    repo_root,
    inventory,
    temp_root,
    status_output,
    *,
    register=None,
    image=TRIVY_IMAGE,
    branch="refs/heads/main",
    expected_commit=None,
    runtime="auto",
    timeout_seconds=5,
):
    return types.SimpleNamespace(
        repo_root=Path(repo_root),
        inventory=Path(inventory),
        register=None if register is None else Path(register),
        trivy_image=image,
        branch_ref=branch,
        expected_commit=expected_commit,
        temp_root=str(temp_root),
        cache_dir=None,
        container_runtime=runtime,
        timeout_seconds=timeout_seconds,
        status_output=Path(status_output),
    )


def run_scan_cli(
    repo_root,
    inventory,
    temp_root,
    status_output,
    *,
    register=None,
    image=TRIVY_IMAGE,
    branch="refs/heads/main",
    expected_commit=None,
    runtime=None,
):
    argv = [
        "--repo-root",
        str(repo_root),
        "--inventory",
        str(inventory),
        "--trivy-image",
        image,
        "--branch-ref",
        branch,
        "--temp-root",
        str(temp_root),
        "--status-output",
        str(status_output),
    ]
    if register is not None:
        argv.extend(["--register", str(register)])
    if expected_commit is not None:
        argv.extend(["--expected-commit", expected_commit])
    if runtime is not None:
        argv.extend(["--container-runtime", runtime])
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = weekly_scan.main(argv)
    status = None
    if Path(status_output).is_file():
        status = json.loads(Path(status_output).read_text(encoding="utf-8"))
    return code, status, stdout.getvalue(), stderr.getvalue()


@unittest.skipIf(os.name == "nt", "synthetic container runtime uses a POSIX shim")
class SyntheticScanTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_synthetic_scan_preserves_findings_when_other_subjects_fail(self):
        repo = self.root / "repo"
        subjects = [
            scan_subject("source/root-pnpm", "pnpm-lock.yaml"),
            scan_subject(
                "source/mobile-pnpm",
                "mobile/pnpm-lock.yaml",
                manifest="mobile/package.json",
            ),
            scan_subject(
                "source/cargo",
                "native/Cargo.lock",
                ecosystem="cargo",
                include_dev=False,
            ),
        ]
        commit = setup_scan_checkout(repo, subjects)
        mobile_digest = hashlib.sha256(
            (repo / "mobile/pnpm-lock.yaml").read_bytes()
        ).hexdigest()
        register = {
            "version": 1,
            "exceptions": [
                exception_record(
                    id="CVE-2099-00003",
                    artifact="source/mobile-pnpm",
                    subject=(
                        f"source@{commit}:mobile/pnpm-lock.yaml@sha256:{mobile_digest}"
                    ),
                    target="pnpm-lock.yaml",
                    package_type="pnpm",
                    package="example-mobile",
                    installed_version="1.0.0",
                    severity="HIGH",
                    fixed_version="",
                )
            ],
        }
        write_repo_file(
            repo, ".security/vulnerabilities.json", json.dumps(register) + "\n"
        )
        inventory = write_scan_inventory(
            self.root / "inventory.json",
            subjects,
        )
        root_report = trivy_report(
            [
                finding_vuln(
                    vulnerability_id="CVE-2099-00001",
                    package="root-high",
                ),
                finding_vuln(
                    vulnerability_id="CVE-2099-00002",
                    package="root-critical",
                    severity="CRITICAL",
                ),
            ],
            artifact_name="/source/pnpm-lock.yaml",
        )
        mobile_report = trivy_report(
            [
                finding_vuln(
                    vulnerability_id="CVE-2099-00003",
                    package="example-mobile",
                )
            ],
            artifact_name="/source/mobile/pnpm-lock.yaml",
        )
        job_temp = self.root / "job-temp"
        _, log_path = scan_runtime_fixture(
            job_temp,
            {
                "pnpm-lock.yaml": {"report": root_report},
                "mobile/pnpm-lock.yaml": {"report": mobile_report},
                "native/Cargo.lock": {
                    "exit": 2,
                    "stdout": "scanner stderr private detail\nforged line\x00\r\n",
                },
            },
        )
        status_path = self.root / "status.json"
        with modified_environment(
            PATH=f"{job_temp / 'bin'}{os.pathsep}{os.environ.get('PATH', '')}"
        ):
            code, status, stdout, stderr = run_scan_cli(
                repo,
                inventory,
                job_temp,
                status_path,
                expected_commit=commit,
            )
        self.assertEqual(code, 1)
        self.assertIsNotNone(status)
        weekly_status.validate_status(status)
        self.assertTrue(status["operational_failure"])
        self.assertFalse(status["scan_completed"])
        self.assertTrue(status["vulnerabilities_found"])
        self.assertEqual(status["actionable_findings"], 2)
        self.assertEqual(status["failure_stages"], ["scanner_failed"])
        by_artifact = {item["artifact"]: item for item in status["subjects"]}
        self.assertEqual(by_artifact["source/root-pnpm"]["status"], "findings")
        self.assertEqual(by_artifact["source/root-pnpm"]["high"], 1)
        self.assertEqual(by_artifact["source/root-pnpm"]["critical"], 1)
        self.assertEqual(by_artifact["source/root-pnpm"]["actionable_findings"], 2)
        self.assertEqual(by_artifact["source/root-pnpm"]["packages_scanned"], 1)
        self.assertEqual(by_artifact["source/mobile-pnpm"]["status"], "clean")
        self.assertEqual(by_artifact["source/mobile-pnpm"]["actionable_findings"], 0)
        self.assertEqual(by_artifact["source/cargo"]["status"], "error")
        self.assertEqual(by_artifact["source/cargo"]["error_stage"], "scanner_failed")
        self.assertEqual(by_artifact["source/cargo"]["packages_scanned"], 0)
        self.assertNotIn("scanner stderr private detail", json.dumps(status))
        self.assertIn("scanner stderr private detail", stderr)
        self.assertIn("scanner_failed", stderr)
        for line in stderr.splitlines():
            self.assertTrue(all(0x20 <= ord(char) < 0x7F for char in line), line)
        self.assertIn("Actionable HIGH/CRITICAL findings: 2", stdout)
        invocations = [
            json.loads(line)
            for line in log_path.read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual(len(invocations), 3)
        by_source = {args[-1]: args for args in invocations}
        self.assertEqual(
            set(by_source),
            {
                "/source/pnpm-lock.yaml",
                "/source/mobile/pnpm-lock.yaml",
                "/source/native/Cargo.lock",
            },
        )
        self.assertIn("--include-dev-deps", by_source["/source/pnpm-lock.yaml"])
        self.assertIn("--include-dev-deps", by_source["/source/mobile/pnpm-lock.yaml"])
        self.assertNotIn("--include-dev-deps", by_source["/source/native/Cargo.lock"])
        for args in invocations:
            volumes = [
                args[index + 1] for index, value in enumerate(args) if value == "--volume"
            ]
            source_volume = next(
                volume for volume in volumes if volume.endswith(":/source:ro")
            )
            self.assertTrue(any(volume.endswith(":/work:rw") for volume in volumes))
            self.assertTrue(any(volume.endswith(":/reports:rw") for volume in volumes))
            self.assertTrue(any(volume.endswith(":/cache:rw") for volume in volumes))
            self.assertEqual(args[args.index("--scanners") + 1], "vuln")
            self.assertEqual(args[args.index("--ignorefile") + 1], "")
            self.assertEqual(args[args.index("--format") + 1], "json")
            self.assertIn(TRIVY_IMAGE, args)
            self.assertTrue(args[args.index("--output") + 1].startswith("/reports/"))
            if args[-1] == "/source/native/Cargo.lock":
                staged = Path(source_volume.rsplit(":", 2)[0]) / "native/Cargo.lock"
                self.assertEqual(staged.read_bytes(), VALID_CARGO_LOCK.encode())

    def test_synthetic_clean_scan_writes_summary_without_alert(self):
        repo = self.root / "repo"
        subjects = [scan_subject("source/root-pnpm", "pnpm-lock.yaml")]
        commit = setup_scan_checkout(repo, subjects)
        inventory = write_scan_inventory(self.root / "inventory.json", subjects)
        report = trivy_report(
            [finding_vuln(severity="LOW")],
            artifact_name="/source/pnpm-lock.yaml",
        )
        job_temp = self.root / "job-temp"
        _, _ = scan_runtime_fixture(job_temp, {"pnpm-lock.yaml": {"report": report}})
        status_path = self.root / "status.json"
        summary_path = self.root / "step-summary.md"
        with modified_environment(
            PATH=f"{job_temp / 'bin'}{os.pathsep}{os.environ.get('PATH', '')}",
            GITHUB_STEP_SUMMARY=str(summary_path),
        ):
            code, status, stdout, stderr = run_scan_cli(
                repo,
                inventory,
                job_temp,
                status_path,
                expected_commit=commit,
            )
        self.assertEqual(code, 0, stderr)
        self.assertFalse(status["operational_failure"])
        self.assertTrue(status["scan_completed"])
        self.assertFalse(status["vulnerabilities_found"])
        self.assertEqual(status["subjects"][0]["status"], "clean")
        self.assertEqual(status["subjects"][0]["packages_scanned"], 1)
        self.assertTrue(status_path.is_file())
        self.assertIn("Actionable HIGH/CRITICAL findings: 0", stdout)
        summary = summary_path.read_text(encoding="utf-8")
        self.assertIn("Weekly vulnerability scan for `refs/heads/main`", summary)
        self.assertIn("Scan completed: yes", summary)
        self.assertIn("`source/root-pnpm`", summary)

    def test_synthetic_scan_reports_invalid_and_empty_results_as_operational(self):
        repo = self.root / "repo"
        subjects = [
            scan_subject("source/root-pnpm", "pnpm-lock.yaml"),
            scan_subject(
                "source/mobile-pnpm",
                "mobile/pnpm-lock.yaml",
                manifest="mobile/package.json",
            ),
            scan_subject(
                "source/cloud-pnpm",
                "cloud/pnpm-lock.yaml",
                manifest="cloud/package.json",
            ),
        ]
        commit = setup_scan_checkout(repo, subjects)
        inventory = write_scan_inventory(self.root / "inventory.json", subjects)
        job_temp = self.root / "job-temp"
        scan_runtime_fixture(
            job_temp,
            {
                "pnpm-lock.yaml": {"raw": "{not-json"},
                "mobile/pnpm-lock.yaml": {
                    "report": {
                        "SchemaVersion": 2,
                        "ArtifactName": "/source/mobile/pnpm-lock.yaml",
                        "ArtifactType": "filesystem",
                        "Results": [],
                    }
                },
                "cloud/pnpm-lock.yaml": {
                    "report": {
                        "SchemaVersion": 2,
                        "ArtifactName": "/source/cloud/pnpm-lock.yaml",
                        "ArtifactType": "filesystem",
                    }
                },
            },
        )
        with modified_environment(
            PATH=f"{job_temp / 'bin'}{os.pathsep}{os.environ.get('PATH', '')}"
        ):
            code, status, _, stderr = run_scan_cli(
                repo,
                inventory,
                job_temp,
                self.root / "status.json",
                expected_commit=commit,
            )
        self.assertEqual(code, 1)
        self.assertTrue(status["operational_failure"])
        self.assertIsNone(status["vulnerabilities_found"])
        self.assertEqual(
            status["failure_stages"], ["coverage_missing", "report_invalid"]
        )
        by_artifact = {item["artifact"]: item for item in status["subjects"]}
        self.assertEqual(
            by_artifact["source/root-pnpm"]["error_stage"], "report_invalid"
        )
        self.assertEqual(
            by_artifact["source/mobile-pnpm"]["error_stage"], "coverage_missing"
        )
        self.assertEqual(
            by_artifact["source/cloud-pnpm"]["error_stage"], "coverage_missing"
        )
        self.assertIn("report_invalid", stderr)
        self.assertIn("coverage_missing", stderr)

    def test_synthetic_scan_reports_evaluator_contract_failure(self):
        repo = self.root / "repo"
        subjects = [scan_subject("source/root-pnpm", "pnpm-lock.yaml")]
        commit = setup_scan_checkout(repo, subjects)
        inventory = write_scan_inventory(self.root / "inventory.json", subjects)
        report = trivy_report(
            [finding_vuln()], artifact_name="/source/pnpm-lock.yaml"
        )
        report["SchemaVersion"] = 1
        job_temp = self.root / "job-temp"
        scan_runtime_fixture(job_temp, {"pnpm-lock.yaml": {"report": report}})
        with modified_environment(
            PATH=f"{job_temp / 'bin'}{os.pathsep}{os.environ.get('PATH', '')}"
        ):
            code, status, _, stderr = run_scan_cli(
                repo,
                inventory,
                job_temp,
                self.root / "status.json",
                expected_commit=commit,
            )
        self.assertEqual(code, 1)
        self.assertTrue(status["operational_failure"])
        self.assertEqual(status["failure_stages"], ["evaluation_failed"])
        self.assertEqual(status["subjects"][0]["error_stage"], "evaluation_failed")
        self.assertIn("evaluation_failed", stderr)
        self.assertIn("SchemaVersion", stderr)

    def test_synthetic_scan_handles_scanner_timeout_exec_error_and_empty_failure(self):
        repo = self.root / "repo"
        subjects = [scan_subject("source/root-pnpm", "pnpm-lock.yaml")]
        commit = setup_scan_checkout(repo, subjects)
        inventory = write_scan_inventory(self.root / "inventory.json", subjects)
        cases = [
            ("timeout", {"sleep": 2}, 0.2, "Trivy timed out"),
            ("exec-error", None, 5, "scanner_failed"),
            ("empty-failure", {"exit": 3}, 5, "Trivy exited nonzero"),
        ]
        for name, action, timeout, expected_detail in cases:
            with self.subTest(case=name):
                job_temp = self.root / f"job-{name}"
                job_temp.mkdir()
                if action is None:
                    bin_dir = job_temp / "bin"
                    bin_dir.mkdir()
                    runtime = bin_dir / "podman"
                    runtime.write_text(
                        "#!/nonexistent/orca-weekly-scan-python\n", encoding="utf-8"
                    )
                    runtime.chmod(0o755)
                else:
                    scan_runtime_fixture(
                        job_temp, {"pnpm-lock.yaml": action}
                    )
                with modified_environment(
                    PATH=f"{job_temp / 'bin'}{os.pathsep}{os.environ.get('PATH', '')}"
                ):
                    status, details, code = weekly_scan.run_scan(
                        scan_namespace(
                            repo,
                            inventory,
                            job_temp,
                            self.root / f"status-{name}.json",
                            expected_commit=commit,
                            timeout_seconds=timeout,
                        )
                    )
                self.assertEqual(code, 1)
                self.assertEqual(status["failure_stages"], ["scanner_failed"])
                self.assertEqual(
                    status["subjects"][0]["error_stage"], "scanner_failed"
                )
                self.assertTrue(
                    any(expected_detail in detail for detail in details), details
                )

    def test_scan_rejects_fatal_configuration_and_revision_integrity(self):
        with self.subTest(case="register-image-runtime"):
            repo = self.root / "fatal-config"
            subjects = [scan_subject("source/root-pnpm", "pnpm-lock.yaml")]
            commit = setup_scan_checkout(repo, subjects)
            inventory = write_scan_inventory(self.root / "fatal-inventory.json", subjects)
            bad_register = repo / "bad-register.json"
            bad_register.write_text(
                json.dumps({"version": 2, "exceptions": []}), encoding="utf-8"
            )
            git_path = shutil.which("git")
            self.assertIsNotNone(git_path)
            only_bin = self.root / "only-git-bin"
            only_bin.mkdir()
            (only_bin / "git").symlink_to(git_path)
            job_temp = self.root / "fatal-job"
            with modified_environment(PATH=str(only_bin)):
                status, details, code = weekly_scan.run_scan(
                    scan_namespace(
                        repo,
                        inventory,
                        job_temp,
                        self.root / "fatal-status.json",
                        register=bad_register,
                        image="aquasec/trivy:latest",
                        expected_commit=commit,
                    )
                )
            self.assertEqual(code, 1)
            self.assertEqual(
                status["failure_stages"],
                [
                    "register_invalid",
                    "scanner_image_unpinned",
                    "scanner_runtime_missing",
                ],
            )
            self.assertEqual(status["subjects"][0]["error_stage"], "register_invalid")
            self.assertTrue(any("register_invalid" in item for item in details))
            self.assertTrue(any("scanner_image_unpinned" in item for item in details))
            self.assertTrue(any("scanner_runtime_missing" in item for item in details))

        with self.subTest(case="expected-commit-mismatch"):
            repo = self.root / "mismatch-repo"
            subjects = [scan_subject("source/root-pnpm", "pnpm-lock.yaml")]
            setup_scan_checkout(repo, subjects)
            inventory = write_scan_inventory(self.root / "mismatch-inventory.json", subjects)
            status, _, code = weekly_scan.run_scan(
                scan_namespace(
                    repo,
                    inventory,
                    self.root / "mismatch-job",
                    self.root / "mismatch-status.json",
                    expected_commit="9" * 40,
                )
            )
            self.assertEqual(code, 1)
            self.assertEqual(status["failure_stages"], ["source_revision_mismatch"])
            self.assertEqual(
                status["subjects"][0]["error_stage"], "source_revision_mismatch"
            )

        with self.subTest(case="dirty-worktree"):
            repo = self.root / "dirty-repo"
            subjects = [scan_subject("source/root-pnpm", "pnpm-lock.yaml")]
            commit = setup_scan_checkout(repo, subjects)
            with (repo / "pnpm-lock.yaml").open("a", encoding="utf-8") as handle:
                handle.write("# modified after commit\n")
            inventory = write_scan_inventory(self.root / "dirty-inventory.json", subjects)
            status, _, code = weekly_scan.run_scan(
                scan_namespace(
                    repo,
                    inventory,
                    self.root / "dirty-job",
                    self.root / "dirty-status.json",
                    expected_commit=commit,
                )
            )
            self.assertEqual(code, 1)
            self.assertEqual(status["failure_stages"], ["source_worktree_dirty"])
            self.assertEqual(
                status["subjects"][0]["error_stage"], "source_worktree_dirty"
            )

    def test_scan_rejects_invalid_branch_inventory_and_staging_root(self):
        repo = self.root / "repo"
        subjects = [scan_subject("source/root-pnpm", "pnpm-lock.yaml")]
        commit = setup_scan_checkout(repo, subjects)
        inventory = write_scan_inventory(self.root / "inventory.json", subjects)
        invalid = scan_namespace(
            repo,
            inventory,
            self.root / "job-branch",
            self.root / "status-branch.json",
            branch="refs/heads/main\ninjected",
        )
        status, details, code = weekly_scan.run_scan(invalid)
        self.assertIsNone(status)
        self.assertEqual(code, 2)
        self.assertIn("branch ref", details[0])
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = weekly_scan.main(
                [
                    "--repo-root",
                    str(repo),
                    "--inventory",
                    str(inventory),
                    "--trivy-image",
                    TRIVY_IMAGE,
                    "--branch-ref",
                    "refs/heads/main\ninjected",
                    "--status-output",
                    str(self.root / "never-written.json"),
                ]
            )
        self.assertEqual(code, 1)
        self.assertFalse((self.root / "never-written.json").exists())

        missing_inventory = self.root / "missing-inventory.json"
        status, _, code = weekly_scan.run_scan(
            scan_namespace(
                repo,
                missing_inventory,
                self.root / "job-inventory",
                self.root / "status-inventory.json",
                expected_commit=commit,
            )
        )
        self.assertEqual(code, 1)
        self.assertEqual(status["failure_stages"], ["inventory_invalid"])
        self.assertEqual(status["commit"], commit)
        status, _, code = weekly_scan.run_scan(
            scan_namespace(
                repo,
                missing_inventory,
                self.root / "job-inventory-repo",
                self.root / "status-inventory-repo.json",
                expected_commit="not-a-commit",
            )
        )
        self.assertEqual(code, 1)
        self.assertEqual(status["commit"], commit)
        non_repo = self.root / "not-a-repo"
        non_repo.mkdir()
        status, _, code = weekly_scan.run_scan(
            scan_namespace(
                non_repo,
                missing_inventory,
                self.root / "job-inventory-zero",
                self.root / "status-inventory-zero.json",
                expected_commit=None,
            )
        )
        self.assertEqual(code, 1)
        self.assertEqual(status["commit"], "0" * 40)

        job_temp = self.root / "job-scan-root"
        job_temp.mkdir()
        (job_temp / "weekly-scan").write_text("blocking file\n", encoding="utf-8")
        scan_runtime_fixture(job_temp, {})
        with modified_environment(
            PATH=f"{job_temp / 'bin'}{os.pathsep}{os.environ.get('PATH', '')}"
        ):
            status, details, code = weekly_scan.run_scan(
                scan_namespace(
                    repo,
                    inventory,
                    job_temp,
                    self.root / "status-scan-root.json",
                    expected_commit=commit,
                )
            )
        self.assertEqual(code, 1)
        self.assertEqual(status["failure_stages"], ["inventory_scan_root_invalid"])
        self.assertEqual(
            status["subjects"][0]["error_stage"], "inventory_scan_root_invalid"
        )
        self.assertTrue(any("inventory_scan_root_invalid" in item for item in details))

    def test_scan_staging_and_register_helpers_reject_untrusted_inputs(self):
        temp_root = self.root / "temp-root"
        temp_root.mkdir()
        outside = self.root / "outside"
        outside.mkdir()
        with self.assertRaises(OSError):
            weekly_scan.prepare_scan_dir(temp_root, temp_root)
        with self.assertRaises(OSError):
            weekly_scan.prepare_scan_dir(temp_root, outside)
        existing = temp_root / "weekly-scan"
        existing.mkdir()
        (existing / "stale.txt").write_text("stale\n", encoding="utf-8")
        source_dir, _, _ = weekly_scan.prepare_scan_dir(temp_root, existing)
        self.assertFalse((existing / "stale.txt").exists())
        with self.assertRaises(OSError):
            weekly_scan.stage_subject(
                source_dir,
                {"path": "../escape.yaml", "bytes": b"x", "sha256": hashlib.sha256(b"x").hexdigest()},
            )
        with self.assertRaises(OSError):
            weekly_scan.stage_subject(
                source_dir,
                {"path": "nested/lock.yaml", "bytes": b"changed", "sha256": "0" * 64},
            )
        staged = weekly_scan.stage_subject(
            source_dir,
            {
                "path": "nested/lock.yaml",
                "bytes": b"verified",
                "sha256": hashlib.sha256(b"verified").hexdigest(),
            },
        )
        self.assertEqual(staged.read_bytes(), b"verified")

        repo = self.root / "register-repo"
        repo.mkdir()
        init_git_repo(repo)
        write_repo_file(repo, "package.json", "{}\n")
        commit_all(repo)
        ok, detail = weekly_scan.check_register(repo, repo / "missing.json")
        self.assertFalse(ok)
        self.assertIn("symbolic link", detail)
        valid_path = repo / "register.json"
        valid_path.write_text(
            json.dumps({"version": 1, "exceptions": []}), encoding="utf-8"
        )
        self.assertEqual(weekly_scan.check_register(repo, valid_path), (True, None))
        invalid_path = repo / "invalid-register.json"
        invalid_path.write_text(
            json.dumps({"version": 2, "exceptions": []}), encoding="utf-8"
        )
        ok, detail = weekly_scan.check_register(repo, invalid_path)
        self.assertFalse(ok)
        self.assertIn("version", detail)
        outside_register = self.root / "outside-register.json"
        outside_register.write_text(
            json.dumps({"version": 1, "exceptions": []}), encoding="utf-8"
        )
        ok, detail = weekly_scan.check_register(repo, outside_register)
        self.assertFalse(ok)
        self.assertIn("outside the repository", detail)
        link = repo / "register-link.json"
        link.symlink_to(valid_path)
        ok, detail = weekly_scan.check_register(repo, link)
        self.assertFalse(ok)
        self.assertIn("symbolic link", detail)

    def test_write_status_reports_unwritable_summary_and_status(self):
        status = weekly_status.build_status(
            "refs/heads/main", COMMIT, [clean_subject()]
        )
        summary_dir = self.root / "summary-dir"
        summary_dir.mkdir()
        output_dir = self.root / "output-dir"
        output_dir.mkdir()
        details = []
        stdout = io.StringIO()
        with modified_environment(GITHUB_STEP_SUMMARY=str(summary_dir)):
            with contextlib.redirect_stdout(stdout):
                ok = weekly_scan.write_status(status, output_dir, details)
        self.assertFalse(ok)
        self.assertTrue(any("cannot append step summary" in item for item in details))
        self.assertTrue(any("cannot write sanitized status" in item for item in details))
        self.assertEqual(stdout.getvalue(), "")


class StatusTests(unittest.TestCase):
    def test_findings_with_failed_subject_stays_visible_and_fails_exit(self):
        status = weekly_status.build_status(
            "refs/heads/main",
            COMMIT,
            [finding_subject(), error_subject()],
        )
        self.assertTrue(status["operational_failure"])
        self.assertFalse(status["scan_completed"])
        self.assertTrue(status["vulnerabilities_found"])
        self.assertEqual(status["actionable_findings"], 1)
        self.assertEqual(status["failure_stages"], ["coverage_missing"])
        self.assertEqual(weekly_status.exit_code(status), 1)

    def test_findings_only_is_successful(self):
        status = weekly_status.build_status(
            "refs/heads/main", COMMIT, [finding_subject(high=0, critical=1)]
        )
        self.assertFalse(status["operational_failure"])
        self.assertTrue(status["scan_completed"])
        self.assertTrue(status["vulnerabilities_found"])
        self.assertEqual(status["actionable_findings"], 1)
        self.assertEqual(weekly_status.exit_code(status), 0)

    def test_clean_status_is_successful(self):
        status = weekly_status.build_status(
            "refs/heads/main", COMMIT, [clean_subject()]
        )
        self.assertFalse(status["operational_failure"])
        self.assertFalse(status["vulnerabilities_found"])
        self.assertEqual(weekly_status.exit_code(status), 0)

    def test_operational_status_without_completed_subjects_has_unknown_findings(self):
        status = weekly_status.build_status(
            "refs/heads/main",
            COMMIT,
            [error_subject(artifact="source/root-pnpm", stage="scanner_failed")],
        )
        self.assertIsNone(status["vulnerabilities_found"])
        self.assertTrue(status["operational_failure"])

    def test_status_validation_rejects_injection_and_inconsistent_counts(self):
        status = weekly_status.build_status(
            "refs/heads/main", COMMIT, [clean_subject()]
        )
        with self.assertRaises(weekly_status.StatusError):
            weekly_status.validate_status({**status, "extra": "value"})
        with self.assertRaises(weekly_status.StatusError):
            weekly_status.validate_status(
                {**status, "branch_ref": "refs/heads/main\ninjected"}
            )
        with self.assertRaises(weekly_status.StatusError):
            weekly_status.validate_status(
                {**status, "actionable_findings": 1}
            )
        tampered = json.loads(json.dumps(status))
        tampered["subjects"][0]["status"] = "findings"
        tampered["subjects"][0]["actionable_findings"] = 1
        tampered["subjects"][0]["critical"] = 1
        with self.assertRaises(weekly_status.StatusError):
            weekly_status.validate_status(tampered)


    def test_branch_path_and_subject_validation_rejects_malformed_values(self):
        self.assertTrue(weekly_status.is_valid_branch_ref("refs/heads/feature/x"))
        for value in (
            None,
            "main",
            "refs/heads/",
            "refs/heads/main/",
            "refs/heads//main",
            "refs/heads/../main",
            "refs/heads/main..x",
        ):
            with self.subTest(branch=value):
                self.assertFalse(weekly_status.is_valid_branch_ref(value))
        self.assertTrue(
            weekly_status.is_safe_relative_path("nested/pnpm-lock.yaml")
        )
        for value in (
            None,
            "/abs",
            "trailing/",
            "a//b",
            ".",
            "..",
            "a/../b",
            "a/./b",
            "bad\npath",
        ):
            with self.subTest(path=value):
                self.assertFalse(weekly_status.is_safe_relative_path(value))
        self.assertTrue(weekly_status.is_valid_commit(COMMIT))
        for value in (None, COMMIT.upper(), "a" * 39, "g" * 40):
            with self.subTest(commit=value):
                self.assertFalse(weekly_status.is_valid_commit(value))
        subject_cases = {
            "extra-field": lambda s: s.update(extra="x"),
            "artifact": lambda s: s.update(artifact="Bad Artifact"),
            "ecosystem": lambda s: s.update(ecosystem="npm"),
            "path": lambda s: s.update(path="../pnpm-lock.yaml"),
            "sha256": lambda s: s.update(sha256="BAD"),
            "status": lambda s: s.update(status="unknown"),
            "packages": lambda s: s.update(packages_scanned="12"),
            "counts": lambda s: s.update(high=1, critical=0, actionable_findings=0),
            "completed-error-stage": lambda s: s.update(
                error_stage="scanner_failed"
            ),
            "completed-missing-digest": lambda s: s.update(sha256=None),
            "completed-zero-packages": lambda s: s.update(packages_scanned=0),
            "clean-with-findings": lambda s: s.update(
                actionable_findings=1, high=1, critical=0
            ),
            "findings-without-count": lambda s: s.update(status="findings"),
        }
        for name, mutate in subject_cases.items():
            item = clean_subject()
            mutate(item)
            with self.subTest(subject_case=name):
                with self.assertRaises(weekly_status.StatusError):
                    weekly_status.validate_subject(item, 0)
        for name, mutate in {
            "bad-error-stage": lambda s: s.update(error_stage="unknown"),
            "error-with-findings": lambda s: s.update(
                actionable_findings=1, high=1
            ),
        }.items():
            item = error_subject()
            mutate(item)
            with self.subTest(error_subject_case=name):
                with self.assertRaises(weekly_status.StatusError):
                    weekly_status.validate_subject(item, 0)

    def test_status_validation_rejects_inconsistent_aggregates_and_expectations(self):
        clean = weekly_status.build_status(
            "refs/heads/main", COMMIT, [clean_subject()]
        )
        finding = weekly_status.build_status(
            "refs/heads/main", COMMIT, [finding_subject()]
        )
        error = weekly_status.build_status(
            "refs/heads/main", COMMIT, [error_subject()]
        )
        mixed = weekly_status.build_status(
            "refs/heads/main",
            COMMIT,
            [finding_subject(), error_subject()],
        )
        unsorted_errors = weekly_status.build_status(
            "refs/heads/main",
            COMMIT,
            [
                error_subject(artifact="source/a", stage="scanner_failed"),
                error_subject(artifact="source/b", stage="coverage_missing"),
            ],
        )

        def changed(source, **changes):
            data = copy.deepcopy(source)
            data.update(changes)
            return data

        cases = [
            ("schema", changed(clean, schema=2), {}),
            ("branch", changed(clean, branch_ref="refs/heads/main\nbad"), {}),
            ("commit", changed(clean, commit=COMMIT.upper()), {}),
            (
                "expected-branch",
                clean,
                {"expected_branch_ref": "refs/heads/dev"},
            ),
            (
                "expected-commit",
                clean,
                {"expected_commit": OTHER_COMMIT},
            ),
            ("scan-completed-type", changed(clean, scan_completed="yes"), {}),
            ("operational-type", changed(clean, operational_failure=1), {}),
            ("actionable-negative", changed(clean, actionable_findings=-1), {}),
            ("actionable-type", changed(clean, actionable_findings="0"), {}),
            ("subjects-type", changed(clean, subjects={}), {}),
            ("stages-type", changed(clean, failure_stages="coverage_missing"), {}),
            ("unknown-stage", changed(error, failure_stages=["unknown"]), {}),
            (
                "duplicate-stages",
                changed(
                    error,
                    failure_stages=["coverage_missing", "coverage_missing"],
                ),
                {},
            ),
            (
                "unsorted-stages",
                changed(
                    unsorted_errors,
                    failure_stages=["scanner_failed", "coverage_missing"],
                ),
                {},
            ),
            (
                "missing-subject-stage",
                changed(error, failure_stages=[]),
                {},
            ),
            (
                "operational-flag-mismatch",
                changed(clean, operational_failure=True),
                {},
            ),
            (
                "scan-completed-mismatch",
                changed(error, scan_completed=True),
                {},
            ),
            ("actionable-total", changed(clean, actionable_findings=1), {}),
            (
                "vulnerabilities-found-type",
                changed(finding, vulnerabilities_found=1),
                {},
            ),
            (
                "vulnerabilities-found-mismatch",
                changed(clean, vulnerabilities_found=True),
                {},
            ),
            (
                "missing-findings-only-operational",
                changed(clean, vulnerabilities_found=None),
                {},
            ),
            (
                "missing-findings-confirmed",
                changed(mixed, vulnerabilities_found=None),
                {},
            ),
        ]
        for name, data, kwargs in cases:
            with self.subTest(case=name):
                with self.assertRaises(weekly_status.StatusError):
                    weekly_status.validate_status(data, **kwargs)

    def test_fallback_and_marked_operational_status_remain_valid(self):
        fallback = weekly_status.fallback_status("refs/heads/main", COMMIT)
        self.assertEqual(
            fallback["failure_stages"], ["scan_job_failed_before_status"]
        )
        self.assertTrue(fallback["operational_failure"])
        self.assertFalse(fallback["scan_completed"])
        self.assertEqual(weekly_status.exit_code(fallback), 1)
        self.assertIn(
            "failed before",
            weekly_status.failure_description("scan_job_failed_before_status"),
        )
        self.assertEqual(
            weekly_status.failure_description("unknown"),
            "unclassified operational failure",
        )
        with self.assertRaises(weekly_status.StatusError):
            weekly_status.mark_operational_failure(fallback, "unknown")
        marked = weekly_status.mark_operational_failure(
            weekly_status.build_status(
                "refs/heads/main", COMMIT, [clean_subject()]
            )
        )
        self.assertEqual(
            marked["failure_stages"], ["scan_job_failed_after_status"]
        )
        self.assertTrue(marked["operational_failure"])
        self.assertFalse(marked["scan_completed"])
        self.assertFalse(marked["vulnerabilities_found"])
        self.assertEqual(weekly_status.exit_code(marked), 1)
        marked_findings = weekly_status.mark_operational_failure(
            weekly_status.build_status(
                "refs/heads/main", COMMIT, [finding_subject()]
            )
        )
        self.assertTrue(marked_findings["vulnerabilities_found"])
        self.assertEqual(marked_findings["actionable_findings"], 1)
        self.assertEqual(marked_findings["failure_stages"], ["scan_job_failed_after_status"])


ACTIONS_APP = {
    "id": weekly_report.GITHUB_ACTIONS_APP_ID,
    "slug": weekly_report.GITHUB_ACTIONS_APP_SLUG,
    "node_id": "MDM6QXBwMTUzNjg=",
    "name": "GitHub Actions",
}
ACTIONS_BOT_USER = {
    "login": weekly_report.GITHUB_ACTIONS_BOT_LOGIN,
    "id": weekly_report.GITHUB_ACTIONS_BOT_USER_ID,
    "node_id": "MDM6Qm90NDE4OTgyODI=",
    "type": weekly_report.GITHUB_ACTIONS_BOT_TYPE,
}
HUMAN_USER = {"login": "public-contributor", "id": 12345, "type": "User"}


class GitHubState:
    def __init__(self):
        self.labels = set()
        self.issues = {}
        self.comments = {}
        self.requests = []
        self.next_number = 1
        self.fail_create = False
        self.fail_update = False
        self.app = copy.deepcopy(ACTIONS_APP)
        self.bot_user = copy.deepcopy(ACTIONS_BOT_USER)

    def add_issue(
        self,
        body,
        state="open",
        title="Existing issue",
        pull_request=None,
        user=None,
        labels=None,
        performed_via_github_app=ACTIONS_APP,
    ):
        number = self.next_number
        self.next_number += 1
        issue = {
            "number": number,
            "title": title,
            "body": body,
            "state": state,
            "labels": copy.deepcopy(
                labels
                if labels is not None
                else [{"name": weekly_report.LABEL}]
            ),
            "user": copy.deepcopy(ACTIONS_BOT_USER if user is None else user),
            "performed_via_github_app": copy.deepcopy(performed_via_github_app),
        }
        if pull_request is not None:
            issue["pull_request"] = pull_request
        self.issues[number] = issue
        self.comments[number] = []
        return number


class GitHubHandler(http.server.BaseHTTPRequestHandler):
    server_version = "OfflineGitHubFixture/1"

    def log_message(self, format, *args):
        return

    def _send(self, status, payload):
        encoded = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def _body(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length == 0:
            return None
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def _record(self, body=None):
        self.server.state.requests.append(
            {
                "method": self.command,
                "path": self.path,
                "body": body,
                "authorization": self.headers.get("Authorization"),
            }
        )

    def do_GET(self):
        self._record()
        parsed = urllib.parse.urlsplit(self.path)
        state = self.server.state
        if parsed.path == "/apps/github-actions":
            self._send(200, state.app)
            return
        if parsed.path == f"/user/{weekly_report.GITHUB_ACTIONS_BOT_USER_ID}":
            self._send(200, state.bot_user)
            return
        if parsed.path == "/repos/o/r/labels/weekly-security-scan":
            if "weekly-security-scan" in state.labels:
                self._send(200, {"name": "weekly-security-scan"})
            else:
                self._send(404, {"message": "Not Found"})
            return
        if parsed.path == "/repos/o/r/issues":
            query = urllib.parse.parse_qs(parsed.query)
            if query.get("state") != ["open"]:
                self._send(422, {"message": "fixture expects open issues query"})
                return
            issues = [
                issue
                for issue in sorted(state.issues.values(), key=lambda item: item["number"])
                if issue["state"] == "open"
            ]
            self._send(200, issues)
            return
        self._send(404, {"message": "Not Found"})

    def do_POST(self):
        body = self._body()
        self._record(body)
        parsed = urllib.parse.urlsplit(self.path)
        state = self.server.state
        if parsed.path == "/repos/o/r/labels":
            state.labels.add(body["name"])
            self._send(201, {"name": body["name"]})
            return
        if parsed.path == "/repos/o/r/issues":
            if state.fail_create:
                self._send(500, {"message": "simulated create failure"})
                return
            number = state.add_issue(
                body.get("body", ""),
                title=body.get("title", "untitled"),
                labels=[
                    {"name": name} for name in body.get("labels", [])
                ],
            )
            self._send(201, state.issues[number])
            return
        self._send(404, {"message": "Not Found"})

    def do_PATCH(self):
        body = self._body()
        self._record(body)
        parsed = urllib.parse.urlsplit(self.path)
        state = self.server.state
        prefix = "/repos/o/r/issues/"
        if parsed.path.startswith(prefix):
            try:
                number = int(parsed.path[len(prefix) :])
            except ValueError:
                self._send(404, {"message": "Not Found"})
                return
            if number not in state.issues:
                self._send(404, {"message": "Not Found"})
                return
            if state.fail_update:
                self._send(500, {"message": "simulated update failure"})
                return
            state.issues[number]["body"] = body.get("body", "")
            self._send(200, state.issues[number])
            return
        self._send(404, {"message": "Not Found"})


@contextlib.contextmanager
def fake_github():
    state = GitHubState()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), GitHubHandler)
    server.state = state
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def run_reporter(api_url, *, branch="refs/heads/main", commit=COMMIT, status="default", scan_result="success", token="test-token", extra_args=None):
    env = dict(os.environ)
    env["GITHUB_TOKEN"] = token
    if status == "default":
        status = weekly_status.build_status(
            branch, commit, [clean_subject()]
        )
    if status is None:
        env.pop("SCAN_STATUS_JSON", None)
    else:
        payload = status if isinstance(status, str) else json.dumps(status)
        env["SCAN_STATUS_JSON"] = payload
    command = [
        sys.executable,
        str(REPORT_SCRIPT),
        "--api-url",
        api_url,
        "--repository",
        "o/r",
        "--branch-ref",
        branch,
        "--commit",
        commit,
        "--scan-job-result",
        scan_result,
    ]
    if extra_args:
        command.extend(extra_args)
    result = subprocess.run(
        command,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=20,
        check=False,
    )
    return result, env["GITHUB_TOKEN"]


class ReporterTests(unittest.TestCase):
    def assert_no_token_leak(self, result, token="test-token"):
        self.assertNotIn(token, result.stdout)
        self.assertNotIn(token, result.stderr)

    def test_findings_open_issue_and_repeat_updates_preserve_human_notes(self):
        with fake_github() as (api_url, state):
            status_one = weekly_status.build_status(
                "refs/heads/main", COMMIT, [finding_subject()]
            )
            result, token = run_reporter(api_url, status=status_one)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assert_no_token_leak(result, token)
            self.assertEqual(len(state.issues), 1)
            issue = state.issues[1]
            marker = "<!-- weekly-vulnerability-scan:refs/heads/main -->"
            self.assertEqual(issue["body"].splitlines()[0], marker)
            self.assertIn(marker, issue["body"].splitlines())
            self.assertIn("Vulnerabilities found", issue["body"])
            self.assertIn("Actionable HIGH/CRITICAL findings: 1", issue["body"])
            self.assertIn("`source/root-pnpm`", issue["body"])
            self.assertEqual(
                [label["name"] for label in issue["labels"]],
                ["weekly-security-scan"],
            )
            self.assertIn("weekly-security-scan", state.labels)
            self.assertEqual(
                sum(1 for req in state.requests if req["method"] == "POST" and req["path"].endswith("/issues")),
                1,
            )

            human_body = issue["body"].replace(
                weekly_report.AUTOMATION_END,
                weekly_report.AUTOMATION_END
                + "\n\nHuman note: keep this investigation note.",
            )
            issue["body"] = human_body
            state.comments[1].append({"body": "Human comment must persist."})
            status_two = weekly_status.build_status(
                "refs/heads/main", OTHER_COMMIT, [finding_subject()]
            )
            result, _ = run_reporter(
                api_url, commit=OTHER_COMMIT, status=status_two
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(state.issues), 1)
            updated = state.issues[1]
            self.assertIn("Human note: keep this investigation note.", updated["body"])
            self.assertEqual(
                state.comments[1], [{"body": "Human comment must persist."}]
            )
            self.assertIn(OTHER_COMMIT, updated["body"])
            self.assertEqual(
                sum(1 for req in state.requests if req["method"] == "PATCH"),
                1,
            )
            result, _ = run_reporter(
                api_url, commit=OTHER_COMMIT, status=status_two
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(state.issues), 1)
            self.assertEqual(state.issues[1]["body"], updated["body"])

    def test_one_issue_per_branch_and_exact_marker_lookup(self):
        with fake_github() as (api_url, state):
            status_main = weekly_status.build_status(
                "refs/heads/main", COMMIT, [finding_subject()]
            )
            status_dev = weekly_status.build_status(
                "refs/heads/dev", COMMIT, [finding_subject()]
            )
            result, _ = run_reporter(api_url, status=status_main)
            self.assertEqual(result.returncode, 0, result.stderr)
            result, _ = run_reporter(
                api_url, branch="refs/heads/dev", status=status_dev
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(state.issues), 2)
            bodies = {issue["body"].splitlines()[0] for issue in state.issues.values()}
            self.assertEqual(
                bodies,
                {
                    "<!-- weekly-vulnerability-scan:refs/heads/main -->",
                    "<!-- weekly-vulnerability-scan:refs/heads/dev -->",
                },
            )
            dev_body = next(
                issue["body"]
                for issue in state.issues.values()
                if "refs/heads/dev" in issue["body"].splitlines()[0]
            )
            result, _ = run_reporter(
                api_url, commit=OTHER_COMMIT, status=weekly_status.build_status(
                    "refs/heads/main", OTHER_COMMIT, [finding_subject()]
                )
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(state.issues), 2)
            self.assertIn(OTHER_COMMIT, state.issues[1]["body"])
            self.assertEqual(
                next(
                    issue["body"]
                    for issue in state.issues.values()
                    if "refs/heads/dev" in issue["body"].splitlines()[0]
                ),
                dev_body,
            )

    def test_clean_run_leaves_open_issue_alone(self):
        with fake_github() as (api_url, state):
            marker = "<!-- weekly-vulnerability-scan:refs/heads/main -->"
            body = (
                marker
                + "\n\n"
                + weekly_report.AUTOMATION_START
                + "\nold content\n"
                + weekly_report.AUTOMATION_END
                + "\n\nHuman note.\n"
            )
            state.add_issue(body)
            original = state.issues[1]["body"]
            result, _ = run_reporter(api_url, status="default")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(state.issues[1]["body"], original)
            self.assertEqual(state.requests, [])

    def test_manual_closure_opens_fresh_issue(self):
        with fake_github() as (api_url, state):
            marker = "<!-- weekly-vulnerability-scan:refs/heads/main -->"
            old_body = (
                marker
                + "\n\n"
                + weekly_report.AUTOMATION_START
                + "\nold\n"
                + weekly_report.AUTOMATION_END
                + "\n"
            )
            old_number = state.add_issue(old_body, state="closed")
            status = weekly_status.build_status(
                "refs/heads/main", COMMIT, [finding_subject()]
            )
            result, _ = run_reporter(api_url, status=status)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(state.issues), 2)
            self.assertEqual(state.issues[old_number]["body"], old_body)
            self.assertEqual(state.issues[old_number]["state"], "closed")
            self.assertEqual(state.issues[2]["state"], "open")
            self.assertIn(marker, state.issues[2]["body"].splitlines())

    def test_operational_failure_and_findings_report_both(self):
        with fake_github() as (api_url, state):
            status = weekly_status.build_status(
                "refs/heads/main",
                COMMIT,
                [finding_subject(), error_subject()],
            )
            result, _ = run_reporter(api_url, status=status)
            self.assertEqual(result.returncode, 0, result.stderr)
            body = state.issues[1]["body"]
            self.assertIn("Vulnerabilities found and scan could not complete", body)
            self.assertIn("Scan completed: no", body)
            self.assertIn("`coverage_missing`", body)
            self.assertIn("Actionable HIGH/CRITICAL findings: 1", body)

    def test_missing_status_on_scan_failure_opens_operational_issue(self):
        with fake_github() as (api_url, state):
            result, _ = run_reporter(
                api_url, status=None, scan_result="failure"
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            body = state.issues[1]["body"]
            self.assertIn("Scan could not complete", body)
            self.assertIn("Vulnerabilities found: not evaluated", body)
            self.assertIn("`scan_job_failed_before_status`", body)

    def test_successful_scan_without_status_fails_reporter(self):
        with fake_github() as (api_url, state):
            result, _ = run_reporter(
                api_url, status=None, scan_result="success"
            )
            self.assertEqual(result.returncode, 1)
            self.assertEqual(state.issues, {})
            self.assertIn("without a sanitized status", result.stderr)

    def test_exact_marker_ignores_pull_requests_and_similar_branches(self):
        with fake_github() as (api_url, state):
            marker = "<!-- weekly-vulnerability-scan:refs/heads/main -->"
            pr_body = (
                marker
                + "\n\n"
                + weekly_report.AUTOMATION_START
                + "\npr\n"
                + weekly_report.AUTOMATION_END
                + "\n"
            )
            pr_number = state.add_issue(pr_body, pull_request={"url": "fixture"})
            other_body = (
                "<!-- weekly-vulnerability-scan:refs/heads/main-other -->"
                + "\n\n"
                + weekly_report.AUTOMATION_START
                + "\nother\n"
                + weekly_report.AUTOMATION_END
                + "\n"
            )
            other_number = state.add_issue(other_body, title="Weekly vulnerability scan: refs/heads/main")
            status = weekly_status.build_status(
                "refs/heads/main", COMMIT, [finding_subject()]
            )
            result, _ = run_reporter(api_url, status=status)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(state.issues), 3)
            self.assertEqual(state.issues[pr_number]["body"], pr_body)
            self.assertEqual(state.issues[other_number]["body"], other_body)
            self.assertIn(marker, state.issues[3]["body"].splitlines())

    def test_existing_issue_without_automation_markers_is_not_overwritten(self):
        with fake_github() as (api_url, state):
            marker = "<!-- weekly-vulnerability-scan:refs/heads/main -->"
            original = marker + "\n\nHuman-authored issue content.\n"
            state.add_issue(original)
            status = weekly_status.build_status(
                "refs/heads/main", COMMIT, [finding_subject()]
            )
            result, _ = run_reporter(api_url, status=status)
            self.assertEqual(result.returncode, 1)
            self.assertIn("operational failure", result.stderr)
            self.assertEqual(state.issues[1]["body"], original)

    def test_publication_failure_is_visible_and_does_not_leak_token(self):
        with fake_github() as (api_url, state):
            state.fail_create = True
            status = weekly_status.build_status(
                "refs/heads/main", COMMIT, [finding_subject()]
            )
            result, token = run_reporter(api_url, status=status)
            self.assertEqual(result.returncode, 1)
            self.assertIn("operational failure", result.stderr)
            self.assert_no_token_leak(result, token)
            self.assertEqual(state.issues, {})
            state.fail_create = False
            result, _ = run_reporter(api_url, status=status)
            self.assertEqual(result.returncode, 0, result.stderr)
            state.fail_update = True
            result, _ = run_reporter(api_url, status=status)
            self.assertEqual(result.returncode, 1)
            self.assertIn("operational failure", result.stderr)

    def test_invalid_status_and_ref_fail_before_network(self):
        with fake_github() as (api_url, state):
            bad_status = weekly_status.build_status(
                "refs/heads/main", COMMIT, [clean_subject()]
            )
            bad_status["extra"] = "raw report should not pass"
            result, _ = run_reporter(api_url, status=bad_status)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(state.requests, [])
            self.assertEqual(state.issues, {})
            status = weekly_status.build_status(
                "refs/heads/main", COMMIT, [finding_subject()]
            )
            result, _ = run_reporter(
                api_url, branch="refs/heads/main\ninjected", status=status
            )
            self.assertEqual(result.returncode, 1)
            self.assertEqual(state.requests, [])
            result, _ = run_reporter(
                api_url, status=status, commit=OTHER_COMMIT
            )
            self.assertEqual(result.returncode, 1)
            self.assertEqual(state.requests, [])


    def test_reporter_client_and_marker_guards_fail_closed(self):
        for url in (
            "ftp://api.example.com",
            "https://user:pass@api.example.com",
            "https://api.example.com?x=1",
            "https://api.example.com#frag",
            "https:///missing-host",
        ):
            with self.subTest(url=url):
                with self.assertRaises(weekly_report.ReportError):
                    weekly_report.GitHubClient(url, "o/r", "token")
        for repository in ("o", "o/r/extra", "../o/r"):
            with self.subTest(repository=repository):
                with self.assertRaises(weekly_report.ReportError):
                    weekly_report.GitHubClient(
                        "https://api.example.com", repository, "token"
                    )
        with self.assertRaises(weekly_report.ReportError):
            weekly_report.GitHubClient("https://api.example.com", "o/r", "")
        status = weekly_status.build_status(
            "refs/heads/main", COMMIT, [finding_subject()]
        )
        marker = weekly_report.branch_marker("refs/heads/main")
        with self.assertRaises(weekly_report.ReportError):
            weekly_report.update_issue_body(None, "refs/heads/main", status)
        malformed_bodies = [
            "no branch marker",
            marker + "\nautomation without markers\n",
            marker + "\n" + weekly_report.AUTOMATION_START + "\nonly start\n",
            marker
            + "\n"
            + weekly_report.AUTOMATION_START
            + "\nstart\n"
            + weekly_report.AUTOMATION_END
            + "\n"
            + weekly_report.AUTOMATION_END
            + "\n",
            marker
            + "\n"
            + weekly_report.AUTOMATION_END
            + "\nend before start\n"
            + weekly_report.AUTOMATION_START
            + "\n",
            marker
            + "\n"
            + weekly_report.AUTOMATION_START
            + "\nfirst\n"
            + weekly_report.AUTOMATION_END
            + "\n"
            + weekly_report.AUTOMATION_START
            + "\nsecond\n"
            + weekly_report.AUTOMATION_END
            + "\n",
        ]
        for body in malformed_bodies:
            with self.subTest(body=body):
                with self.assertRaises(weekly_report.ReportError):
                    weekly_report.update_issue_body(
                        body, "refs/heads/main", status
                    )
        valid_body = (
            marker
            + "\n"
            + weekly_report.AUTOMATION_START
            + "\nold content\n"
            + weekly_report.AUTOMATION_END
        )
        updated = weekly_report.update_issue_body(
            valid_body, "refs/heads/main", status
        )
        self.assertNotIn("old content", updated)
        self.assertFalse(updated.endswith("\n"))
        self.assertIn(marker, updated.splitlines())
        with self.assertRaises(weekly_report.ReportError):
            weekly_report.find_open_issue(["not-an-object"], marker)
        self.assertIsNone(
            weekly_report.find_open_issue(
                [{"number": 1, "body": None}], marker
            )
        )
        owned_issue = {
            "number": 1,
            "body": marker,
            "labels": [{"name": weekly_report.LABEL}],
            "user": copy.deepcopy(ACTIONS_BOT_USER),
            "performed_via_github_app": copy.deepcopy(ACTIONS_APP),
        }
        self.assertEqual(
            weekly_report.find_open_issue([owned_issue], marker), owned_issue
        )
        unowned_variants = {
            "human": {"user": copy.deepcopy(HUMAN_USER)},
            "missing-user": {"user": None},
            "bot-id": {"user": {**ACTIONS_BOT_USER, "id": 1}},
            "bot-id-string": {"user": {**ACTIONS_BOT_USER, "id": "41898282"}},
            "bot-login": {"user": {**ACTIONS_BOT_USER, "login": "github-actions"}},
            "bot-type": {"user": {**ACTIONS_BOT_USER, "type": "User"}},
            "label-missing": {"labels": [{"name": "other"}]},
            "label-other-string": {"labels": ["other"]},
            "labels-none": {"labels": None},
            "app-id": {"performed_via_github_app": {**ACTIONS_APP, "id": 1}},
            "app-slug": {
                "performed_via_github_app": {
                    **ACTIONS_APP,
                    "slug": "other-app",
                }
            },
            "app-string": {"performed_via_github_app": "github-actions"},
        }
        for name, override in unowned_variants.items():
            impostor = copy.deepcopy(owned_issue)
            impostor.update(override)
            with self.subTest(variant=name):
                self.assertIsNone(
                    weekly_report.find_open_issue([impostor], marker)
                )
        duplicate = copy.deepcopy(owned_issue)
        duplicate["number"] = 2
        with self.assertRaises(weekly_report.ReportError):
            weekly_report.find_open_issue([owned_issue, duplicate], marker)
        bad_number = copy.deepcopy(owned_issue)
        bad_number["number"] = "one"
        with self.assertRaises(weekly_report.ReportError):
            weekly_report.find_open_issue([bad_number], marker)

    def test_human_duplicate_marker_does_not_hijack_or_block_valid_issue(self):
        with fake_github() as (api_url, state):
            marker = weekly_report.branch_marker("refs/heads/main")
            valid_body = (
                marker
                + "\n"
                + weekly_report.AUTOMATION_START
                + "\nold valid content\n"
                + weekly_report.AUTOMATION_END
                + "\n"
            )
            human_body = (
                marker
                + "\n"
                + weekly_report.AUTOMATION_START
                + "\nforged human content\n"
                + weekly_report.AUTOMATION_END
                + "\n"
            )
            valid_number = state.add_issue(
                valid_body, title="Weekly vulnerability scan: refs/heads/main"
            )
            human_number = state.add_issue(
                human_body,
                title="Weekly vulnerability scan: refs/heads/main",
                user=HUMAN_USER,
                labels=[{"name": weekly_report.LABEL}],
            )
            human_marker_number = state.add_issue(
                marker + "\n\nHuman discussion.\n",
                title="Weekly vulnerability scan: refs/heads/main",
                user=HUMAN_USER,
                labels=[],
            )
            status = weekly_status.build_status(
                "refs/heads/main", COMMIT, [finding_subject()]
            )
            result, _ = run_reporter(api_url, status=status)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(state.issues), 3)
            self.assertEqual(state.issues[human_number]["body"], human_body)
            self.assertEqual(
                state.issues[human_marker_number]["body"],
                marker + "\n\nHuman discussion.\n",
            )
            self.assertIn(COMMIT, state.issues[valid_number]["body"])
            self.assertNotIn(
                "old valid content", state.issues[valid_number]["body"]
            )
            patches = [
                request
                for request in state.requests
                if request["method"] == "PATCH"
            ]
            self.assertEqual(
                [request["path"] for request in patches],
                [f"/repos/o/r/issues/{valid_number}"],
            )

    def test_only_unowned_marker_creates_new_valid_issue(self):
        with fake_github() as (api_url, state):
            marker = weekly_report.branch_marker("refs/heads/main")
            human_body = (
                marker
                + "\n"
                + weekly_report.AUTOMATION_START
                + "\nforged human content\n"
                + weekly_report.AUTOMATION_END
                + "\n"
            )
            human_number = state.add_issue(
                human_body,
                title="Weekly vulnerability scan: refs/heads/main",
                user=HUMAN_USER,
                labels=[{"name": weekly_report.LABEL}],
            )
            status = weekly_status.build_status(
                "refs/heads/main", COMMIT, [finding_subject()]
            )
            result, _ = run_reporter(api_url, status=status)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(state.issues), 2)
            self.assertEqual(state.issues[human_number]["body"], human_body)
            created = state.issues[2]
            self.assertEqual(
                [label["name"] for label in created["labels"]],
                [weekly_report.LABEL],
            )
            self.assertEqual(
                created["user"]["login"],
                weekly_report.GITHUB_ACTIONS_BOT_LOGIN,
            )
            self.assertIn(marker, created["body"].splitlines())
            self.assertIn(COMMIT, created["body"])
            posts = [
                request
                for request in state.requests
                if request["method"] == "POST"
                and request["path"].endswith("/issues")
            ]
            self.assertEqual(len(posts), 1)
            self.assertFalse(
                any(
                    request["method"] == "PATCH"
                    for request in state.requests
                )
            )

    def test_bot_marker_without_expected_label_is_unowned(self):
        with fake_github() as (api_url, state):
            marker = weekly_report.branch_marker("refs/heads/main")
            unlabeled_body = (
                marker
                + "\n"
                + weekly_report.AUTOMATION_START
                + "\nold bot content\n"
                + weekly_report.AUTOMATION_END
                + "\n"
            )
            unlabeled_number = state.add_issue(unlabeled_body, labels=[])
            status = weekly_status.build_status(
                "refs/heads/main", COMMIT, [finding_subject()]
            )
            result, _ = run_reporter(api_url, status=status)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(state.issues), 2)
            self.assertEqual(
                state.issues[unlabeled_number]["body"], unlabeled_body
            )
            self.assertIn(marker, state.issues[2]["body"].splitlines())

    def test_reporting_identity_mismatch_fails_closed_before_issue_mutation(self):
        cases = {
            "app-not-object": {"app": []},
            "app-id": {"app": {**ACTIONS_APP, "id": 1}},
            "app-id-bool": {"app": {**ACTIONS_APP, "id": True}},
            "app-slug": {"app": {**ACTIONS_APP, "slug": "other"}},
            "bot-not-object": {"bot": []},
            "bot-id": {"bot": {**ACTIONS_BOT_USER, "id": 1}},
            "bot-login": {"bot": {**ACTIONS_BOT_USER, "login": "other"}},
            "bot-type": {"bot": {**ACTIONS_BOT_USER, "type": "User"}},
        }
        for name, override in cases.items():
            with self.subTest(case=name), fake_github() as (api_url, state):
                state.app = override.get("app", copy.deepcopy(ACTIONS_APP))
                state.bot_user = override.get(
                    "bot", copy.deepcopy(ACTIONS_BOT_USER)
                )
                body = (
                    weekly_report.branch_marker("refs/heads/main")
                    + "\n"
                    + weekly_report.AUTOMATION_START
                    + "\nold\n"
                    + weekly_report.AUTOMATION_END
                    + "\n"
                )
                state.add_issue(body)
                status = weekly_status.build_status(
                    "refs/heads/main", COMMIT, [finding_subject()]
                )
                result, _ = run_reporter(api_url, status=status)
                self.assertEqual(result.returncode, 1)
                self.assertIn("operational failure", result.stderr)
                self.assertEqual(state.issues[1]["body"], body)
                self.assertEqual(len(state.issues), 1)
                self.assertFalse(
                    any(
                        request["method"] in {"POST", "PATCH"}
                        for request in state.requests
                    )
                )

    def test_duplicate_marker_cancelled_and_malformed_status_fail_closed(self):
        with fake_github() as (api_url, state):
            marker = weekly_report.branch_marker("refs/heads/main")
            body = (
                marker
                + "\n"
                + weekly_report.AUTOMATION_START
                + "\nold\n"
                + weekly_report.AUTOMATION_END
                + "\n"
            )
            state.add_issue(body)
            state.add_issue(body)
            status = weekly_status.build_status(
                "refs/heads/main", COMMIT, [finding_subject()]
            )
            result, _ = run_reporter(api_url, status=status)
            self.assertEqual(result.returncode, 1)
            self.assertIn("operational failure", result.stderr)
            self.assertEqual(len(state.issues), 2)
            self.assertFalse(
                any(
                    request["method"] in {"POST", "PATCH"}
                    for request in state.requests
                )
            )
            state.requests.clear()
            result, _ = run_reporter(
                api_url, status=None, scan_result="cancelled"
            )
            self.assertEqual(result.returncode, 0)
            self.assertIn("skipped", result.stdout)
            self.assertEqual(state.requests, [])
            result, _ = run_reporter(
                api_url,
                status='{"schema": 1, "schema": 1}',
                scan_result="success",
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("operational failure", result.stderr)
            self.assertEqual(state.requests, [])

    def test_scan_failure_after_clean_status_marks_operational_failure(self):
        with fake_github() as (api_url, state):
            clean_status = weekly_status.build_status(
                "refs/heads/main", COMMIT, [clean_subject()]
            )
            result, _ = run_reporter(
                api_url, status=clean_status, scan_result="failure"
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(state.issues), 1)
            issue_body = state.issues[1]["body"]
            self.assertIn("Scan could not complete", issue_body)
            self.assertIn("`scan_job_failed_after_status`", issue_body)


if __name__ == "__main__":
    unittest.main()

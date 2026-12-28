#!/usr/bin/env python3
"""Open or update one sanitized weekly vulnerability issue per scanned branch."""

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import weekly_status

LABEL = "weekly-security-scan"
LABEL_COLOR = "d73a4a"
LABEL_DESCRIPTION = "Weekly vulnerability scan status"
ISSUE_LABEL_TITLE = "Weekly vulnerability scan"
AUTOMATION_START = "<!-- weekly-vulnerability-scan:automation:start -->"
AUTOMATION_END = "<!-- weekly-vulnerability-scan:automation:end -->"
GITHUB_ACTIONS_APP_ID = 15368
GITHUB_ACTIONS_APP_SLUG = "github-actions"
GITHUB_ACTIONS_BOT_LOGIN = "github-actions[bot]"
GITHUB_ACTIONS_BOT_USER_ID = 41898282
GITHUB_ACTIONS_BOT_TYPE = "Bot"
REPOSITORY_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_OPEN_ISSUE_PAGES = 50


class ReportError(RuntimeError):
    pass


def sanitize_line(value, limit=300):
    text = "".join(
        char if 0x20 <= ord(char) < 0x7F else " " for char in str(value)
    )
    return " ".join(text.split())[:limit]


def branch_marker(branch_ref):
    return f"<!-- weekly-vulnerability-scan:{branch_ref} -->"


class GitHubClient:
    def __init__(self, api_url, repository, token, timeout=30):
        parsed = urllib.parse.urlsplit(api_url.rstrip("/"))
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.netloc
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            raise ReportError("GitHub API URL is not a safe base URL")
        if not REPOSITORY_PATTERN.fullmatch(repository):
            raise ReportError("repository must be owner/name")
        if not isinstance(token, str) or not token:
            raise ReportError("GitHub token is missing")
        self.base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}"
        self.repository = repository
        self.token = token
        self.timeout = timeout

    def send(self, method, path, body=None):
        url = f"{self.base_url}{path}"
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "orca-weekly-vulnerability-report",
        }
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            url, data=data, headers=headers, method=method
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                status = response.status
                raw = response.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            status = exc.code
            try:
                raw = exc.read(MAX_RESPONSE_BYTES + 1)
            except OSError:
                raw = b""
        except (urllib.error.URLError, OSError):
            raise ReportError(
                f"GitHub API request failed before a response ({method})"
            ) from None
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ReportError("GitHub API response exceeded the size limit")
        payload = None
        if raw:
            try:
                payload = json.loads(raw.decode("utf-8"))
            except (UnicodeError, json.JSONDecodeError):
                payload = None
        return status, payload

    def request(self, method, path, body=None, allowed=(200, 201)):
        status, payload = self.send(method, path, body)
        if status not in allowed:
            message = ""
            if isinstance(payload, dict) and isinstance(payload.get("message"), str):
                message = sanitize_line(payload["message"])
            suffix = f": {message}" if message else ""
            raise ReportError(
                f"GitHub API {method} failed with HTTP {status}{suffix}"
            )
        return payload


def confirm_reporting_identity(client):
    app = client.request("GET", "/apps/github-actions", allowed=(200,))
    if (
        not isinstance(app, dict)
        or type(app.get("id")) is not int
        or app.get("id") != GITHUB_ACTIONS_APP_ID
        or app.get("slug") != GITHUB_ACTIONS_APP_SLUG
    ):
        raise ReportError("GitHub Actions app identity could not be confirmed")
    user = client.request(
        "GET", f"/user/{GITHUB_ACTIONS_BOT_USER_ID}", allowed=(200,)
    )
    if (
        not isinstance(user, dict)
        or type(user.get("id")) is not int
        or user.get("id") != GITHUB_ACTIONS_BOT_USER_ID
        or user.get("login") != GITHUB_ACTIONS_BOT_LOGIN
        or user.get("type") != GITHUB_ACTIONS_BOT_TYPE
    ):
        raise ReportError("GitHub Actions bot identity could not be confirmed")


def is_actions_bot_user(value):
    return (
        isinstance(value, dict)
        and type(value.get("id")) is int
        and value.get("id") == GITHUB_ACTIONS_BOT_USER_ID
        and value.get("login") == GITHUB_ACTIONS_BOT_LOGIN
        and value.get("type") == GITHUB_ACTIONS_BOT_TYPE
    )


def is_actions_created_issue(item):
    if not is_actions_bot_user(item.get("user")):
        return False
    labels = item.get("labels")
    if not isinstance(labels, list):
        return False
    if not any(
        (label.get("name") if isinstance(label, dict) else label) == LABEL
        for label in labels
    ):
        return False
    app = item.get("performed_via_github_app")
    if app is not None and (
        not isinstance(app, dict)
        or type(app.get("id")) is not int
        or app.get("id") != GITHUB_ACTIONS_APP_ID
        or app.get("slug") != GITHUB_ACTIONS_APP_SLUG
    ):
        return False
    return True


def list_open_issues(client):
    issues = []
    for page in range(1, MAX_OPEN_ISSUE_PAGES + 1):
        payload = client.request(
            "GET",
            f"/repos/{client.repository}/issues?state=open&per_page=100&page={page}",
            allowed=(200,),
        )
        if not isinstance(payload, list):
            raise ReportError("GitHub issues response is not an array")
        issues.extend(payload)
        if len(payload) < 100:
            return issues
    raise ReportError("open issue pagination limit reached")


def find_open_issue(issues, marker):
    matches = []
    for item in issues:
        if not isinstance(item, dict):
            raise ReportError("GitHub issues response contains an invalid entry")
        if "pull_request" in item:
            continue
        if not is_actions_created_issue(item):
            continue
        body = item.get("body")
        if not isinstance(body, str):
            body = ""
        if marker in body.splitlines():
            matches.append(item)
    if not matches:
        return None
    if len(matches) > 1:
        raise ReportError("multiple open issues carry the exact branch marker")
    number = matches[0].get("number")
    body = matches[0].get("body")
    if type(number) is not int or number < 1 or not isinstance(body, str):
        raise ReportError("matching open issue is missing its number or body")
    return matches[0]


def ensure_label(client):
    path = f"/repos/{client.repository}/labels/{LABEL}"
    status, _ = client.send("GET", path)
    if status == 200:
        return
    if status != 404:
        raise ReportError(f"GitHub API label lookup failed with HTTP {status}")
    status, payload = client.send(
        "POST",
        f"/repos/{client.repository}/labels",
        {
            "name": LABEL,
            "color": LABEL_COLOR,
            "description": LABEL_DESCRIPTION,
        },
    )
    if status in (200, 201):
        return
    if status == 422:
        status, _ = client.send("GET", path)
        if status == 200:
            return
    raise ReportError(f"GitHub API label creation failed with HTTP {status}")


def create_issue(client, title, body):
    ensure_label(client)
    payload = client.request(
        "POST",
        f"/repos/{client.repository}/issues",
        {"title": title, "body": body, "labels": [LABEL]},
        allowed=(201,),
    )
    if not isinstance(payload, dict) or type(payload.get("number")) is not int:
        raise ReportError("GitHub issue creation response is missing the issue number")
    return payload["number"]


def update_issue(client, number, body):
    payload = client.request(
        "PATCH",
        f"/repos/{client.repository}/issues/{number}",
        {"body": body},
        allowed=(200,),
    )
    if not isinstance(payload, dict) or payload.get("number") != number:
        raise ReportError("GitHub issue update response does not match the issue number")


def render_automation_lines(status):
    branch = status["branch_ref"]
    found = status["vulnerabilities_found"]
    operational = status["operational_failure"]
    if found is True and operational:
        result = "Vulnerabilities found and scan could not complete"
    elif found is True:
        result = "Vulnerabilities found"
    elif operational:
        result = "Scan could not complete"
    else:
        result = "No actionable HIGH/CRITICAL findings"
    if found is True:
        found_text = (
            f"yes ({status['actionable_findings']} actionable HIGH/CRITICAL)"
        )
    elif found is False:
        found_text = (
            "none in completed subjects; coverage is incomplete"
            if operational
            else "none"
        )
    else:
        found_text = "not evaluated"
    lines = [
        "## Weekly vulnerability scan",
        "",
        f"- Branch: `{branch}`",
        f"- Scanned commit: `{status['commit']}`",
        f"- Result: {result}",
        f"- Scan completed: {'yes' if status['scan_completed'] else 'no'}",
        f"- Vulnerabilities found: {found_text}",
        f"- Actionable HIGH/CRITICAL findings: {status['actionable_findings']}",
    ]
    if status["failure_stages"]:
        lines.extend(["", "### Operational failures", ""])
        for stage in status["failure_stages"]:
            lines.append(
                f"- `{stage}`: {weekly_status.failure_description(stage)}"
            )
    if status["subjects"]:
        lines.extend(
            [
                "",
                "### Scan coverage",
                "",
                "| Subject | Ecosystem | Lockfile | SHA-256 | Status | Packages | Actionable | Failure |",
                "| --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for subject in status["subjects"]:
            digest = subject["sha256"] if subject["sha256"] else "unavailable"
            failure = (
                f"`{subject['error_stage']}`"
                if subject["error_stage"]
                else "none"
            )
            lines.append(
                f"| `{subject['artifact']}` | `{subject['ecosystem']}` | "
                f"`{subject['path']}` | `{digest}` | `{subject['status']}` | "
                f"{subject['packages_scanned']} | {subject['actionable_findings']} | "
                f"{failure} |"
            )
    lines.extend(
        [
            "",
            "This issue records only sanitized scan status for the trusted branch source snapshot.",
            "The external consumer runs its own full scan; raw reports and logs are not copied here.",
        ]
    )
    return lines


def new_issue_body(branch_ref, status):
    lines = [
        branch_marker(branch_ref),
        "",
        AUTOMATION_START,
        *render_automation_lines(status),
        AUTOMATION_END,
    ]
    return "\n".join(lines) + "\n"


def update_issue_body(existing_body, branch_ref, status):
    if not isinstance(existing_body, str):
        raise ReportError("existing issue body is missing")
    lines = existing_body.splitlines()
    marker = branch_marker(branch_ref)
    if marker not in lines:
        raise ReportError("existing issue is missing the exact branch marker")
    starts = [index for index, line in enumerate(lines) if line == AUTOMATION_START]
    ends = [index for index, line in enumerate(lines) if line == AUTOMATION_END]
    if len(starts) != 1 or len(ends) != 1 or starts[0] >= ends[0]:
        raise ReportError("existing issue is missing unique automation section markers")
    replacement = [
        AUTOMATION_START,
        *render_automation_lines(status),
        AUTOMATION_END,
    ]
    updated = "\n".join(lines[: starts[0]] + replacement + lines[ends[0] + 1 :])
    if existing_body.endswith("\n"):
        updated += "\n"
    return updated


def load_effective_status(branch_ref, commit, scan_result):
    if not weekly_status.is_valid_branch_ref(branch_ref):
        raise ReportError("workflow branch ref is not a canonical refs/heads branch")
    if not weekly_status.is_valid_commit(commit):
        raise ReportError("workflow commit is not a 40-character lowercase commit")
    raw_status = os.environ.get("SCAN_STATUS_JSON", "")
    if raw_status:
        try:
            def unique_keys(pairs):
                result = {}
                for key, value in pairs:
                    if key in result:
                        raise ValueError("duplicate key")
                    result[key] = value
                return result

            data = json.loads(raw_status, object_pairs_hook=unique_keys)
            status = weekly_status.validate_status(
                data, expected_branch_ref=branch_ref, expected_commit=commit
            )
        except (json.JSONDecodeError, ValueError, weekly_status.StatusError) as exc:
            raise ReportError(f"sanitized scan status is invalid: {sanitize_line(exc)}") from None
        if scan_result != "success" and not status["operational_failure"]:
            status = weekly_status.mark_operational_failure(
                status, "scan_job_failed_after_status"
            )
        return status
    if scan_result == "success":
        raise ReportError("scan job succeeded without a sanitized status payload")
    return weekly_status.fallback_status(
        branch_ref, commit, "scan_job_failed_before_status"
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--api-url",
        default=os.environ.get("GITHUB_API_URL", "https://api.github.com"),
    )
    parser.add_argument("--repository", default=os.environ.get("GITHUB_REPOSITORY"))
    parser.add_argument("--token-env", default="GITHUB_TOKEN")
    parser.add_argument(
        "--branch-ref",
        default=os.environ.get("SCAN_BRANCH_REF") or os.environ.get("GITHUB_REF"),
    )
    parser.add_argument(
        "--commit",
        default=os.environ.get("SCAN_COMMIT") or os.environ.get("GITHUB_SHA"),
    )
    parser.add_argument(
        "--scan-job-result",
        default=os.environ.get("SCAN_JOB_RESULT"),
        choices=("success", "failure", "cancelled", "skipped", "startup_failure"),
    )
    args = parser.parse_args(argv)
    try:
        if not args.repository:
            raise ReportError("repository is required")
        if not args.branch_ref or not args.commit:
            raise ReportError("branch ref and commit are required")
        if args.scan_job_result is None:
            raise ReportError("scan job result is required")
        if args.scan_job_result == "cancelled":
            print("weekly report skipped for a cancelled scan")
            return 0
        status = load_effective_status(
            args.branch_ref, args.commit, args.scan_job_result
        )
        if (
            not status["operational_failure"]
            and status["vulnerabilities_found"] is False
        ):
            print("weekly report: no actionable findings; open issues left unchanged")
            return 0
        token = os.environ.get(args.token_env, "")
        if not token:
            raise ReportError(f"GitHub token environment {args.token_env} is missing")
        client = GitHubClient(args.api_url, args.repository, token)
        confirm_reporting_identity(client)
        marker = branch_marker(args.branch_ref)
        issues = list_open_issues(client)
        existing = find_open_issue(issues, marker)
        if existing is not None:
            body = update_issue_body(existing["body"], args.branch_ref, status)
            update_issue(client, existing["number"], body)
            print(
                f"weekly report: updated issue #{existing['number']} for {args.branch_ref}"
            )
        else:
            body = new_issue_body(args.branch_ref, status)
            title = f"{ISSUE_LABEL_TITLE}: {args.branch_ref}"[:256]
            number = create_issue(client, title, body)
            print(f"weekly report: opened issue #{number} for {args.branch_ref}")
        return 0
    except ReportError as exc:
        print(
            f"weekly report operational failure: {sanitize_line(exc)}",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())

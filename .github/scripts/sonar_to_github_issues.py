#!/usr/bin/env python3
"""Sync SonarCloud issues (bugs/vulnerabilities/code smells) to GitHub issues.

Reads open SonarCloud findings via the web API, deduplicates against existing
GitHub issues (via a marker in the issue body), and creates new GitHub issues.

Environment variables:
  SONAR_TOKEN       SonarCloud user token (required)
  SONAR_PROJECT_KEY SonarCloud project key (default: ble1st-labs_space-adventure)
  SONAR_ORG         SonarCloud organization (default: ble1st-labs)
  GH_TOKEN          GitHub token with issues:write (required)
  DRY_RUN           "true"/"1" to only print what would be created
  SONAR_TYPES       Comma-separated types filter (e.g. VULNERABILITY,BUG; default: all)
  SONAR_SEVERITIES  Comma-separated severities (e.g. BLOCKER,CRITICAL,MAJOR; default: all)
  MAX_NEW           Maximum number of GitHub issues to create per run
"""

import json
import os
import sys
import urllib.parse
import urllib.request

SONAR_HOST = "https://sonarcloud.io"
GITHUB_API = "https://api.github.com"
REPO = os.environ.get("GITHUB_REPOSITORY", "")
MARKER_START = "<!-- sonarcloud-issue:"
MARKER_END = ":sonarcloud-issue -->"

PROJECT_KEY = os.environ.get("SONAR_PROJECT_KEY") or "ble1st-labs_space-adventure"
SONAR_ORG = os.environ.get("SONAR_ORG") or "ble1st-labs"
SONAR_TOKEN = os.environ.get("SONAR_TOKEN", "")
GH_TOKEN = os.environ.get("GH_TOKEN", "")
DRY_RUN = os.environ.get("DRY_RUN", "false").strip().lower() in ("1", "true", "yes")
SONAR_TYPES = os.environ.get("SONAR_TYPES", "").strip()
SONAR_SEVERITIES = os.environ.get("SONAR_SEVERITIES", "").strip()
MAX_NEW = int(os.environ.get("MAX_NEW", "200") or "200")

SEVERITY_LABELS = {
    "BLOCKER": "sonar: blocker",
    "CRITICAL": "sonar: critical",
    "MAJOR": "sonar: major",
    "MINOR": "sonar: minor",
    "INFO": "sonar: info",
}


def die(msg):
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(1)


def http_json(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        die(f"{e.code} from {url}: {body[:500]}")


def fetch_sonar_issues():
    params = {
        "componentKeys": PROJECT_KEY,
        "organization": SONAR_ORG,
        "resolved": "false",
        "ps": 500,
        "p": 1,
    }
    if SONAR_TYPES:
        params["types"] = SONAR_TYPES
    if SONAR_SEVERITIES:
        params["severities"] = SONAR_SEVERITIES
    issues = []
    while True:
        url = f"{SONAR_HOST}/api/issues/search?{urllib.parse.urlencode(params)}"
        data = http_json(url, {"Authorization": f"Bearer {SONAR_TOKEN}"})
        issues.extend(data.get("issues", []))
        total = data.get("paging", {}).get("total", 0)
        if params["p"] * 500 >= total:
            break
        params["p"] += 1
    return issues


def fetch_rule_metadata(rule_keys):
    rules = {}
    for chunk_start in range(0, len(rule_keys), 10):
        chunk = rule_keys[chunk_start : chunk_start + 10]
        params = {"rules": ",".join(chunk), "organization": SONAR_ORG}
        url = f"{SONAR_HOST}/api/rules/search?{urllib.parse.urlencode(params)}"
        data = http_json(url, {"Authorization": f"Bearer {SONAR_TOKEN}"})
        for r in data.get("rules", []):
            rules[r["key"]] = {"name": r.get("name", ""), "desc": r.get("htmlDesc", "")}
    return rules


def existing_github_issue_keys():
    url = f"{GITHUB_API}/repos/{REPO}/issues?state=open&labels=sonarcloud&per_page=100"
    found = {}
    page = 1
    while True:
        page_url = f"{url}&page={page}"
        req = urllib.request.Request(page_url, headers={"Authorization": f"Bearer {GH_TOKEN}"})
        try:
            with urllib.request.urlopen(req) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            die(f"{e.code} from GitHub API: {e.read().decode('utf-8', 'replace')[:500]}")
        if not data:
            break
        for issue in data:
            if "pull_request" in issue:
                continue
            body = issue.get("body") or ""
            if MARKER_START in body:
                key = body.split(MARKER_START, 1)[1].split(MARKER_END, 1)[0]
                found[key] = issue["number"]
        page += 1
        if len(data) < 100:
            break
    return found


def format_issue(sonar_issue, rules, components):
    comp = components.get(sonar_issue.get("component", ""), sonar_issue.get("component", "?"))
    rule = rules.get(sonar_issue.get("rule", ""), {})
    severity = sonar_issue.get("severity", "INFO")
    line = sonar_issue.get("line") or sonar_issue.get("textRange", {}).get("startLine", "?")
    flow = sonar_issue.get("flows", [])
    html_desc = rule.get("desc", "")
    import re

    text_desc = re.sub(r"<[^>]+>", "", html_desc)[:1500] if html_desc else ""
    file_url = ""
    if comp and line != "?":
        path = comp
        if PROJECT_KEY and path.startswith(PROJECT_KEY + ":"):
            path = path[len(PROJECT_KEY) + 1 :]
        file_url = f"https://sonarcloud.io/project/overview?id={PROJECT_KEY}"
    title = f"[SonarCloud][{severity}] {rule.get('name') or sonar_issue.get('message', 'Finding')} in {comp}"
    body = (
        f"{MARKER_START}{sonar_issue['key']}{MARKER_END}\n\n"
        f"**Severity:** {severity}  \n"
        f"**Type:** {sonar_issue.get('type', '?')}  \n"
        f"**File:** `{comp}` (Zeile {line})\n\n"
        f"> {sonar_issue.get('message', '')}\n\n"
        f"**Regel:** `{sonar_issue.get('rule', '')}`\n\n"
        f"{text_desc}\n\n"
        f"---\nAutomatisch aus SonarCloud synchronisiert."
    )
    labels = sorted(
        {"sonarcloud", SEVERITY_LABELS.get(severity, "sonar: info")}
    )
    return title, body, labels


def create_github_issue(title, body, labels):
    url = f"{GITHUB_API}/repos/{REPO}/issues"
    payload = json.dumps({"title": title, "body": body, "labels": labels}).encode()
    req = urllib.request.Request(
        url,
        data=payload,
        method="POST",
        headers={
            "Authorization": f"Bearer {GH_TOKEN}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req) as resp:
            return json.loads(resp.read().decode("utf-8"))["number"]
    except urllib.error.HTTPError as e:
        die(f"{e.code} creating issue: {e.read().decode('utf-8', 'replace')[:500]}")


def main():
    if not REPO:
        die("GITHUB_REPOSITORY is not set")
    if not SONAR_TOKEN:
        die("SONAR_TOKEN is not set")
    if not GH_TOKEN:
        die("GH_TOKEN is not set")

    print(f"Project: {PROJECT_KEY} / org {SONAR_ORG}")
    print(f"Fetching SonarCloud issues...")
    sonar_issues = fetch_sonar_issues()
    print(f"Found {len(sonar_issues)} open SonarCloud findings")

    rule_keys = sorted({i["rule"] for i in sonar_issues if i.get("rule")})
    rules = fetch_rule_metadata(rule_keys) if rule_keys else {}

    print("Checking existing GitHub issues...")
    existing = existing_github_issue_keys()
    print(f"{len(existing)} SonarCloud findings already tracked as GitHub issues")

    created = 0
    skipped = 0
    for si in sonar_issues:
        key = si["key"]
        if key in existing:
            skipped += 1
            continue
        if created >= MAX_NEW:
            print(f"MAX_NEW ({MAX_NEW}) reached, stopping.")
            break
        title, body, labels = format_issue(si, rules, {})
        if DRY_RUN:
            print(f"[DRY RUN] would create: {title}")
            created += 1
            continue
        number = create_github_issue(title, body, labels)
        print(f"Created #{number}: {title}")
        created += 1

    print(f"Done. created={created} (dry_run={DRY_RUN}), already-tracked={skipped}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Sync SonarCloud issues (bugs/vulnerabilities/code smells) to GitHub issues.

Reads open SonarCloud findings via the web API, deduplicates against existing
GitHub issues (via a marker in the issue body), creates new GitHub issues and
closes the ones whose finding SonarCloud no longer reports.

Environment variables:
  SONAR_TOKEN       SonarCloud user token (required)
  SONAR_PROJECT_KEY SonarCloud project key (default: ble1st-labs_notification-gateway)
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
import time
import urllib.parse
import urllib.request

SONAR_HOST = "https://sonarcloud.io"
GITHUB_API = "https://api.github.com"
REPO = os.environ.get("GITHUB_REPOSITORY", "")
MARKER_START = "<!-- sonarcloud-issue:"
MARKER_END = ":sonarcloud-issue -->"

PROJECT_KEY = os.environ.get("SONAR_PROJECT_KEY") or "ble1st-labs_notification-gateway"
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


def existing_github_issues():
    # state=all: ein von Hand geschlossenes Issue darf nicht als „neu“ zurückkommen. Das Issue selbst wird
    # gemerkt (nicht nur die Nummer), weil der Schluss-Lauf den Zustand braucht.
    url = f"{GITHUB_API}/repos/{REPO}/issues?state=all&labels=sonarcloud&per_page=100"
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
                found[key] = issue
        page += 1
        if len(data) < 100:
            break
    return found


def format_issue(sonar_issue, rules, components):
    comp = components.get(sonar_issue.get("component", ""), sonar_issue.get("component", "?"))
    rule = rules.get(sonar_issue.get("rule", ""), {})
    severity = sonar_issue.get("severity", "INFO")
    line = sonar_issue.get("line") or sonar_issue.get("textRange", {}).get("startLine", "?")
    html_desc = rule.get("desc", "")
    import re

    text_desc = re.sub(r"<[^>]+>", "", html_desc)[:1500] if html_desc else ""
    path = comp
    if PROJECT_KEY and path.startswith(PROJECT_KEY + ":"):
        path = path[len(PROJECT_KEY) + 1 :]
    elif ":" in path:
        path = path.split(":", 1)[1]
    ziel = f"id={urllib.parse.quote(PROJECT_KEY)}&open={urllib.parse.quote(sonar_issue['key'])}"
    if path and path != "?":
        ziel += f"&files={urllib.parse.quote(path, safe='/')}"
    file_url = f"{SONAR_HOST}/project/issues?{ziel}"
    title = f"[SonarCloud][{severity}] {rule.get('name') or sonar_issue.get('message', 'Finding')} in {comp}"
    body = (
        f"{MARKER_START}{sonar_issue['key']}{MARKER_END}\n\n"
        f"**Severity:** {severity}  \n"
        f"**Type:** {sonar_issue.get('type', '?')}  \n"
        f"**File:** `{comp}` (Zeile {line})\n\n"
        f"> {sonar_issue.get('message', '')}\n\n"
        f"**Regel:** `{sonar_issue.get('rule', '')}`\n\n"
        f"[In SonarCloud öffnen]({file_url})\n\n"
        f"{text_desc}\n\n"
        f"---\nAutomatisch aus SonarCloud synchronisiert."
    )
    labels = sorted(
        {"sonarcloud", SEVERITY_LABELS.get(severity, "sonar: info")}
    )
    return title, body, labels


def github_headers():
    return {
        "Authorization": f"Bearer {GH_TOKEN}",
        "Accept": "application/vnd.github+json",
        "Content-Type": "application/json",
    }


def create_github_issue(title, body, labels):
    url = f"{GITHUB_API}/repos/{REPO}/issues"
    payload = json.dumps({"title": title, "body": body, "labels": labels}).encode()
    req = urllib.request.Request(url, data=payload, method="POST", headers=github_headers())
    try:
        with urllib.request.urlopen(req) as resp:
            return json.loads(resp.read().decode("utf-8"))["number"]
    except urllib.error.HTTPError as e:
        die(f"{e.code} creating issue: {e.read().decode('utf-8', 'replace')[:500]}")


def close_github_issue(number):
    url = f"{GITHUB_API}/repos/{REPO}/issues/{number}"
    payload = json.dumps({"state": "closed"}).encode()
    req = urllib.request.Request(url, data=payload, method="PATCH", headers=github_headers())
    try:
        with urllib.request.urlopen(req) as resp:
            resp.read()
        return number
    except urllib.error.HTTPError as e:
        die(f"{e.code} closing issue #{number}: {e.read().decode('utf-8', 'replace')[:500]}")


def main():
    if not REPO:
        die("GITHUB_REPOSITORY is not set")
    if not SONAR_TOKEN:
        die("SONAR_TOKEN is not set")
    if not GH_TOKEN:
        die("GH_TOKEN is not set")

    print(f"Project: {PROJECT_KEY} / org {SONAR_ORG}")
    print("Fetching SonarCloud issues...")
    sonar_issues = fetch_sonar_issues()
    print(f"Found {len(sonar_issues)} open SonarCloud findings")

    rule_keys = sorted({i["rule"] for i in sonar_issues if i.get("rule")})
    rules = fetch_rule_metadata(rule_keys) if rule_keys else {}

    print("Checking existing GitHub issues...")
    existing = existing_github_issues()
    offen = sum(1 for i in existing.values() if i.get("state") == "open")
    print(f"{len(existing)} SonarCloud findings already tracked as GitHub issues ({offen} open)")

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
        time.sleep(1)  # Erstellungs-Bursts triggern GitHubs sekundaeres Limit (200 Issues/Sekunde)

    # Erledigte Findings aufräumen: nur Issues zu Keys, die SonarCloud nicht mehr offen meldet.
    # Ein HTTP-Fehler lässt die Abfrage bereits abstürzen (die()), eine leere Liste ist also echt
    # – dann wird jetzt auch geschlossen. Zwischen den Schließungen 1 s Pause (sekundäres Limit).
    aktuell = {si["key"] for si in sonar_issues}
    closed = 0
    for key, issue in existing.items():
        if issue.get("state") != "open" or key in aktuell:
            continue
        if DRY_RUN:
            print(f"[DRY RUN] would close #{issue['number']} (in SonarCloud nicht mehr offen)")
            closed += 1
            continue
        close_github_issue(issue["number"])
        print(f"Closed #{issue['number']} (in SonarCloud nicht mehr offen)")
        closed += 1
        time.sleep(1)

    print(f"Done. created={created}, closed={closed} (dry_run={DRY_RUN}), already-tracked={skipped}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
import os
import sys
import csv
import time
import argparse
from datetime import datetime, timedelta, timezone

import requests
from requests.auth import HTTPBasicAuth

AZDO_API_VERSION_PROJ = "7.1-preview.4"
AZDO_API_VERSION_GIT = "7.1-preview.1"


def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Generate a CSV of unique Azure DevOps Git contributors who have "
            "committed in the last 90 days across specified organizations."
        )
    )
    parser.add_argument(
        "--pat",
        help="Azure DevOps Personal Access Token. If omitted, uses AZURE_DEVOPS_PAT env var.",
    )
    parser.add_argument(
        "--org",
        action="append",
        required=True,
        help=(
            "Azure DevOps organization name (e.g. 'myorg' for dev.azure.com/myorg). "
            "Can be used multiple times."
        ),
    )
    parser.add_argument(
        "--output",
        default="azure_devops_contributors_last_90_days.csv",
        help="Output CSV file path.",
    )
    parser.add_argument(
        "--sleep",
        type=float,
        default=0.0,
        help="Optional sleep (seconds) between API calls to avoid throttling.",
    )
    return parser.parse_args()


def get_pat(args):
    pat = args.pat or os.getenv("AZURE_DEVOPS_PAT")
    if not pat:
        print("Error: Azure DevOps PAT not provided. Use --pat or set AZURE_DEVOPS_PAT.", file=sys.stderr)
        sys.exit(1)
    return pat


def azdo_request(session, method, url, **kwargs):
    """Wrapper around Azure DevOps REST API with basic error/429 handling."""
    resp = session.request(method, url, **kwargs)

    # Basic rate limit / throttling (429)
    if resp.status_code == 429:
        retry_after = resp.headers.get("Retry-After")
        print(f"[THROTTLED] 429 for {url}. Retry-After={retry_after}", file=sys.stderr)
        # You could sleep and retry here; for now, just exit
        sys.exit(1)

    if not resp.ok:
        print(f"[ERROR] {resp.status_code} for {url}: {resp.text}", file=sys.stderr)
        resp.raise_for_status()

    return resp


def azdo_paginated(session, url, params=None, sleep_sec=0.0):
    """
    Generic pagination helper for Azure DevOps APIs that use
    `x-ms-continuationtoken` headers.
    """
    params = params or {}
    continuation_token = None

    while True:
        local_params = dict(params)
        if continuation_token:
            local_params["continuationToken"] = continuation_token

        resp = azdo_request(session, "GET", url, params=local_params)
        data = resp.json()

        # Most list endpoints in Azure DevOps return an object with "value"
        items = data.get("value", [])
        for item in items:
            yield item

        continuation_token = resp.headers.get("x-ms-continuationtoken")
        if not continuation_token:
            break

        if sleep_sec > 0:
            time.sleep(sleep_sec)


def get_projects(session, org, sleep_sec=0.0):
    url = f"https://dev.azure.com/{org}/_apis/projects"
    params = {"api-version": AZDO_API_VERSION_PROJ}
    projects = []

    for proj in azdo_paginated(session, url, params=params, sleep_sec=sleep_sec):
        # each proj has "id" and "name"
        if "id" in proj and "name" in proj:
            projects.append({"id": proj["id"], "name": proj["name"]})

    return projects


def get_repos(session, org, project, sleep_sec=0.0):
    """
    project: dict with 'id' and 'name'
    """
    url = f"https://dev.azure.com/{org}/{project['id']}/_apis/git/repositories"
    params = {"api-version": AZDO_API_VERSION_GIT}
    repos = []

    for repo in azdo_paginated(session, url, params=params, sleep_sec=sleep_sec):
        # each repo has "id" and "name"
        if "id" in repo and "name" in repo:
            repos.append({"id": repo["id"], "name": repo["name"]})

    return repos


def iso_date(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_dt(dt_str):
    # Azure DevOps returns ISO 8601-like timestamps
    # e.g. "2024-05-01T10:23:45.67Z"
    return datetime.fromisoformat(dt_str.replace("Z", "+00:00"))


def collect_contributors(session, orgs, sleep_sec=0.0):
    """
    Returns dict:
      contributor_key -> {
        "projects": set of "org/projectName",
        "last_commit_date": datetime,
        "last_commit_repo": "org/projectName/repoName"
      }

    contributor_key is "email" if available, otherwise "name".
    """
    contributors = {}
    cutoff = datetime.now(timezone.utc) - timedelta(days=90)
    cutoff_str = cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")

    print(f"[INFO] Considering commits since: {cutoff_str}", file=sys.stderr)

    for org in orgs:
        print(f"\n[ORG] {org}", file=sys.stderr)
        projects = get_projects(session, org, sleep_sec=sleep_sec)
        print(f"[INFO]   Projects found: {len(projects)}", file=sys.stderr)

        for project in projects:
            proj_label = f"{org}/{project['name']}"
            print(f"[PROJECT] {proj_label}", file=sys.stderr)

            repos = get_repos(session, org, project, sleep_sec=sleep_sec)
            print(f"[INFO]     Repos found: {len(repos)}", file=sys.stderr)

            for repo in repos:
                repo_label = f"{proj_label}/{repo['name']}"
                print(f"[REPO]       {repo_label}", file=sys.stderr)

                # List commits for last 90 days
                url = (
                    f"https://dev.azure.com/{org}/{project['id']}"
                    f"/_apis/git/repositories/{repo['id']}/commits"
                )
                params = {
                    "api-version": AZDO_API_VERSION_GIT,
                    "searchCriteria.fromDate": cutoff_str,
                    # You can also set "searchCriteria.$top": 1000 if desired
                }

                while True:
                    resp = azdo_request(session, "GET", url, params=params)
                    data = resp.json()
                    commits = data.get("value", [])

                    if not commits:
                        break

                    for commit in commits:
                        author = commit.get("author") or {}
                        # Use email if possible, fallback to name
                        email = (author.get("email") or "").strip()
                        name = (author.get("name") or "").strip()
                        if not email and not name:
                            continue

                        contributor_key = email if email else name

                        date_str = author.get("date")
                        if not date_str:
                            continue

                        commit_dt = parse_dt(date_str)
                        if commit_dt < cutoff:
                            # Even though we used fromDate, be defensive
                            continue

                        info = contributors.setdefault(
                            contributor_key,
                            {
                                "projects": set(),
                                "last_commit_date": commit_dt,
                                "last_commit_repo": repo_label,
                            },
                        )

                        # Update "last commit" info if this commit is newer
                        if commit_dt > info["last_commit_date"]:
                            info["last_commit_date"] = commit_dt
                            info["last_commit_repo"] = repo_label

                        info["projects"].add(proj_label)

                    # Azure DevOps VSTS-style commit APIs often don't use continuationToken here,
                    # they page via "nextLink" or just return limited results.
                    # This example assumes that if there's a "nextLink", we follow it.
                    next_link = data.get("nextLink")
                    if not next_link:
                        break
                    # When nextLink is present, call that URL directly.
                    url = next_link
                    params = {}

                    if sleep_sec > 0:
                        time.sleep(sleep_sec)

                if sleep_sec > 0:
                    time.sleep(sleep_sec)

    return contributors


def write_csv(contributors, output_path):
    fieldnames = [
        "identity",
        "projects_committed_in",
        "date_of_last_commit",
        "repo_of_last_commit",
    ]

    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()

        for identity, info in sorted(contributors.items(), key=lambda x: x[0].lower()):
            projects_str = ";".join(sorted(info["projects"]))
            last_commit_iso = iso_date(info["last_commit_date"])
            writer.writerow(
                {
                    "identity": identity,
                    "projects_committed_in": projects_str,
                    "date_of_last_commit": last_commit_iso,
                    "repo_of_last_commit": info["last_commit_repo"],
                }
            )

    print(f"[DONE] Wrote {len(contributors)} contributors to {output_path}", file=sys.stderr)


def main():
    args = parse_args()
    pat = get_pat(args)

    session = requests.Session()
    # Azure DevOps uses Basic auth, PAT as password, username can be anything (often empty or 'pat')
    session.auth = HTTPBasicAuth("", pat)
    session.headers.update(
        {
            "Accept": "application/json",
            "User-Agent": "azure-devops-contributors-last-90-days",
        }
    )

    contributors = collect_contributors(session, args.org, sleep_sec=args.sleep)
    write_csv(contributors, args.output)


if __name__ == "__main__":
    main()

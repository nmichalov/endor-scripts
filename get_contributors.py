#!/usr/bin/env python3
import os
import sys
import csv
import time
import argparse
from datetime import datetime, timedelta, timezone
import requests

GITHUB_API_URL = "https://api.github.com"


def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Generate a CSV of unique GitHub users who have committed code to any "
            "repo in any org the authenticated user belongs to, restricted to the "
            "last 90 days."
        )
    )
    parser.add_argument(
        "--token",
        help="GitHub personal access token. If omitted, will use GITHUB_TOKEN env var.",
    )
    parser.add_argument(
        "--output",
        default="github_contributors_last_90_days.csv",
        help="Output CSV file path (default: github_contributors_last_90_days.csv)",
    )
    parser.add_argument(
        "--sleep",
        type=float,
        default=0.0,
        help="Optional sleep (seconds) between API calls to avoid rate limits.",
    )
    return parser.parse_args()


def get_token(args):
    token = args.token or os.getenv("GITHUB_TOKEN")
    if not token:
        print("Error: GitHub token not provided. Use --token or set GITHUB_TOKEN.", file=sys.stderr)
        sys.exit(1)
    return token


def github_request(session, method, url, **kwargs):
    """Wrapper around requests to handle errors and basic rate limiting feedback."""
    resp = session.request(method, url, **kwargs)
    if resp.status_code == 403 and resp.headers.get("X-RateLimit-Remaining") == "0":
        reset_ts = int(resp.headers.get("X-RateLimit-Reset", "0"))
        reset_time = datetime.fromtimestamp(reset_ts, tz=timezone.utc)
        print(
            f"Rate limit exceeded. Resets at {reset_time.isoformat()}.",
            file=sys.stderr,
        )
        sys.exit(1)
    if not resp.ok:
        print(f"GitHub API error {resp.status_code} for {url}: {resp.text}", file=sys.stderr)
    resp.raise_for_status()
    return resp


def get_paginated(session, url, params=None, sleep_sec=0.0):
    """Generic pagination helper for GitHub REST v3."""
    params = params or {}
    while url:
        resp = github_request(session, "GET", url, params=params)
        data = resp.json()
        if isinstance(data, list):
            yield from data
        else:
            # Some endpoints return dicts (we don't use those here, but be defensive)
            yield data

        # Pagination via Link header
        link = resp.headers.get("Link", "")
        next_url = None
        if link:
            parts = [p.strip() for p in link.split(",")]
            for p in parts:
                if 'rel="next"' in p:
                    start = p.find("<") + 1
                    end = p.find(">")
                    next_url = p[start:end]
                    break
        url = next_url
        params = {}  # after first page, params in URL already
        if sleep_sec > 0:
            time.sleep(sleep_sec)


def get_user_orgs(session, sleep_sec=0.0):
    url = f"{GITHUB_API_URL}/user/orgs"
    orgs = []
    for org in get_paginated(session, url, params={"per_page": 100}, sleep_sec=sleep_sec):
        if "login" in org:
            orgs.append(org["login"])
    return orgs


def get_org_repos(session, org, sleep_sec=0.0):
    url = f"{GITHUB_API_URL}/orgs/{org}/repos"
    repos = []
    for repo in get_paginated(session, url, params={"per_page": 100, "type": "all"}, sleep_sec=sleep_sec):
        if "name" in repo:
            repos.append(repo["name"])
    return repos


def iso_to_dt(s):
    # GitHub commit dates are ISO-8601, e.g. "2024-01-01T12:34:56Z"
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def dt_to_iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def collect_contributors_last_90_days(session, orgs, sleep_sec=0.0):
    """
    Returns a dict:
      username -> {
        "orgs": set([...]),
        "last_commit_date": datetime,
        "last_commit_repo": "org/repo"
      }

    Only considers commits in the last 90 days, and only users with at least one
    such commit will appear in the dict.
    """
    contributors = {}

    # Compute cutoff (90 days ago, in UTC)
    cutoff_dt = datetime.now(timezone.utc) - timedelta(days=90)
    cutoff_iso = dt_to_iso(cutoff_dt)
    print(f"Considering commits since: {cutoff_iso}", file=sys.stderr)

    for org in orgs:
        print(f"Processing org: {org}", file=sys.stderr)
        repos = get_org_repos(session, org, sleep_sec=sleep_sec)
        print(f"  Found {len(repos)} repos in org {org}", file=sys.stderr)

        for repo in repos:
            full_repo = f"{org}/{repo}"
            print(f"    Processing repo: {full_repo}", file=sys.stderr)

            params = {"per_page": 100, "since": cutoff_iso}
            url = f"{GITHUB_API_URL}/repos/{org}/{repo}/commits"

            for commit in get_paginated(session, url, params=params, sleep_sec=sleep_sec):
                author_obj = commit.get("author")
                if not author_obj or not author_obj.get("login"):
                    # Skip commits without a linked GitHub user
                    continue

                username = author_obj["login"]

                # Date: prefer committer date; fall back to author date
                commit_info = commit.get("commit", {})
                committer_info = commit_info.get("committer") or {}
                author_info = commit_info.get("author") or {}

                date_str = committer_info.get("date") or author_info.get("date")
                if not date_str:
                    continue

                commit_dt = iso_to_dt(date_str)

                # Defensive check in case GitHub returns older commits despite 'since'
                if commit_dt < cutoff_dt:
                    continue

                if username not in contributors:
                    contributors[username] = {
                        "orgs": set(),
                        "last_commit_date": commit_dt,
                        "last_commit_repo": full_repo,
                    }
                else:
                    if commit_dt > contributors[username]["last_commit_date"]:
                        contributors[username]["last_commit_date"] = commit_dt
                        contributors[username]["last_commit_repo"] = full_repo

                contributors[username]["orgs"].add(org)

    # Optional extra filter (should be redundant given the checks above)
    filtered = {
        u: info
        for u, info in contributors.items()
        if info["last_commit_date"] >= cutoff_dt
    }
    return filtered


def write_csv(contributors, output_path):
    fieldnames = [
        "github_username",
        "organizations_committed_in",
        "date_of_last_commit",
        "repo_of_last_commit",
    ]
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()

        for username, info in sorted(contributors.items(), key=lambda x: x[0].lower()):
            orgs_str = ";".join(sorted(info["orgs"]))
            last_date_iso = dt_to_iso(info["last_commit_date"])
            writer.writerow({
                "github_username": username,
                "organizations_committed_in": orgs_str,
                "date_of_last_commit": last_date_iso,
                "repo_of_last_commit": info["last_commit_repo"],
            })


def main():
    args = parse_args()
    token = get_token(args)

    session = requests.Session()
    session.headers.update({
        "Authorization": f"token {token}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "github-org-contributors-last-90-days",
    })

    # Optional: validate token by hitting /user
    me = github_request(session, "GET", f"{GITHUB_API_URL}/user").json()
    print(f"Authenticated as: {me.get('login')}", file=sys.stderr)

    orgs = get_user_orgs(session, sleep_sec=args.sleep)
    if not orgs:
        print("No organizations found for this user.", file=sys.stderr)
        sys.exit(0)

    print(f"Found organizations: {', '.join(orgs)}", file=sys.stderr)

    contributors = collect_contributors_last_90_days(
        session,
        orgs,
        sleep_sec=args.sleep,
    )

    print(f"Total unique contributors (last 90 days): {len(contributors)}", file=sys.stderr)
    write_csv(contributors, args.output)
    print(f"Wrote CSV to {args.output}", file=sys.stderr)


if __name__ == "__main__":
    main()
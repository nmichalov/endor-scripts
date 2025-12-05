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
            "Generate a CSV of unique GitHub users who committed in the last 90 days "
            "across organization repositories."
        )
    )
    parser.add_argument("--token", help="GitHub token (or use GITHUB_TOKEN).")
    parser.add_argument(
        "--output",
        default="github_contributors_last_90_days.csv",
        help="Output CSV filename.",
    )
    parser.add_argument(
        "--org",
        action="append",
        help="Specify an organization to scan. Can be used multiple times. "
             "If omitted, script scans all orgs accessible to the user.",
    )
    parser.add_argument(
        "--sleep",
        type=float,
        default=0.0,
        help="Optional delay between API calls to avoid throttling.",
    )
    return parser.parse_args()


def get_token(args):
    token = args.token or os.getenv("GITHUB_TOKEN")
    if not token:
        print("Error: Token required (--token or GITHUB_TOKEN env var).", file=sys.stderr)
        sys.exit(1)
    return token


def github_request(session, method, url, **kwargs):
    resp = session.request(method, url, **kwargs)

    # rate limit protection
    if resp.status_code == 403 and resp.headers.get("X-RateLimit-Remaining") == "0":
        reset = datetime.fromtimestamp(int(resp.headers["X-RateLimit-Reset"]), tz=timezone.utc)
        print(f"[RATE LIMIT] resets {reset}", file=sys.stderr)
        sys.exit(1)

    # 409: empty/missing commit history
    if resp.status_code == 409:
        print(f"[SKIP] 409 on {url} (empty or unavailable repo)", file=sys.stderr)
        return None

    if not resp.ok:
        print(f"[ERROR] {resp.status_code}: {url}", file=sys.stderr)
        resp.raise_for_status()

    return resp


def get_paginated(session, url, params=None, sleep=0.0):
    params = params or {}
    while url:
        resp = github_request(session, "GET", url, params=params)
        if resp is None:
            return

        data = resp.json()
        if isinstance(data, list):
            for i in data:
                yield i
        else:
            yield data

        # pagination
        next_url = None
        if "Link" in resp.headers:
            for link in resp.headers["Link"].split(","):
                if 'rel="next"' in link:
                    next_url = link[link.find("<")+1 : link.find(">")]
                    break

        url, params = next_url, {}
        if sleep > 0:
            time.sleep(sleep)


def get_user_orgs(session, sleep=0.0):
    print("[INFO] discovering organizations via /user/orgs", file=sys.stderr)
    orgs = []
    for org in get_paginated(session, f"{GITHUB_API_URL}/user/orgs", params={"per_page":100}, sleep=sleep):
        if "login" in org:
            orgs.append(org["login"])
    return orgs


def get_org_repos(session, org, sleep=0.0):
    repos = []
    for r in get_paginated(session, f"{GITHUB_API_URL}/orgs/{org}/repos",
                           params={"per_page":100,"type":"all"}, sleep=sleep):
        if "name" in r:
            repos.append(r["name"])
    return repos


def iso_to_dt(s): return datetime.fromisoformat(s.replace("Z","+00:00"))
def dt_to_iso(dt): return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def collect_contributors(session, orgs, sleep=0.0):
    contributors = {}
    cutoff = datetime.now(timezone.utc) - timedelta(days=90)
    cutoff_iso = dt_to_iso(cutoff)

    for org in orgs:
        print(f"\n[ORG] {org}", file=sys.stderr)
        repos = get_org_repos(session, org, sleep=sleep)
        print(f"  repos: {len(repos)}", file=sys.stderr)

        for repo in repos:
            print(f"  repo: {org}/{repo}", file=sys.stderr)
            commit_url = f"{GITHUB_API_URL}/repos/{org}/{repo}/commits"

            for c in get_paginated(session, commit_url,
                                   params={"per_page":100,"since":cutoff_iso}, sleep=sleep):
                if not c: continue
                author = c.get("author")
                if not author or not author.get("login"):
                    continue

                user = author["login"]
                commit_info = c["commit"]
                date = commit_info.get("committer",{}).get("date") or commit_info.get("author",{}).get("date")
                if not date: continue

                dt = iso_to_dt(date)
                if dt < cutoff: continue

                if user not in contributors or dt > contributors[user]["last_commit_date"]:
                    contributors.setdefault(user, {"orgs":set()})
                    contributors[user]["last_commit_date"] = dt
                    contributors[user]["last_commit_repo"] = f"{org}/{repo}"

                contributors[user]["orgs"].add(org)

    return contributors


def write_csv(contributors, outfile):
    with open(outfile,"w",newline="",encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["github_username","organizations_committed_in","date_of_last_commit","repo_of_last_commit"])
        for user,info in sorted(contributors.items()):
            w.writerow([
                user,
                ";".join(sorted(info["orgs"])),
                dt_to_iso(info["last_commit_date"]),
                info["last_commit_repo"],
            ])
    print(f"\n[DONE] wrote {len(contributors)} users → {outfile}")


def main():
    args = parse_args()
    token = get_token(args)

    session = requests.Session()
    session.headers.update({
        "Authorization":f"token {token}",
        "Accept":"application/vnd.github+json",
        "User-Agent":"commit-activity-scanner"
    })

    me = github_request(session,"GET",f"{GITHUB_API_URL}/user").json()
    print(f"[AUTH] {me.get('login')}", file=sys.stderr)

    orgs = args.org or get_user_orgs(session, args.sleep)
    print(f"[SCAN] orgs = {orgs}", file=sys.stderr)

    contributors = collect_contributors(session, orgs, sleep=args.sleep)
    write_csv(contributors, args.output)


if __name__ == "__main__":
    main()

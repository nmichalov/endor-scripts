#!/usr/bin/env python3
"""
endor_findings_to_sarif.py

Generate a SARIF 2.1.0 report from all *current* Endor Labs findings for a
project, queried directly through the Endor REST API. Unlike `endorctl scan
--sarif-file`, this is not tied to a specific scan run -- it reflects
whatever findings exist for the project right now.

Mirrors the field mapping used by the Go SARIF builder at
src/golang/internal.endor.ai/pkg/util/sarif/sarif_findings.go, with one
documented simplification: CVSS scoring uses the vulnerability's own
cvss_v3_severity score rather than the tenant's configured CVSS-priority
policy (which requires internal policy-evaluation logic not exposed over
the public API).

Auth:
  - ENDOR_TOKEN: Bearer token (API key session token), preferred
  - ENDOR_NAMESPACE: namespace (tenant_meta.namespace)
Optional:
  - ENDOR_API_BASE: default https://api.endorlabs.com
  - ENDOR_API_CREDENTIALS_KEY / ENDOR_API_CREDENTIALS_SECRET: if no
    ENDOR_TOKEN is set, exchange these for a session token via
    GET /v1/auth/api-key

Example:
  export ENDOR_TOKEN="..."
  export ENDOR_NAMESPACE="acme/prod"

  python3 endor_findings_to_sarif.py \
      --project-uuid 3f9e2b1a-... \
      --out findings.sarif.json

Requires: pip install requests
"""

import argparse
import os
import re
import sys
import json
from urllib.parse import urlparse

import requests

DEFAULT_API_BASE = os.environ.get("ENDOR_API_BASE", "https://api.endorlabs.com")
SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json"
SARIF_SCHEMA_VERSION = "2.1.0"
TOOL_NAME = "endor-findings-to-sarif"
TOOL_VERSION = "1.0.0"

GITHUB_BASE_RE = re.compile(
    r"https://[a-zA-Z.0-9\-_]+/[a-zA-Z0-9\-_.]+/[a-zA-Z0-9\-_.]+/blob/[a-zA-Z0-9\-_.]+/"
)


class EndorAPIError(RuntimeError):
    pass


class EndorClient:
    def __init__(self, api, namespace, token=None, key=None, secret=None):
        self.api = api.rstrip("/")
        self.namespace = namespace
        self.session = requests.Session()
        self.session.headers["Accept"] = "application/json"
        token = token or self._authenticate(key, secret)
        self.session.headers["Authorization"] = f"Bearer {token}"

    def _authenticate(self, key, secret):
        resp = self.session.get(
            f"{self.api}/v1/auth/api-key",
            params={"key": key, "secret": secret},
            timeout=30,
        )
        if not resp.ok:
            raise EndorAPIError(f"authentication failed: {resp.status_code} {resp.text}")
        token = resp.json().get("token")
        if not token:
            raise EndorAPIError("authentication response did not include a token")
        return token

    def get_project(self, uuid):
        resp = self.session.get(
            f"{self.api}/v1/namespaces/{self.namespace}/projects/{uuid}",
            timeout=30,
        )
        if not resp.ok:
            raise EndorAPIError(f"failed to fetch project {uuid}: {resp.status_code} {resp.text}")
        return resp.json()

    def _list_all(self, resource_path, filter_expr, page_size=500):
        objects = []
        page_token = None
        while True:
            params = {
                "list_parameters.filter": filter_expr,
                "list_parameters.page_size": page_size,
            }
            if page_token:
                params["list_parameters.page_token"] = page_token
            resp = self.session.get(
                f"{self.api}/v1/namespaces/{self.namespace}/{resource_path}",
                params=params,
                timeout=60,
            )
            if not resp.ok:
                raise EndorAPIError(
                    f"failed to list {resource_path}: {resp.status_code} {resp.text}"
                )
            body = resp.json()
            listing = body.get("list") or {}
            objects.extend(listing.get("objects") or [])
            page_token = (listing.get("response") or {}).get("next_page_token")
            if not page_token:
                break
        return objects

    def list_findings(self, project_uuid):
        return self._list_all("findings", f'spec.project_uuid=="{project_uuid}"')

    def list_package_versions(self, project_uuid):
        return self._list_all("package-versions", f'spec.project_uuid=="{project_uuid}"')


# --------------------------------------------------------------------------
# Finding helpers (mirrors pkg/util/findings/findings.go)
# --------------------------------------------------------------------------

def get_path(obj, *keys, default=None):
    cur = obj
    for k in keys:
        if not isinstance(cur, dict):
            return default
        cur = cur.get(k)
    return cur if cur is not None else default


def is_secret_finding(finding):
    return "FINDING_CATEGORY_SECRETS" in get_path(finding, "spec", "finding_categories", default=[])


def is_sast_finding(finding):
    return "FINDING_CATEGORY_SAST" in get_path(finding, "spec", "finding_categories", default=[])


def is_ai_sast_finding(finding):
    return is_sast_finding(finding) and "FINDING_TAGS_AI" in get_path(
        finding, "spec", "finding_tags", default=[]
    )


def is_container_finding(finding):
    return get_path(finding, "spec", "finding_metadata", "container_data") is not None


def is_dismissed(finding):
    if get_path(finding, "spec", "dismiss", default=False):
        return True
    return len(get_path(finding, "spec", "exceptions", "policy_uuids", default=[])) > 0


def has_physical_location(finding):
    return (
        len(get_path(finding, "spec", "dependency_file_paths", default=[])) > 0
        or is_secret_finding(finding)
        or is_sast_finding(finding)
        or is_container_finding(finding)
    )


def get_policy_result_field(finding, field):
    results = get_path(finding, "spec", "finding_metadata", "source_policy_info", "results", default=[])
    values = [r["fields"][field] for r in results if field in (r.get("fields") or {})]
    return values


def get_policy_custom_field(finding, field):
    custom = get_path(finding, "spec", "finding_metadata", "custom", default=None)
    if not isinstance(custom, dict) or field not in custom:
        return []
    val = custom[field]
    if isinstance(val, str):
        return [val]
    if isinstance(val, list):
        return [v for v in val if isinstance(v, str)]
    return []


def get_secret_type(finding):
    values = get_policy_result_field(finding, "Secret Type")
    return values[0] if values else ""


def get_sast_type(finding):
    values = get_policy_result_field(finding, "SAST Rule")
    return values[0] if values else ""


def get_sarif_id_source(finding):
    return get_path(finding, "meta", "description", default="") or ""


def get_ai_sast_type(finding):
    rule_id = get_sarif_id_source(finding).strip()
    if rule_id:
        return "AI SAST: " + rule_id
    summary = (get_path(finding, "spec", "summary", default="") or "").strip()
    if summary:
        return "AI SAST: " + summary
    return "AI SAST"


def get_finding_id(finding):
    if is_secret_finding(finding):
        rule_id = get_secret_type(finding)
    elif is_ai_sast_finding(finding):
        rule_id = get_ai_sast_type(finding)
    elif is_sast_finding(finding):
        rule_id = get_sast_type(finding)
    else:
        rule_id = get_sarif_id_source(finding)

    if len(rule_id) > 255:
        return rule_id[:254]
    return rule_id


def get_finding_summary(finding):
    if not is_secret_finding(finding):
        return get_path(finding, "spec", "summary", default="") or ""

    validity = "A"
    for tag in get_path(finding, "spec", "finding_tags", default=[]):
        if tag == "FINDING_TAGS_INVALID_SECRET":
            validity = "An invalid"
        elif tag == "FINDING_TAGS_VALID_SECRET":
            validity = "A valid"

    secret_type = get_secret_type(finding)
    if not secret_type:
        return ""
    return f"{validity} {secret_type} secret has been detected"


def get_finding_level_for_sarif(level):
    if level == "FINDING_LEVEL_CRITICAL":
        return "error"
    if level in ("FINDING_LEVEL_HIGH", "FINDING_LEVEL_MEDIUM"):
        return "warning"
    return "note"


def get_security_severity_from_level(level):
    return {
        "FINDING_LEVEL_CRITICAL": "9.5",
        "FINDING_LEVEL_HIGH": "8.5",
        "FINDING_LEVEL_MEDIUM": "6.5",
    }.get(level, "1.0")


def get_category_name(category):
    return category.removeprefix("FINDING_CATEGORY_")


def get_tag_name(tag):
    return tag.removeprefix("FINDING_TAGS_")


def get_finding_url(namespace, finding):
    uuid = get_path(finding, "uuid", default="")
    return f"https://app.endorlabs.com/t/{namespace}/findings/{uuid}"


# --------------------------------------------------------------------------
# Location parsing (mirrors parseLocation and its per-platform helpers)
# --------------------------------------------------------------------------

def parse_azure_location(location):
    idx = location.find("?path=")
    if idx == -1:
        return None
    params = location[idx:].lstrip("?").split("&")
    file_path, line_num = None, None
    for param in params:
        if "=" not in param:
            continue
        k, v = param.split("=", 1)
        if k == "path":
            file_path = v.lstrip("/")
        elif k == "line":
            line_num = v
        if file_path and line_num:
            break
    if not file_path or line_num is None:
        return None
    try:
        return file_path, int(line_num)
    except ValueError:
        return None


def parse_gitlab_location(location):
    u = urlparse(location)
    marker = "/-/blob/"
    idx = u.path.find(marker)
    if idx == -1:
        return None
    after = u.path[idx + len(marker):].lstrip("/")
    parts = after.split("/", 1)
    if len(parts) < 2:
        return None
    file_path = parts[1]
    if not u.fragment.startswith("L"):
        return None
    try:
        return file_path, int(u.fragment[1:])
    except ValueError:
        return None


def parse_github_location(location):
    m = GITHUB_BASE_RE.search(location)
    if not m:
        return None
    rest = location[m.end():]
    hash_idx = rest.find("#L")
    if hash_idx == -1:
        return None
    file_path = rest[:hash_idx]
    try:
        return file_path, int(rest[hash_idx + len("#L"):])
    except ValueError:
        return None


def parse_blob_location(location):
    u = urlparse(location)
    idx = u.path.find("/blob/")
    if idx == -1:
        return None
    after = u.path[idx + len("/blob/"):].lstrip("/")
    parts = after.split("/", 1)
    if len(parts) < 2:
        return None
    file_path = parts[1]
    if not u.fragment.startswith("L"):
        return None
    try:
        return file_path, int(u.fragment[1:])
    except ValueError:
        return None


def is_cli_blob_location(location):
    u = urlparse(location)
    return "/blob/" in u.path and u.fragment.startswith("L")


def parse_bitbucket_cloud_location(location):
    u = urlparse(location)
    segments = u.path.split("/")
    if len(segments) < 6 or segments[3] != "src":
        return None
    file_path = "/".join(segments[5:])
    if not file_path or not u.fragment.startswith("lines-"):
        return None
    try:
        return file_path, int(u.fragment[len("lines-"):])
    except ValueError:
        return None


def parse_bitbucket_dc_location(location):
    u = urlparse(location)
    marker = "/browse/"
    idx = u.path.find(marker)
    if idx == -1:
        return None
    file_path = u.path[idx + len(marker):]
    if not file_path or not u.fragment:
        return None
    try:
        return file_path, int(u.fragment)
    except ValueError:
        return None


def parse_relative_location(location):
    idx = location.find("#L")
    if idx == -1:
        return None
    file_path = location[:idx]
    if not file_path:
        return None
    try:
        return file_path, int(location[idx + len("#L"):])
    except ValueError:
        return None


def parse_location(base_uri, location):
    location = location.strip()
    lower = location.lower()
    if not lower.startswith("http://") and not lower.startswith("https://"):
        return parse_relative_location(location)

    if not base_uri or not base_uri.endswith(".git"):
        return None
    project_base = base_uri.strip().lower()[: -len(".git")]
    if project_base not in lower:
        return None

    if "dev.azure.com/" in location or ".visualstudio.com/" in location:
        return parse_azure_location(location)
    if location.startswith("https://gitlab."):
        result = parse_gitlab_location(location)
        return result if result else (parse_blob_location(location) if is_cli_blob_location(location) else None)
    if location.startswith("https://github."):
        result = parse_github_location(location)
        return result if result else (parse_blob_location(location) if is_cli_blob_location(location) else None)
    if location.startswith("https://bitbucket."):
        parsed = urlparse(location)
        if parsed.hostname and parsed.hostname.lower() == "bitbucket.org":
            result = parse_bitbucket_cloud_location(location)
        else:
            result = parse_bitbucket_dc_location(location)
        return result if result else (parse_blob_location(location) if is_cli_blob_location(location) else None)

    return parse_github_location(location)


def get_secret_or_sast_locations(finding, base_uri):
    field = "Secret Location" if is_secret_finding(finding) else None
    if field:
        raw_locations = get_policy_result_field(finding, field)
    else:
        raw_locations = get_policy_custom_field(finding, "location")

    file_paths, line_numbers = [], []
    for loc in raw_locations:
        parsed = parse_location(base_uri, loc)
        if parsed is None:
            return [], []
        file_paths.append(parsed[0])
        line_numbers.append(parsed[1])
    return file_paths, line_numbers


def get_finding_uri(finding):
    """Locations for non-secret/SAST findings (dependency + container)."""
    if is_container_finding(finding):
        # Best-effort: container layer file locations aren't resolved here
        # since that requires the full PackageVersion resolved-dependency
        # graph; fall back to the package name as a synthetic path, same
        # as the Go code's fallback branch.
        return ["/"]
    dep_paths = get_path(finding, "spec", "dependency_file_paths", default=[])
    return list(dep_paths) if dep_paths else []


# --------------------------------------------------------------------------
# SARIF construction (mirrors sarif_findings.go)
# --------------------------------------------------------------------------

def create_result_for_linters(project, finding):
    base_uri = get_path(project, "spec", "git", "http_clone_url", default="")
    file_paths, line_numbers = get_secret_or_sast_locations(finding, base_uri)
    if not file_paths:
        return None

    result = {
        "ruleId": get_finding_id(finding),
        "message": {"text": get_finding_summary(finding)},
        "level": get_finding_level_for_sarif(get_path(finding, "spec", "level")),
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": fp},
                    "region": {"startLine": ln},
                }
            }
            for fp, ln in zip(file_paths, line_numbers)
        ],
    }

    meta_tags = get_path(finding, "meta", "tags", default=[])
    if meta_tags:
        result["properties"] = {"tags": list(meta_tags)}

    if is_sast_finding(finding):
        props = result.setdefault("properties", {})
        props["explanation"] = get_path(finding, "spec", "explanation", default="") or ""
        props["remediation"] = get_path(finding, "spec", "remediation", default="") or ""
        msgs = get_policy_custom_field(finding, "message")
        if msgs:
            result["message"] = {"text": msgs[0]}

    return result


def create_result_default(namespace, finding):
    locations_raw = get_finding_uri(finding)
    result = {
        "ruleId": get_finding_id(finding),
        "message": {"text": get_finding_summary(finding)},
        "level": get_finding_level_for_sarif(get_path(finding, "spec", "level")),
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": 1},
                }
            }
            for uri in locations_raw
        ],
        "properties": {"tags": [], "actionPoliciesTriggered": []},
    }

    props = result["properties"]
    props["findingUuid"] = get_path(finding, "uuid", default="")
    props["projectUuid"] = get_path(finding, "spec", "project_uuid", default="")
    props["findingUrl"] = get_finding_url(namespace, finding)
    props["actionPoliciesTriggered"] = list(get_path(finding, "spec", "actions", "policy_uuids", default=[]))

    vuln = get_path(finding, "spec", "finding_metadata", "vulnerability", default=None)
    if vuln:
        cvss = get_path(vuln, "spec", "cvss_v3_severity", default=None)
        if cvss and cvss.get("score"):
            props["cvssScore"] = cvss["score"]
            props["cvssVersion"] = "3"
        if cvss and cvss.get("vector"):
            props["cvssVector"] = cvss["vector"]
        epss = get_path(vuln, "spec", "epss_score", default=None)
        if epss:
            if epss.get("percentile_score") is not None:
                props["epssPercentileScore"] = epss["percentile_score"]
            if epss.get("probability_score") is not None:
                props["epssProbabilityScore"] = epss["probability_score"]

    props["tags"] = [get_tag_name(t) for t in get_path(finding, "spec", "finding_tags", default=[])]
    props["categories"] = [
        get_category_name(c) for c in get_path(finding, "spec", "finding_categories", default=[])
    ]

    return result


def create_result(namespace, project, finding):
    if is_secret_finding(finding) or is_sast_finding(finding):
        return create_result_for_linters(project, finding)
    return create_result_default(namespace, finding)


def create_rule(finding):
    rule = {
        "id": get_finding_id(finding),
        "name": get_path(finding, "meta", "description", default="") or "",
        "shortDescription": {"text": get_path(finding, "meta", "description", default="") or ""},
        "fullDescription": {"text": get_path(finding, "spec", "explanation", default="") or ""},
        "help": {"text": get_path(finding, "spec", "remediation", default="") or ""},
        "properties": {"tags": []},
    }

    tags = set()
    for t in get_path(finding, "spec", "finding_tags", default=[]):
        tags.add(get_tag_name(t))
    for c in get_path(finding, "spec", "finding_categories", default=[]):
        tags.add(get_category_name(c))

    rule["properties"]["securitySeverity"] = get_security_severity_from_level(
        get_path(finding, "spec", "level")
    )

    vuln = get_path(finding, "spec", "finding_metadata", "vulnerability", default=None)
    if vuln:
        cvss = get_path(vuln, "spec", "cvss_v3_severity", default=None)
        if cvss and cvss.get("score") is not None:
            rule["properties"]["securitySeverity"] = f"{cvss['score']:.1f}"
        aliases = get_path(vuln, "spec", "aliases", default=[])
        if aliases:
            rule["properties"]["aliases"] = list(aliases)

    cwes = get_policy_custom_field(finding, "cwes")
    tags.update(cwes)

    rule["properties"]["tags"] = sorted(tags)
    return rule


def findings_to_sarif(namespace, project, findings, version=TOOL_VERSION):
    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_SCHEMA_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "semanticVersion": version,
                        "rules": [],
                    }
                },
                "results": [],
            }
        ],
    }

    rules = {}
    results = []

    for finding in findings:
        if is_dismissed(finding):
            continue
        if not has_physical_location(finding):
            continue

        rule_key = get_finding_id(finding)
        if rule_key in rules:
            existing = rules[rule_key]
            tag_set = set(existing["properties"].get("tags", []))
            for t in get_path(finding, "spec", "finding_tags", default=[]):
                tag_set.add(get_tag_name(t))
            for c in get_path(finding, "spec", "finding_categories", default=[]):
                tag_set.add(get_category_name(c))
            existing["properties"]["tags"] = sorted(tag_set)
        else:
            rules[rule_key] = create_rule(finding)

        result = create_result(namespace, project, finding)
        if result is None:
            continue
        results.append(result)

    # Cross-merge tags seen on results back into their rule (mirrors insertRules).
    rule_id_to_tags = {}
    for result in results:
        rid = result["ruleId"]
        rule_id_to_tags.setdefault(rid, set()).update(result.get("properties", {}).get("tags", []))

    for rid, rule in rules.items():
        tags = set(rule["properties"].get("tags", []))
        tags.update(rule_id_to_tags.get(rid, set()))
        rule["properties"]["tags"] = sorted(tags)

    sarif["runs"][0]["tool"]["driver"]["rules"] = list(rules.values())
    sarif["runs"][0]["results"] = results
    return sarif


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--namespace", default=os.environ.get("ENDOR_NAMESPACE"), help="Endor namespace (or set ENDOR_NAMESPACE)")
    parser.add_argument("--project-uuid", required=True, help="UUID of the project to report on")
    parser.add_argument("--api", default=DEFAULT_API_BASE, help="Endor API base URL (or set ENDOR_API_BASE)")
    parser.add_argument("--out", default="findings.sarif.json", help="Output SARIF file path")
    parser.add_argument("--token", default=os.environ.get("ENDOR_TOKEN"), help="Endor API bearer token (or set ENDOR_TOKEN)")
    parser.add_argument(
        "--key", default=os.environ.get("ENDOR_API_CREDENTIALS_KEY"),
        help="Endor API key, used to obtain a token if --token/ENDOR_TOKEN is not set",
    )
    parser.add_argument(
        "--secret",
        default=os.environ.get("ENDOR_API_CREDENTIALS_SECRET"),
        help="Endor API secret, used to obtain a token if --token/ENDOR_TOKEN is not set",
    )
    args = parser.parse_args()

    if not args.namespace:
        parser.error("namespace required: pass --namespace or set ENDOR_NAMESPACE")
    if not args.token and not (args.key and args.secret):
        parser.error("auth required: pass --token (or set ENDOR_TOKEN), or --key/--secret (or ENDOR_API_CREDENTIALS_KEY/SECRET)")

    client = EndorClient(args.api, args.namespace, token=args.token, key=args.key, secret=args.secret)

    print(f"Fetching project {args.project_uuid}...", file=sys.stderr)
    project = client.get_project(args.project_uuid)

    print("Fetching findings...", file=sys.stderr)
    findings = client.list_findings(args.project_uuid)
    print(f"  {len(findings)} findings retrieved", file=sys.stderr)

    sarif = findings_to_sarif(args.namespace, project, findings)

    with open(args.out, "w") as f:
        json.dump(sarif, f, indent=2)

    result_count = len(sarif["runs"][0]["results"])
    print(f"Wrote {result_count} SARIF results to {args.out}", file=sys.stderr)


if __name__ == "__main__":
    main()

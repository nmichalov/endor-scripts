#!/usr/bin/env python3
"""
endor_downstream_vulns.py

Given:
  - a project UUID
  - a finding type name (e.g., "end_of_life_dependency")

Find all findings of that type in the project, then for each affected dependency:
  - traverse the dependency graph "downstream" (dependency -> its dependencies -> ...)
  - report vulnerabilities found in any of those downstream libraries

Auth:
  - ENDOR_TOKEN: Bearer token (API key session token)
  - ENDOR_NAMESPACE: namespace (tenant_meta.namespace)
Optional:
  - ENDOR_API_BASE: default https://api.endorlabs.com

Example:
  export ENDOR_TOKEN="..."
  export ENDOR_NAMESPACE="acme/prod"

  python3 endor_downstream_vulns.py \
    --project-uuid 62aa1cfadfa47d9ccb754d22 \
    --finding-name end_of_life_dependency \
    --out results.json \
    --csv results.csv
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
import time
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

import requests


DEFAULT_API_BASE = os.environ.get("ENDOR_API_BASE", "https://api.endorlabs.com")
DEFAULT_TIMEOUT_SECS = 30
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)


# Heuristic mapping from resource kind -> REST collection path.
# Findings path is explicitly documented; other paths generally follow the same kebab-case plural pattern.
RESOURCE_PATHS = {
    "Finding": "findings",
    "PackageVersion": "package-versions",
    "DependencyMetadata": "dependency-metadata",
    "Project": "projects",
}


@dataclass(frozen=True)
class VulnerabilityHit:
    package: str  # package URL / meta.name (e.g., "mvn://group:artifact@1.2.3")
    advisory: str  # CVE / GHSA / etc.
    finding_name: str  # meta.name of finding (e.g., dependency_with_high_severity_vulnerabilities)
    severity: Optional[str]  # if present in vuln metadata


class EndorClient:
    def __init__(self, token: str, namespace: str, api_base: str = DEFAULT_API_BASE) -> None:
        self.token = token
        self.namespace = namespace
        self.api_base = api_base.rstrip("/")
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/json",
                "Accept-Encoding": "gzip",
            }
        )

    def _url(self, resource_kind: str) -> str:
        coll = RESOURCE_PATHS.get(resource_kind)
        if not coll:
            raise ValueError(f"Unknown resource kind '{resource_kind}'. Update RESOURCE_PATHS.")
        return f"{self.api_base}/v1/namespaces/{self.namespace}/{coll}"

    def list_resource(
        self,
        resource_kind: str,
        *,
        filter_expr: Optional[str] = None,
        field_mask: Optional[str] = None,
        page_size: int = 200,
        max_pages: int = 10_000,
        sleep_on_rate_limit: float = 2.0,
    ) -> List[Dict[str, Any]]:
        """
        Generic list with pagination.

        Endor Labs list APIs support filter/mask/pagination; exact parameter names are part of the REST API contract.
        This function tries common patterns:
          - filter=...
          - fieldMask=... (or mask=...)
          - pageSize=...
          - pageToken=...
        """
        url = self._url(resource_kind)

        # We’ll try "filter" + "fieldMask" first (common for many google-style APIs),
        # and fall back to "mask" if fieldMask is rejected.
        params_base: Dict[str, Any] = {"pageSize": page_size}
        if filter_expr:
            params_base["filter"] = filter_expr
        if field_mask:
            params_base["fieldMask"] = field_mask

        all_objects: List[Dict[str, Any]] = []
        page_token: Optional[str] = None

        for _ in range(max_pages):
            params = dict(params_base)
            if page_token:
                params["pageToken"] = page_token

            resp = self._request_with_retries("GET", url, params=params, sleep_on_rate_limit=sleep_on_rate_limit)

            # If server rejects fieldMask param name, retry once with "mask".
            if resp.status_code == 400 and field_mask and "fieldMask" in params:
                params.pop("fieldMask", None)
                params["mask"] = field_mask
                resp = self._request_with_retries("GET", url, params=params, sleep_on_rate_limit=sleep_on_rate_limit)

            resp.raise_for_status()
            data = resp.json()

            # Typical list response: {"list": {"objects": [...], "response": {...}}} or {"objects": [...]}
            objects = None
            if isinstance(data, dict):
                if "list" in data and isinstance(data["list"], dict) and "objects" in data["list"]:
                    objects = data["list"]["objects"]
                    page_token = data["list"].get("response", {}).get("next_page_token") or data["list"].get("next_page_token")
                elif "objects" in data:
                    objects = data["objects"]
                    page_token = data.get("next_page_token")
                elif "list_response" in data and "objects" in data["list_response"]:
                    objects = data["list_response"]["objects"]
                    page_token = data["list_response"].get("next_page_token")
                else:
                    # best effort: find first list-valued field
                    for v in data.values():
                        if isinstance(v, list):
                            objects = v
                            break

            if not objects:
                break

            all_objects.extend(objects)

            if not page_token:
                break

        return all_objects

    def _request_with_retries(
        self,
        method: str,
        url: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        sleep_on_rate_limit: float = 2.0,
        max_attempts: int = 6,
    ) -> requests.Response:
        attempt = 0
        backoff = 1.0
        while True:
            attempt += 1
            try:
                resp = self.session.request(method, url, params=params, timeout=DEFAULT_TIMEOUT_SECS)
            except requests.RequestException as e:
                if attempt >= max_attempts:
                    raise
                time.sleep(backoff)
                backoff *= 2
                continue

            # Handle rate limit / transient errors
            if resp.status_code in (429, 500, 502, 503, 504):
                if attempt >= max_attempts:
                    return resp
                retry_after = resp.headers.get("Retry-After")
                if retry_after:
                    try:
                        time.sleep(float(retry_after))
                    except ValueError:
                        time.sleep(sleep_on_rate_limit)
                else:
                    time.sleep(backoff)
                    backoff = min(backoff * 2, 20.0)
                continue

            return resp


def extract_advisory_id(vuln_meta: Dict[str, Any]) -> Tuple[str, Optional[str]]:
    """
    Try to extract a CVE if present, else fall back to vuln 'meta.name' (often GHSA/OSV IDs).
    """
    # Common location: spec.finding_metadata.vulnerability.meta.name
    name = None
    severity = None

    if isinstance(vuln_meta, dict):
        meta = vuln_meta.get("meta")
        if isinstance(meta, dict):
            name = meta.get("name")
        severity = vuln_meta.get("spec", {}).get("severity") if isinstance(vuln_meta.get("spec"), dict) else None

    if isinstance(name, str):
        m = CVE_RE.search(name)
        if m:
            return (m.group(0).upper(), severity)
        return (name, severity)

    return ("UNKNOWN", severity)


def bfs_downstream(start: str, adjacency: Dict[str, Set[str]]) -> Set[str]:
    """
    Traverse importer -> dependency edges forward starting from `start`.
    Returns all reachable nodes excluding the start node.
    """
    seen: Set[str] = set()
    queue: List[str] = [start]
    while queue:
        cur = queue.pop(0)
        for nxt in adjacency.get(cur, set()):
            if nxt not in seen and nxt != start:
                seen.add(nxt)
                queue.append(nxt)
    return seen


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--project-uuid", required=True, help="Project UUID")
    ap.add_argument("--finding-name", required=True, help="Finding meta.name to seed traversal (e.g., end_of_life_dependency)")
    ap.add_argument("--namespace", default=os.environ.get("ENDOR_NAMESPACE"), help="Endor namespace (ENDOR_NAMESPACE)")
    ap.add_argument("--token", default=os.environ.get("ENDOR_TOKEN"), help="Endor API token (ENDOR_TOKEN)")
    ap.add_argument("--api-base", default=DEFAULT_API_BASE, help="API base URL (default: https://api.endorlabs.com)")
    ap.add_argument("--context-type", default="CONTEXT_TYPE_MAIN", help="Context type filter (default: CONTEXT_TYPE_MAIN)")
    ap.add_argument("--out", default=None, help="Write JSON results to a file (default: stdout)")
    ap.add_argument("--csv", default=None, help="Also write CSV results to a file")
    ap.add_argument("--max-seed-findings", type=int, default=10_000, help="Safety cap for seed findings")
    args = ap.parse_args()

    if not args.namespace:
        print("ERROR: namespace missing. Provide --namespace or set ENDOR_NAMESPACE.", file=sys.stderr)
        return 2
    if not args.token:
        print("ERROR: token missing. Provide --token or set ENDOR_TOKEN.", file=sys.stderr)
        return 2

    client = EndorClient(token=args.token, namespace=args.namespace, api_base=args.api_base)

    # 1) Fetch seed findings of the requested type for the project (default branch context).
    # Finding objects connect to project via spec.project_uuid. :contentReference[oaicite:2]{index=2}
    seed_filter = f"context.type=={args.context_type} and spec.project_uuid=={args.project_uuid} and meta.name=={args.finding_name}"
    seed_fields = "uuid,meta.name,meta.description,meta.parent_uuid,spec.target_uuid,spec.target_dependency_package_name"
    seed_findings = client.list_resource("Finding", filter_expr=seed_filter, field_mask=seed_fields, page_size=200)

    if len(seed_findings) > args.max_seed_findings:
        print(f"ERROR: seed findings ({len(seed_findings)}) exceeds --max-seed-findings cap.", file=sys.stderr)
        return 2

    # 2) Build a name<->uuid map for PackageVersions in the project context.
    # PackageVersion objects connect to the project via spec.project_uuid. :contentReference[oaicite:3]{index=3}
    pkg_filter = f"context.type=={args.context_type} and spec.project_uuid=={args.project_uuid}"
    pkg_fields = "uuid,meta.name"
    pkg_versions = client.list_resource("PackageVersion", filter_expr=pkg_filter, field_mask=pkg_fields, page_size=500)

    name_to_uuid: Dict[str, str] = {}
    uuid_to_name: Dict[str, str] = {}
    for pv in pkg_versions:
        puuid = pv.get("uuid")
        pname = (pv.get("meta") or {}).get("name")
        if isinstance(puuid, str) and isinstance(pname, str):
            name_to_uuid[pname] = puuid
            uuid_to_name[puuid] = pname

    # 3) Fetch dependency edges (DependencyMetadata) for the project and build adjacency importer_uuid -> dependency_uuid.
    # DependencyMetadata connects to Project via spec.importer_data.project_uuid and encodes importer/dependency relationship. :contentReference[oaicite:4]{index=4}
    dep_filter = f"context.type=={args.context_type} and spec.importer_data.project_uuid=={args.project_uuid}"
    dep_fields = "uuid,meta.name,meta.parent_uuid"
    dep_edges = client.list_resource("DependencyMetadata", filter_expr=dep_filter, field_mask=dep_fields, page_size=500)

    adjacency: Dict[str, Set[str]] = {}
    unresolved_edges = 0
    for dm in dep_edges:
        importer_uuid = (dm.get("meta") or {}).get("parent_uuid")
        dep_name = (dm.get("meta") or {}).get("name")  # dependency PackageVersion name (package-url-ish)
        if not (isinstance(importer_uuid, str) and isinstance(dep_name, str)):
            continue
        dep_uuid = name_to_uuid.get(dep_name)
        if not dep_uuid:
            unresolved_edges += 1
            continue
        adjacency.setdefault(importer_uuid, set()).add(dep_uuid)

    # 4) Determine seed *dependency* nodes from findings.
    # Findings store the DependencyMetadata UUID for the dependency in spec.target_uuid. :contentReference[oaicite:5]{index=5}
    # We use spec.target_dependency_package_name when available to locate the PackageVersion node directly;
    # otherwise we could fetch DependencyMetadata by uuid, but we keep this script list-only for simplicity.
    seed_dep_nodes: Set[str] = set()
    seed_dep_names: Set[str] = set()

    for f in seed_findings:
        dep_pkg_name = (f.get("spec") or {}).get("target_dependency_package_name")
        if isinstance(dep_pkg_name, str):
            seed_dep_names.add(dep_pkg_name)
            dep_uuid = name_to_uuid.get(dep_pkg_name)
            if dep_uuid:
                seed_dep_nodes.add(dep_uuid)

    # If none mapped, it usually means the dependency package versions aren’t present in the project context
    # (or meta.name formats differ). We still continue, but results will be empty.
    if not seed_dep_nodes:
        print(
            "WARNING: No seed dependency nodes were resolved from findings. "
            "Check that findings include spec.target_dependency_package_name and it matches PackageVersion meta.name.",
            file=sys.stderr,
        )

    # 5) Traverse downstream from each seed dependency node.
    downstream_nodes: Set[str] = set()
    for dep_uuid in seed_dep_nodes:
        downstream_nodes |= bfs_downstream(dep_uuid, adjacency)

    downstream_names: Set[str] = {uuid_to_name[u] for u in downstream_nodes if u in uuid_to_name}

    # 6) Pull vulnerability findings for the project and filter to those whose target dependency is in downstream set.
    # Finding categories/tags exist to filter, but we keep it broadly compatible by doing client-side filtering by target_dependency_package_name.
    vuln_filter = f"context.type=={args.context_type} and spec.project_uuid=={args.project_uuid}"
    vuln_fields = "uuid,meta.name,meta.description,spec.target_dependency_package_name,spec.finding_metadata"
    all_findings = client.list_resource("Finding", filter_expr=vuln_filter, field_mask=vuln_fields, page_size=500)

    hits: Set[VulnerabilityHit] = set()

    for f in all_findings:
        target = (f.get("spec") or {}).get("target_dependency_package_name")
        if not (isinstance(target, str) and target in downstream_names):
            continue

        # Heuristic: only keep “vulnerability-like” findings by presence of vulnerability metadata.
        fm = (f.get("spec") or {}).get("finding_metadata") or {}
        vuln_meta = fm.get("vulnerability")
        if not isinstance(vuln_meta, dict):
            continue

        advisory, severity = extract_advisory_id(vuln_meta)
        finding_type = (f.get("meta") or {}).get("name") or "UNKNOWN"
        hits.add(
            VulnerabilityHit(
                package=target,
                advisory=advisory,
                finding_name=str(finding_type),
                severity=severity if isinstance(severity, str) else None,
            )
        )

    # 7) Emit results
    results = sorted(
        (
            {
                "package": h.package,
                "advisory": h.advisory,
                "finding_name": h.finding_name,
                "severity": h.severity,
            }
            for h in hits
        ),
        key=lambda x: (x["package"], x["advisory"], x["finding_name"]),
    )

    payload = {
        "project_uuid": args.project_uuid,
        "seed_finding_name": args.finding_name,
        "seed_findings_count": len(seed_findings),
        "seed_dependency_count": len(seed_dep_nodes),
        "downstream_dependency_count": len(downstream_nodes),
        "unresolved_dependency_edges_skipped": unresolved_edges,
        "results": results,
    }

    out_json = json.dumps(payload, indent=2, sort_keys=False)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(out_json + "\n")
    else:
        print(out_json)

    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["package", "advisory", "finding_name", "severity"])
            w.writeheader()
            for row in results:
                w.writerow(row)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

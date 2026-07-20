# Scripts Documentation

This directory contains utility scripts for GitHub and Azure DevOps organization analysis, Endor Labs API reporting, and dependency version comparison tools.

---

## get_contributors.py

A command-line tool that scans GitHub organization repositories and generates a CSV report of all unique contributors who have committed within the last 90 days.

### Features

- Scans all repositories across specified GitHub organizations
- Identifies unique contributors based on GitHub username
- Tracks the most recent commit date and repository for each contributor
- Handles GitHub API pagination automatically
- Includes rate limit protection with informative error messages
- Supports optional delay between API calls to avoid throttling

### Requirements

```bash
pip install requests
```

### Usage

```bash
./get_contributors.py [OPTIONS]
```

### Options

| Option | Description | Default |
|--------|-------------|---------|
| `--token TOKEN` | GitHub personal access token. Can also be set via `GITHUB_TOKEN` environment variable. | *Required* |
| `--output FILE` | Output CSV filename | `github_contributors_last_90_days.csv` |
| `--org ORG` | Organization to scan. Can be specified multiple times for multiple orgs. | All accessible orgs |
| `--sleep SECONDS` | Delay between API calls (useful to avoid rate limiting) | `0.0` |

### Examples

**Scan all accessible organizations:**
```bash
export GITHUB_TOKEN="ghp_xxxxxxxxxxxx"
./get_contributors.py
```

**Scan specific organizations:**
```bash
./get_contributors.py --token ghp_xxxxxxxxxxxx --org myorg1 --org myorg2
```

**Custom output file with rate limit protection:**
```bash
./get_contributors.py --token ghp_xxxxxxxxxxxx --org myorg --output contributors.csv --sleep 0.5
```

### Output Format

The script generates a CSV file with the following columns:

| Column | Description |
|--------|-------------|
| `github_username` | The GitHub login of the contributor |
| `organizations_committed_in` | Semicolon-separated list of organizations where the user committed |
| `date_of_last_commit` | ISO 8601 timestamp of the user's most recent commit |
| `repo_of_last_commit` | The `org/repo` where the most recent commit was made |

### Example Output

```csv
github_username,organizations_committed_in,date_of_last_commit,repo_of_last_commit
jdoe,myorg;otherorg,2024-11-15T14:30:00Z,myorg/frontend
asmith,myorg,2024-11-20T09:15:22Z,myorg/backend
```

### Notes

- The token must have `read:org` and `repo` scopes to access organization repositories
- Empty or unavailable repositories (HTTP 409) are automatically skipped
- If rate limited, the script exits with information about when the limit resets

---

## get_contributors_azure.py

A command-line tool that scans Azure DevOps organization projects and generates a CSV report of all unique contributors who have committed within the last 90 days.

### Features

- Scans all projects and repositories across specified Azure DevOps organizations
- Identifies unique contributors based on email address (or name if email unavailable)
- Tracks the most recent commit date and repository for each contributor
- Handles Azure DevOps API pagination automatically
- Includes throttle protection with informative error messages
- Supports optional delay between API calls to avoid throttling

### Requirements

```bash
pip install requests
```

### Usage

```bash
./get_contributors_azure.py [OPTIONS]
```

### Options

| Option | Description | Default |
|--------|-------------|---------|
| `--pat PAT` | Azure DevOps Personal Access Token. Can also be set via `AZURE_DEVOPS_PAT` environment variable. | *Required (via flag or env var)* |
| `--output FILE` | Output CSV filename | `azure_devops_contributors_last_90_days.csv` |
| `--org ORG` | Azure DevOps organization name (e.g., 'myorg' for dev.azure.com/myorg). Can be specified multiple times for multiple orgs. | *Required* |
| `--sleep SECONDS` | Delay between API calls (useful to avoid rate limiting) | `0.0` |

### Examples

**Scan a single organization:**
```bash
export AZURE_DEVOPS_PAT="your_pat_token_here"
./get_contributors_azure.py --org myorg
```

**Scan multiple organizations:**
```bash
./get_contributors_azure.py --pat your_pat_token_here --org myorg1 --org myorg2
```

**Custom output file with throttle protection:**
```bash
./get_contributors_azure.py --pat your_pat_token_here --org myorg --output contributors.csv --sleep 0.5
```

### Output Format

The script generates a CSV file with the following columns:

| Column | Description |
|--------|-------------|
| `identity` | The contributor's email address (or name if email is unavailable) |
| `projects_committed_in` | Semicolon-separated list of projects (org/project format) where the user committed |
| `date_of_last_commit` | ISO 8601 timestamp of the user's most recent commit |
| `repo_of_last_commit` | The full path `org/project/repo` where the most recent commit was made |

### Example Output

```csv
identity,projects_committed_in,date_of_last_commit,repo_of_last_commit
jdoe@example.com,myorg/ProjectA;myorg/ProjectB,2024-11-15T14:30:00Z,myorg/ProjectA/frontend
asmith@company.com,myorg/ProjectA,2024-11-20T09:15:22Z,myorg/ProjectA/backend
```

### Notes

- The PAT must have appropriate permissions to read projects and Git repositories
- The script uses Azure DevOps REST API versions 7.1-preview.4 (Projects) and 7.1-preview.1 (Git)
- If throttled (HTTP 429), the script exits with retry information
- Contributors are identified by email when available, falling back to commit author name

---

## endor_findings_to_sarif.py

A command-line tool that generates a SARIF 2.1.0 report from all *current* findings for an Endor Labs project, queried directly through the Endor REST API. Unlike `endorctl scan --sarif-file`, this is not tied to a specific scan run — it reflects whatever findings exist for the project right now.

### Features

- Fetches all findings for a project (vulnerabilities, SAST, secrets, containers, etc.) via the Endor Labs API
- Mirrors the field mapping used by Endor's internal Go SARIF builder, so output is structurally consistent with `endorctl`-generated SARIF
- Resolves source-code locations from secret/SAST findings across GitHub, GitLab, Bitbucket (Cloud and Data Center), and Azure DevOps blob URLs
- Skips dismissed findings and findings without a resolvable physical location
- Maps finding severity to SARIF `level`, and vulnerability CVSS score to SARIF `security-severity`
- Supports authenticating with a pre-fetched bearer token, or exchanging an API key/secret pair for one
- One documented simplification: CVSS scoring uses the vulnerability's own `cvss_v3_severity` rather than the tenant's configured CVSS-priority policy, since that requires internal policy-evaluation logic not exposed over the public API

### Requirements

```bash
pip install requests
```

### Usage

```bash
python3 endor_findings_to_sarif.py --project-uuid <UUID> [OPTIONS]
```

### Options

| Option | Description | Default |
|--------|-------------|---------|
| `--project-uuid UUID` | UUID of the project to report on | *Required* |
| `--namespace NAMESPACE` | Endor namespace. Can also be set via `ENDOR_NAMESPACE` environment variable. | *Required* |
| `--token TOKEN` | Endor API bearer token. Can also be set via `ENDOR_TOKEN` environment variable. | *Required if `--key`/`--secret` not set* |
| `--key KEY` | Endor API key, used to obtain a token if no token is provided. Can also be set via `ENDOR_API_CREDENTIALS_KEY`. | — |
| `--secret SECRET` | Endor API secret, used to obtain a token if no token is provided. Can also be set via `ENDOR_API_CREDENTIALS_SECRET`. | — |
| `--api URL` | Endor API base URL. Can also be set via `ENDOR_API_BASE`. | `https://api.endorlabs.com` |
| `--out FILE` | Output SARIF file path | `findings.sarif.json` |

### Examples

**Using a bearer token:**
```bash
export ENDOR_TOKEN="..."
export ENDOR_NAMESPACE="acme/prod"
python3 endor_findings_to_sarif.py --project-uuid 3f9e2b1a-... --out findings.sarif.json
```

**Using an API key/secret pair:**
```bash
export ENDOR_NAMESPACE="acme/prod"
export ENDOR_API_CREDENTIALS_KEY="key_..."
export ENDOR_API_CREDENTIALS_SECRET="secret_..."
python3 endor_findings_to_sarif.py --project-uuid 3f9e2b1a-...
```

### Output Format

A standard SARIF 2.1.0 document (`$schema`, `version`, `runs[0].tool.driver.rules`, `runs[0].results`). Each result's `properties` include Endor-specific metadata such as `findingUuid`, `projectUuid`, `findingUrl`, `cvssScore`/`cvssVector`, EPSS scores, `tags`, and `categories`, so the SARIF can be uploaded to code-scanning tools while retaining a link back to the Endor Labs finding.

### Notes

- Requires network access to the Endor Labs API and the target project's UUID (available in the Endor Labs UI or via `endorctl`)
- Dismissed findings (via policy exception or manual dismissal) are excluded from the report
- Container findings currently fall back to a synthetic `/` location, since resolving container layer paths requires the full resolved-dependency graph

---

## endor_downstream_vulns.py

A command-line tool that starts from findings of a given type (e.g. `end_of_life_dependency`) in an Endor Labs project, walks the dependency graph downstream from each affected package, and reports any vulnerabilities found in those downstream dependencies.

### Features

- Seeds a traversal from all findings matching a given `meta.name` (finding type) in a project
- Builds the project's dependency graph from `DependencyMetadata` and `PackageVersion` resources
- Performs a breadth-first traversal to find every dependency reachable downstream of each seeded package
- Cross-references vulnerability findings against the downstream dependency set
- Extracts CVE identifiers where available, falling back to the finding's advisory name (e.g. GHSA/OSV IDs)
- Handles pagination, rate limiting (HTTP 429), and transient server errors (500/502/503/504) with exponential backoff
- Outputs results as JSON (stdout or file) and optionally as CSV

### Requirements

```bash
pip install requests
```

### Usage

```bash
python3 endor_downstream_vulns.py --project-uuid <UUID> --finding-name <FINDING_TYPE> [OPTIONS]
```

### Options

| Option | Description | Default |
|--------|-------------|---------|
| `--project-uuid UUID` | Project UUID to analyze | *Required* |
| `--finding-name NAME` | Finding `meta.name` to seed the traversal (e.g. `end_of_life_dependency`) | *Required* |
| `--namespace NAMESPACE` | Endor namespace. Can also be set via `ENDOR_NAMESPACE` environment variable. | *Required* |
| `--token TOKEN` | Endor API bearer token. Can also be set via `ENDOR_TOKEN` environment variable. | *Required* |
| `--api-base URL` | API base URL. Can also be set via `ENDOR_API_BASE`. | `https://api.endorlabs.com` |
| `--context-type TYPE` | Context type filter | `CONTEXT_TYPE_MAIN` |
| `--out FILE` | Write JSON results to a file | stdout |
| `--csv FILE` | Also write CSV results to a file | — |
| `--max-seed-findings N` | Safety cap on the number of seed findings processed | `10000` |

### Examples

**Find vulnerabilities downstream of end-of-life dependencies:**
```bash
export ENDOR_TOKEN="..."
export ENDOR_NAMESPACE="acme/prod"

python3 endor_downstream_vulns.py \
    --project-uuid 62aa1cfadfa47d9ccb754d22 \
    --finding-name end_of_life_dependency \
    --out results.json \
    --csv results.csv
```

### Output Format

JSON output includes traversal metadata (`seed_findings_count`, `seed_dependency_count`, `downstream_dependency_count`, `unresolved_dependency_edges_skipped`) plus a `results` array. CSV output (when `--csv` is passed) contains one row per hit:

| Column | Description |
|--------|-------------|
| `package` | The downstream dependency's package name |
| `advisory` | CVE ID if found, otherwise the finding's advisory/vulnerability name |
| `finding_name` | The `meta.name` of the vulnerability finding |
| `severity` | Severity from the vulnerability metadata, if present |

### Notes

- The token must have API access to the namespace and project being queried
- If no seed dependency nodes resolve (findings' `target_dependency_package_name` doesn't match any `PackageVersion.meta.name` in the project), the script warns and returns empty results
- REST resource paths are inferred from resource kind (`RESOURCE_PATHS`); if Endor introduces a new resource kind this script needs, add it there

---

## version_comparison.py

A utility script that compares dependency versions between a parent and child JSON file, identifying any version mismatches where the child's dependency version falls outside the range specified by the parent.

### Features

- Loads dependencies from Endor Labs scan output JSON files
- Supports exact version matching and version specifiers (`<`, `>`, `>=`, `<=`, `*`)
- Reports detailed mismatch information including group, artifact, and both versions

### Requirements

```bash
pip install packaging
```

### Usage

```bash
python version_comparison.py
```

> **Note:** This script currently uses hardcoded file paths. Modify the `parent_json` and `child_json` variables in the `__main__` block to point to your JSON files.

### Input File Format

The script expects JSON files with the following structure (Endor Labs scan output format):

```json
{
  "spec": {
    "unresolved_dependencies": [
      {
        "group": "org.example",
        "artifact": "my-library",
        "version": "1.2.3"
      },
      {
        "group": "com.company",
        "artifact": "another-lib", 
        "version": ">=2.0.0,<3.0.0"
      }
    ]
  }
}
```

### Version Matching Logic

| Parent Version | Child Version | Match? | Explanation |
|----------------|---------------|--------|-------------|
| `1.2.3` | `1.2.3` | ✅ | Exact match |
| `1.2.3` | `1.2.4` | ❌ | Different version |
| `>=1.0.0` | `1.5.0` | ✅ | Within range |
| `>=1.0.0,<2.0.0` | `2.0.0` | ❌ | Outside range |
| `*` | `any` | ✅ | Wildcard matches all |

### Example Output

**When mismatches are found:**
```
Found mismatches:
org.example:my-library - Parent: >=2.0.0 / Child: 1.5.0
com.company:util - Parent: 3.0.0 / Child: 3.1.0
```

**When all versions match:**
```
All dependency versions in the child are within allowed ranges.
```

### Customization

To use this script with different files, modify the following lines in `version_comparison.py`:

```python
if __name__ == "__main__":
    parent_json = "path/to/your/parent.json"
    child_json = "path/to/your/child.json"
```

Or convert to a CLI tool by adding argument parsing:

```python
import argparse

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Compare dependency versions")
    parser.add_argument("parent", help="Path to parent JSON file")
    parser.add_argument("child", help="Path to child JSON file")
    args = parser.parse_args()
    
    mismatches = compare_dependency_versions(args.parent, args.child)
    # ... rest of the logic
```

---

## Troubleshooting

### get_contributors.py

| Issue | Solution |
|-------|----------|
| "Error: Token required" | Set `GITHUB_TOKEN` env var or use `--token` flag |
| Rate limit errors | Use `--sleep 0.5` or higher to slow down requests |
| 404 errors | Verify your token has access to the specified organizations |
| Missing contributors | Ensure commits have associated GitHub accounts (not just git emails) |

### get_contributors_azure.py

| Issue | Solution |
|-------|----------|
| "Error: Azure DevOps PAT not provided" | Set `AZURE_DEVOPS_PAT` env var or use `--pat` flag |
| HTTP 429 throttling errors | Use `--sleep 0.5` or higher to slow down requests |
| Authentication errors | Verify your PAT has Code (Read) and Project and Team (Read) permissions |
| Missing contributors | Some commits may not have email addresses; script falls back to author name |
| "Error: argument --org is required" | The `--org` flag is mandatory; specify at least one organization |

### version_comparison.py

| Issue | Solution |
|-------|----------|
| "Error parsing versions" | Check that version strings are valid semver or specifiers |
| Empty results | Verify JSON files have `spec.unresolved_dependencies` structure |
| KeyError | Ensure dependencies have `group`, `artifact`, and `version` fields |

### endor_findings_to_sarif.py

| Issue | Solution |
|-------|----------|
| "namespace required" | Set `ENDOR_NAMESPACE` env var or use `--namespace` flag |
| "auth required" | Set `ENDOR_TOKEN`, or both `ENDOR_API_CREDENTIALS_KEY` and `ENDOR_API_CREDENTIALS_SECRET` |
| "authentication failed" | Verify the API key/secret pair is valid and not expired |
| SARIF has 0 results | Findings may all be dismissed or lack a resolvable physical location; check the project has active findings |
| Missing source locations | Location parsing only supports GitHub, GitLab, Bitbucket, and Azure DevOps blob URL formats matching the project's `http_clone_url` |

### endor_downstream_vulns.py

| Issue | Solution |
|-------|----------|
| "namespace missing" / "token missing" | Set `ENDOR_NAMESPACE`/`ENDOR_TOKEN` env vars or use `--namespace`/`--token` flags |
| "No seed dependency nodes were resolved" warning | The seed findings' `target_dependency_package_name` didn't match any `PackageVersion.meta.name` in the project; results will be empty |
| Empty `results` with nonzero `downstream_dependency_count` | No vulnerability findings currently target any downstream dependency |
| High `unresolved_dependency_edges_skipped` | Some `DependencyMetadata` entries reference dependency names not present in the project's `PackageVersion` list |
| `ValueError: Unknown resource kind` | Add the missing resource kind to `RESOURCE_PATHS` in the script |


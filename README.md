# Octopus PII Scanning

A script to scan an Octopus space for PII.

`scan_octopus.py` walks the resources in an Octopus Deploy space and passes each value to a
callback function, where the PII detection logic is implemented. It scans:

* **Library variable sets** - every variable in every library variable set.
* **Projects** - every project variable. For Config-as-Code projects, the variables stored in
  git on the project's default branch are scanned too.
* **Tenants** - every tenant project variable (the values tenants supply for project templates).
* **Deployments** - the raw task log of every deployment.

The script only reads from Octopus. It never modifies anything.

## Requirements

* Python 3
* The packages in `requirements.txt`

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
python scan_octopus.py --space "Default"
python scan_octopus.py --space Spaces-1 --server https://example.octopus.app --api-key API-XXXX
```

| Argument    | Description                                     | Default                          |
|-------------|-------------------------------------------------|----------------------------------|
| `--space`   | The name or ID of the space to scan (required). |                                  |
| `--server`  | The Octopus server URL.                         | `OCTOPUS_CLI_SERVER` env var     |
| `--api-key` | The Octopus API key.                            | `OCTOPUS_API_KEY` env var        |

The API key needs read access to variables, projects, tenants, deployments and task logs in the space.

## Implementing the scan

The `scan_value(source_id, value)` function is a placeholder that prints each value. Rewrite it
to implement the actual PII scanning logic.

| Resource          | `source_id`                         | `value`                  |
|-------------------|-------------------------------------|--------------------------|
| Library variable  | `<LibraryVariableSetId>/<VariableId>`, e.g. `LibraryVariableSets-1/1a2b3c...` | The variable value |
| Project variable  | `<ProjectId>/<VariableId>`, e.g. `Projects-1/1a2b3c...` | The variable value |
| Tenant project variable | `<TenantId>/<VariableId>`, e.g. `Tenants-1/TenantVariables-1` | The variable value |
| Deployment log    | `<DeploymentId>`, e.g. `Deployments-123` | The full deployment log text |

Notes:

* Variables with an empty string value are skipped.
* Octopus never returns the values of sensitive variables through the API, so sensitive
  variables are passed to the callback with a value of `None`.

## Error handling

Warnings are written to stderr, so they don't mix with the callback output on stdout.

| Response                | Behaviour                                                                 |
|-------------------------|---------------------------------------------------------------------------|
| 400 Bad Request         | Print a warning with the server's error message, skip the resource, and continue. |
| 401 Unauthorized        | Print an error explaining the API key was rejected, and exit with code 1. |
| 404 Not Found           | Print a warning, skip the resource, and continue.                         |
| 429 Too Many Requests   | Retry up to 5 times, honouring the `Retry-After` header, otherwise backing off exponentially (1s, 2s, 4s, ...), capped at 60s per wait. If still rate limited, it is treated like any other error (see below). |
| 500 Internal Server Error | Print a warning with the server's error message, skip the resource, and continue. |
| Other errors            | The script stops with an error, except when reading a deployment log or a project's git variables, where a warning is printed and the resource is skipped. |

The retry behaviour can be tuned with the `MAX_RETRIES` and `MAX_BACKOFF_SECONDS` constants at
the top of the script.

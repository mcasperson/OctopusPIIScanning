#!/usr/bin/env python3
"""
Scan an Octopus Deploy space for PII.

Walks the following resources in a space and passes each value to a callback:
  * Library variable sets (every variable in every set)
  * Projects (every project variable)
  * Tenants (every tenant project variable)
  * Deployments (the raw task log of every deployment)

Usage:
  python scan_octopus.py --space "Default"
  python scan_octopus.py --space Spaces-1 --server https://example.octopus.app --api-key API-XXXX

The server URL and API key default to the OCTOPUS_CLI_SERVER and OCTOPUS_API_KEY
environment variables when not supplied on the command line.

Note: Octopus never returns the values of sensitive variables through the API,
so sensitive variables are passed to the callback with a value of None.
"""

import argparse
import os
import sys
import time
from email.utils import parsedate_to_datetime

import requests

PAGE_SIZE = 100
REQUEST_TIMEOUT = 60
MAX_RETRIES = 5
MAX_BACKOFF_SECONDS = 60


def scan_value(source_id, value):
    """
    PLACEHOLDER: rewrite this function to implement the actual PII scanning logic.

    :param source_id: The ID of the Octopus resource the value came from.
                      For variables this is "<OwnerId>/<VariableId>",
                      e.g. "LibraryVariableSets-1/1a2b3c...". For tenant project variables
                      the owner is the tenant, e.g. "Tenants-1/TenantVariables-1".
                      For deployment logs this is the Deployment ID, e.g. "Deployments-123".
    :param value:     The value of the resource (a variable value or the deployment log text).
    """
    print(f"{source_id}: {value}")


class OctopusAuthError(Exception):
    """Raised when the Octopus server rejects the API key (401)."""


class OctopusClient:
    def __init__(self, server, api_key):
        self.server = server.rstrip("/")
        self.session = requests.Session()
        self.session.headers.update({"X-Octopus-ApiKey": api_key, "Accept": "application/json"})

    def _get(self, path, params=None):
        """
        GET a path from the Octopus API.

        Returns None (after printing a warning) if the request was rejected as invalid (400),
        the resource was not found (404), or the server failed to process it (500).
        Retries with a backoff when rate limited (429).
        Raises OctopusAuthError if the API key is rejected (401).
        """
        url = f"{self.server}{path}"
        for attempt in range(MAX_RETRIES + 1):
            response = self.session.get(url, params=params, timeout=REQUEST_TIMEOUT)

            if response.status_code == 401:
                raise OctopusAuthError(
                    f"The Octopus server at {self.server} rejected the API key (401 Unauthorized). "
                    "Check that the API key is correct and has not expired or been revoked.")

            if response.status_code == 400:
                print(f"WARNING: Bad request (400): {url}: {_error_message(response)}", file=sys.stderr)
                return None

            if response.status_code == 500:
                print(f"WARNING: Server error (500): {url}: {_error_message(response)}", file=sys.stderr)
                return None

            if response.status_code == 404:
                print(f"WARNING: Not found (404): {url}", file=sys.stderr)
                return None

            if response.status_code == 429 and attempt < MAX_RETRIES:
                delay = _retry_delay(response, attempt)
                print(f"WARNING: Rate limited (429), retrying in {delay:.0f}s "
                      f"(attempt {attempt + 1} of {MAX_RETRIES}): {url}", file=sys.stderr)
                time.sleep(delay)
                continue

            response.raise_for_status()
            return response

    def get_json(self, path, params=None):
        response = self._get(path, params)
        return response.json() if response is not None else None

    def get_text(self, path, params=None):
        response = self._get(path, params)
        return response.text if response is not None else None

    def get_paged(self, path, params=None):
        """Yield every item from a paged Octopus collection endpoint."""
        skip = 0
        while True:
            page_params = dict(params or {}, skip=skip, take=PAGE_SIZE)
            page = self.get_json(path, page_params)
            if page is None:
                break
            items = page.get("Items", [])
            yield from items
            skip += len(items)
            if not items or skip >= page.get("TotalResults", 0):
                break

    def resolve_space_id(self, space):
        """Accept either a space name or a space ID and return the space ID."""
        for s in self.get_json("/api/spaces/all") or []:
            if s["Id"] == space or s["Name"].lower() == space.lower():
                return s["Id"]
        raise ValueError(f"Space '{space}' was not found")


def _error_message(response):
    """Extract the error details from an Octopus error response, falling back to the raw body."""
    try:
        body = response.json()
        message = body.get("ErrorMessage") or ""
        errors = body.get("Errors") or []
        return " ".join([message] + [e for e in errors if e != message]).strip() or response.text
    except (ValueError, AttributeError):
        return response.text.strip()


def _retry_delay(response, attempt):
    """Seconds to wait before retrying a 429, honouring the Retry-After header if present."""
    retry_after = response.headers.get("Retry-After")
    if retry_after:
        try:
            delay = float(retry_after)
        except ValueError:
            try:
                delay = parsedate_to_datetime(retry_after).timestamp() - time.time()
            except (TypeError, ValueError):
                delay = None
        if delay is not None:
            return min(max(delay, 0), MAX_BACKOFF_SECONDS)
    # Exponential backoff: 1s, 2s, 4s, 8s, ...
    return min(2 ** attempt, MAX_BACKOFF_SECONDS)


def scan_variables(owner_id, variables, callback):
    for variable in variables:
        value = variable.get("Value")
        # Variables with an empty string value have nothing to scan.
        if value == "":
            continue
        callback(f"{owner_id}/{variable['Id']}", value)


def scan_variable_set(client, space_id, owner_id, variable_set_id, callback):
    variable_set = client.get_json(f"/api/{space_id}/variables/{variable_set_id}")
    if variable_set is None:
        return
    scan_variables(owner_id, variable_set.get("Variables", []), callback)


def scan_library_variable_sets(client, space_id, callback):
    for lvs in client.get_paged(f"/api/{space_id}/libraryvariablesets"):
        scan_variable_set(client, space_id, lvs["Id"], lvs["VariableSetId"], callback)


def scan_projects(client, space_id, callback):
    for project in client.get_paged(f"/api/{space_id}/projects"):
        # Database-backed variables. For Config-as-Code projects with variables stored in
        # git, this endpoint only returns the sensitive variables.
        scan_variable_set(client, space_id, project["Id"], project["VariableSetId"], callback)

        # Config-as-Code projects may store non-sensitive variables in git.
        persistence = project.get("PersistenceSettings") or {}
        if persistence.get("Type") == "VersionControlled":
            branch = persistence.get("DefaultBranch")
            git_ref = requests.utils.quote(f"refs/heads/{branch}", safe="")
            try:
                variable_set = client.get_json(f"/api/{space_id}/projects/{project['Id']}/{git_ref}/variables")
            except requests.HTTPError as e:
                print(f"WARNING: Could not read git variables for {project['Id']}: {e}", file=sys.stderr)
                continue
            if variable_set is None:
                continue
            scan_variables(project["Id"], variable_set.get("Variables", []), callback)


def scan_tenant_project_variables(client, space_id, callback):
    for tenant in client.get_paged(f"/api/{space_id}/tenants"):
        tenant_variables = client.get_json(f"/api/{space_id}/tenants/{tenant['Id']}/projectvariables")
        if tenant_variables is None:
            continue
        variables = []
        for variable in tenant_variables.get("Variables") or []:
            value = variable.get("Value")
            # Sensitive tenant variable values are returned as an object that never contains
            # the actual value, so treat them the same as other sensitive variables.
            if isinstance(value, dict):
                value = None
            variables.append(dict(variable, Value=value))
        scan_variables(tenant["Id"], variables, callback)


def scan_deployments(client, space_id, callback):
    for deployment in client.get_paged(f"/api/{space_id}/deployments"):
        try:
            log = client.get_text(f"/api/{space_id}/tasks/{deployment['TaskId']}/raw")
        except requests.HTTPError as e:
            print(f"WARNING: Could not read log for {deployment['Id']}: {e}", file=sys.stderr)
            continue
        if log is None:
            continue
        callback(deployment["Id"], log)


def main():
    parser = argparse.ArgumentParser(description="Scan an Octopus Deploy space for PII.")
    parser.add_argument("--space", required=True, help="The name or ID of the Octopus space to scan")
    parser.add_argument("--server", default=os.environ.get("OCTOPUS_CLI_SERVER"),
                        help="The Octopus server URL (defaults to OCTOPUS_CLI_SERVER)")
    parser.add_argument("--api-key", default=os.environ.get("OCTOPUS_API_KEY"),
                        help="The Octopus API key (defaults to OCTOPUS_API_KEY)")
    args = parser.parse_args()

    if not args.server:
        parser.error("An Octopus server URL must be supplied with --server or OCTOPUS_CLI_SERVER")
    if not args.api_key:
        parser.error("An Octopus API key must be supplied with --api-key or OCTOPUS_API_KEY")

    client = OctopusClient(args.server, args.api_key)
    try:
        space_id = client.resolve_space_id(args.space)

        scan_library_variable_sets(client, space_id, scan_value)
        scan_projects(client, space_id, scan_value)
        scan_tenant_project_variables(client, space_id, scan_value)
        scan_deployments(client, space_id, scan_value)
    except OctopusAuthError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()

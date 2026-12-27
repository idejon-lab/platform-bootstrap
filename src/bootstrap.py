#!/usr/bin/env python3
# BLAST RADIUS: subscription
# Scope: Explicit subscription, the bootstrap, management and environment resource groups, owned storage/vault/UAMIs
# and scoped RBAC only; it also writes four custom role definitions (the peering role, the two
# session-endpoint roles and the session Foundry role). No tenant writes.
# TICKET: A real administrator change reference is mandatory in each saved request and execution.
"""Reviewable Azure administrator bootstrap. Default mode performs GETs only.

Never invoked by an assistant for mutation. Copy reviewed source to the approved
administrator scripts directory before using execute in an administrator terminal.
"""
from __future__ import annotations

import argparse
import copy
import datetime as dt
import fnmatch
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import uuid

ARM = "https://management.azure.com"
SCHEMA_VERSION = 1
ROLES = {
    "reader": "acdd72a7-3385-48ef-bd42-f606fba81ae7",
    "contributor": "b24988ac-6180-42a0-ab88-20f7382dd24c",
    "blob_contributor": "ba92f5b4-2d11-453d-a403-e96b0029c9fe",
    "blob_reader": "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1",
    "identity_operator": "f1a07417-d97a-45cb-824c-7a7467783830",
    "secret_user": "4633458b-17de-408a-b874-0445c86b69e6",
    # Built-in "Foundry User": data-plane use of a Foundry resource and its projects. Developers only.
    "foundry_user": "53ca6127-db72-4b80-b1b0-d745d6d5456d",
}
VERSIONS = {"rg": "2022-09-01", "storage": "2023-05-01", "identity": "2023-01-31",
            "vault": "2023-07-01", "rbac": "2022-04-01", "network": "2023-05-01", "private_dns": "2020-06-01"}
IDENTITIES = ("foundation_plan", "foundation_apply", "approval_writer", "private_executor", "enrollment")
ENVIRONMENTS = ("dev01",)
# Created by the foundation pipeline, never by bootstrap. Its absence refuses planning.
MANAGEMENT_VNET = "vnet-idejon-lab-management"
PEER_ACTION = "Microsoft.Network/virtualNetworks/peer/action"
PEER_ROLE_NAME = "idejon-lab-vnet-remote-peer"
PEER_ROLE_DESCRIPTION = ("Lets the holder name a virtual network as the remote side of a peering only. "
                         "Grants no read, write or other network action.")
# Session private endpoints: one identity creates and removes them, and Azure approves each connection
# at creation because the identity holds the approval action on that one target.
SESSION_ENVIRONMENT = "foundation-session"
# Created by the foundation pipeline, like the management VNet. A grant on an absent one is deferred.
SESSION_SUBNET = "snet-private-endpoints"
SESSION_ZONES = {"vault_dns_zone": "privatelink.vaultcore.azure.net", "blob_dns_zone": "privatelink.blob.core.windows.net",
                 # One Foundry private endpoint needs all three.
                 "cognitive_dns_zone": "privatelink.cognitiveservices.azure.com",
                 "openai_dns_zone": "privatelink.openai.azure.com",
                 "foundry_dns_zone": "privatelink.services.ai.azure.com"}
SESSION_ROLES = {
    # Assigned on the management resource group.
    "endpoints": {
        "name": "idejon-lab-session-endpoints",
        "description": ("Create, read and delete private endpoints and their DNS zone groups. "
                        "Grants no subnet join, no DNS zone join and no connection approval."),
        "actions": ["Microsoft.Network/privateEndpoints/read", "Microsoft.Network/privateEndpoints/write",
                    "Microsoft.Network/privateEndpoints/delete",
                    "Microsoft.Network/privateEndpoints/privateDnsZoneGroups/read",
                    "Microsoft.Network/privateEndpoints/privateDnsZoneGroups/write",
                    "Microsoft.Network/privateEndpoints/privateDnsZoneGroups/delete",
                    "Microsoft.Network/networkInterfaces/read",
                    "Microsoft.Resources/subscriptions/resourceGroups/read"]},
    # Assigned on single resources only: one subnet, the private DNS zones, the vault and the environment state account.
    "link": {
        "name": "idejon-lab-session-link",
        "description": ("Read and join one subnet or private DNS zone; read one vault or storage account and approve "
                        "private endpoint connections on it. Grants no data access. Assign on single resources only."),
        "actions": ["Microsoft.Network/virtualNetworks/subnets/read", "Microsoft.Network/virtualNetworks/subnets/join/action",
                    "Microsoft.Network/privateDnsZones/read", "Microsoft.Network/privateDnsZones/join/action",
                    "Microsoft.KeyVault/vaults/read", "Microsoft.KeyVault/vaults/PrivateEndpointConnectionsApproval/action",
                    "Microsoft.Storage/storageAccounts/read",
                    "Microsoft.Storage/storageAccounts/PrivateEndpointConnectionsApproval/action"]},
    # Assigned on each environment resource group, where the environment pipeline creates Foundry resources.
    # A separate role, because an applied role definition is never changed.
    "foundry": {
        "name": "idejon-lab-session-foundry",
        "description": ("Read Foundry (Cognitive Services) accounts and their private endpoint connections, and approve "
                        "private endpoint connections on them. Grants no keys, no data access, no write and no delete."),
        "actions": ["Microsoft.CognitiveServices/accounts/read",
                    "Microsoft.CognitiveServices/accounts/privateEndpointConnections/read",
                    "Microsoft.CognitiveServices/accounts/privateEndpointConnectionsApproval/action"]},
}


class Refused(RuntimeError):
    """A safety precondition has not been met; no retry by changing identities."""


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def utcnow():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def write_private(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    # O_EXCL prevents following/replacing an existing receipt or symlink.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")


def required_guid(value, field):
    try:
        parsed = str(uuid.UUID(value))
    except (ValueError, TypeError, AttributeError):
        raise Refused(f"{field} must be an explicit UUID") from None
    if parsed == str(uuid.UUID(int=0)):
        raise Refused(f"{field} cannot be an all-zero placeholder")
    return parsed


def valid_ticket(ticket):
    if not isinstance(ticket, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/ -]{2,119}", ticket):
        raise Refused("A real ticket/change reference of 3-120 characters is required")
    if any(token in ticket.upper() for token in ("YOUR-", "TBD", "TODO", "CHANGEME", "EXAMPLE")):
        raise Refused("Placeholder change references are not executable tickets")
    return ticket.strip()


def developer_ids(az):
    """The optional developer object IDs in canonical form, so one user written two ways is one user."""
    developers = az.get("developer_object_ids", [])
    if not isinstance(developers, list):
        raise Refused("developer_object_ids must be a list of distinct object IDs")
    parsed = [required_guid(oid, "developer_object_ids") for oid in developers]
    if len(set(parsed)) != len(parsed):
        raise Refused("developer_object_ids must be a list of distinct object IDs")
    return parsed


def validate_manifest(config):
    if config.get("schema_version") != 1 or config.get("project") != "idejon-lab":
        raise Refused("Expected the reviewed idejon-lab schema v1 manifest")
    az = config["azure"]
    required_guid(az.get("workforce_tenant_id"), "workforce_tenant_id")
    required_guid(az.get("subscription_id"), "subscription_id")
    for oid in az.get("administrator_object_ids", []):
        required_guid(oid, "administrator_object_ids")
    # Optional. Each listed user may call Foundry resources in every environment resource group.
    developer_ids(az)
    if not az.get("administrator_object_ids"):
        raise Refused("Explicit administrator object IDs are required for ownership and proof writing")
    if az.get("region") != "northcentralus":
        raise Refused("Changing the selected region requires a reviewed code/config change")
    gh = config["github"]
    if gh.get("owner") != "idejon-lab" or gh.get("default_branch") != "main":
        raise Refused("Unexpected GitHub organization/default branch")
    for field in ("foundation_repository", "approval_repository", "runner_execution_repository"):
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", gh.get(field, "")):
            raise Refused(f"Invalid {field}")
    for field in ("owner_id", "foundation_repository_id", "runner_execution_repository_id"):
        if not re.fullmatch(r"[1-9][0-9]*", str(gh.get(field, ""))):
            raise Refused(f"Expected immutable GitHub ID for {field}")
    if gh.get("runner_execution_visibility") != "private":
        raise Refused("Private runner execution repository is required")
    st = config["state"]["bootstrap"]
    if st.get("shared_key_enabled") is not False or st.get("anonymous_access_enabled") is not False:
        raise Refused("Shared key and anonymous access must be disabled")
    cidrs = config.get("recovery", {}).get("operator_public_cidrs", [])
    if not cidrs:
        raise Refused("Explicit operator public IPv4 CIDRs required for restricted WireGuard recovery access")
    for cidr in cidrs:
        net = ipaddress.ip_network(cidr, strict=True)
        if net.version != 4 or net.prefixlen < 24 or not net.is_global:
            raise Refused("WireGuard recovery operator allowlist must use global IPv4 CIDRs /24 or narrower")
    name = st.get("resource_group_name", "")
    if name != "rg-idejon-lab-bootstrap":
        raise Refused("Unexpected bootstrap resource group; review naming change in source")
    return config


class Azure:
    """CLI transport never requests, prints or stores bearer tokens."""
    def __init__(self, write=False):
        self.write = write

    def command(self, args):
        result = subprocess.run(["az", *args, "--only-show-errors", "--output", "json"],
                                capture_output=True, text=True, check=False, timeout=60)
        if result.returncode:
            # Azure diagnostics may contain response payloads. Do not copy them into receipts/logs.
            # A role definition that does not exist answers RoleDefinitionDoesNotExist, not a NotFound code.
            missing = any(code in result.stderr for code in (
                "ResourceNotFound", "ResourceGroupNotFound", "NotFound", "RoleDefinitionDoesNotExist"))
            if args[:1] == ["rest"] and "GET" in args and missing:
                return None
            transient = any(code in result.stderr for code in ("TooManyRequests", "ServerBusy", "InternalServerError", "ServiceUnavailable"))
            raise Refused("Azure request failed (transient)" if transient else "Azure request failed; inspect privately in the administrator terminal")
        return json.loads(result.stdout) if result.stdout.strip() else {}

    def account(self):
        return self.command(["account", "show"])

    def request(self, method, resource_id, api_version=None, body=None, headers=None):
        if method != "GET" and not self.write:
            raise Refused("Read-only transport rejected a mutation")
        if resource_id.startswith("https://graph.microsoft.com/v1.0/"):
            if method != "GET":
                raise Refused("Graph writes are forbidden")
            url = resource_id
        else:
            if not resource_id.startswith("/subscriptions/"):
                raise Refused("Only subscription-scoped ARM requests are allowed")
            url = ARM + resource_id + "?api-version=" + api_version
        args = ["rest", "--method", method, "--url", url]
        if body is not None:
            args += ["--body", canonical(body)]
        for name, value in (headers or {}).items():
            args += ["--headers", name + "=" + value]
        # Mutations are NOT automatically retried; exact post-write GET reconciliation
        # is required before another reviewed run. GET retries are bounded.
        for attempt in range(3):
            try:
                return self.command(args)
            except Refused as exc:
                if method != "GET" or "(transient)" not in str(exc) or attempt == 2:
                    raise
                time.sleep(2 ** attempt)

    def paged(self, url):
        values = []
        for _ in range(100):
            if url.startswith(ARM):
                relative = url[len(ARM):]
                resource, query = relative.split("?", 1)
                # Preserve documented API-version and filter from nextLink; no tokens.
                if not resource.startswith("/subscriptions/"):
                    raise Refused("Unexpected ARM pagination scope")
                page = self.command(["rest", "--method", "GET", "--url", url])
            elif url.startswith("https://graph.microsoft.com/v1.0/"):
                page = self.request("GET", url)
            else:
                raise Refused("Unexpected pagination host")
            if not page or "value" not in page:
                raise Refused("Incomplete paginated authority response")
            values.extend(page["value"])
            url = page.get("nextLink") or page.get("@odata.nextLink")
            if not url:
                return values
        raise Refused("Authority pagination exceeded bounded limit")


def account_matches(transport, config, administrator=False):
    account = transport.account()
    az = config["azure"]
    if account.get("id", "").lower() != az["subscription_id"].lower() or account.get("tenantId", "").lower() != az["workforce_tenant_id"].lower():
        raise Refused("Signed-in Azure account does not match explicit tenant/subscription; account selection is never changed")
    if administrator:
        if account.get("user", {}).get("type") != "user":
            raise Refused("Separate interactive administrator user session is required")
        me = transport.request("GET", "https://graph.microsoft.com/v1.0/me?$select=id")
        if not me or me.get("id", "").lower() not in [x.lower() for x in az["administrator_object_ids"]]:
            raise Refused("Signed-in administrator is not an explicitly declared owner")


def desired(config):
    """Return the exact resources and symbolic dependencies reviewed by administrator."""
    validate_manifest(config)
    project, az, gh = config["project"], config["azure"], config["github"]
    sub = "/subscriptions/" + az["subscription_id"]
    region = az["region"]
    suffix = digest({"project": project, "subscription": az["subscription_id"]})[:8]
    bootstrap_rg = config["state"]["bootstrap"]["resource_group_name"]
    management_rg = "rg-idejon-lab-management"
    rg = sub + "/resourceGroups/" + bootstrap_rg
    mgmt = sub + "/resourceGroups/" + management_rg
    tags = {"project": project, "managed_by": "platform-bootstrap", "ownership": suffix}
    storage_name = config["state"]["bootstrap"].get("storage_account_name") or "stidejonlab" + suffix
    if not re.fullmatch(r"[a-z0-9]{3,24}", storage_name):
        raise Refused("Invalid explicit storage account name")
    storage = rg + "/providers/Microsoft.Storage/storageAccounts/" + storage_name
    vault_name = "kv-idejon-lab-" + suffix[:6]
    vault = rg + "/providers/Microsoft.KeyVault/vaults/" + vault_name
    secret_name = "arc-github-app"
    containers = {
        "state": config["state"]["bootstrap"]["container_name"],
        "plans": config["state"]["plans"]["container_name"],
        "approvals": config["state"]["approval_receipts"]["container_name"],
        "consumption": "deployment-consumption", "bootstrap_artifacts": "runner-bootstrap", "proof": "bootstrap-proofs",
    }
    if len(set(containers.values())) != len(containers):
        raise Refused("State, plans, approvals, consumption, artifacts and proof containers must be distinct")
    for name in containers.values():
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])", name) or "--" in name:
            raise Refused("Invalid container name")
    resources = []

    def add(resource_id, family, body, owned=False, method="PUT", irreversible=False):
        item = {"method": method, "id": resource_id, "api_version": VERSIONS[family], "body": body,
                "owned": owned, "irreversible": irreversible}
        resources.append(item)
        return resource_id

    for group in (rg, mgmt):
        add(group, "rg", {"location": region, "tags": tags}, True)
    add(storage, "storage", {"location": region, "tags": tags, "kind": "StorageV2", "sku": {"name": "Standard_LRS"},
        "properties": {"supportsHttpsTrafficOnly": True, "minimumTlsVersion": "TLS1_2", "allowSharedKeyAccess": False,
                       "allowBlobPublicAccess": False, "defaultToOAuthAuthentication": True, "publicNetworkAccess": "Enabled",
                       "networkAcls": {"bypass": "None", "defaultAction": "Allow"}}}, True)
    add(storage + "/blobServices/default", "storage", {"properties": {"isVersioningEnabled": True,
        "deleteRetentionPolicy": {"enabled": True, "days": 7}, "containerDeleteRetentionPolicy": {"enabled": True, "days": 7}}})
    for key, name in containers.items():
        container = storage + "/blobServices/default/containers/" + name
        add(container, "storage", {"properties": {"publicAccess": "None"}})
        if key in ("consumption", "proof"):
            policy = container + "/immutabilityPolicies/default"
            add(policy, "storage", {"properties": {"immutabilityPeriodSinceCreationInDays": 1,
                "allowProtectedAppendWrites": False, "allowProtectedAppendWritesAll": False}})
            add(policy + "/lock", "storage", {}, method="POST", irreversible=True)
    add(storage + "/managementPolicies/default", "storage", {"properties": {"policy": {"rules": [{
        "enabled": True, "name": "expire-private-plans", "type": "Lifecycle", "definition": {
            "filters": {"blobTypes": ["blockBlob"], "prefixMatch": [containers["plans"] + "/"]},
            "actions": {"baseBlob": {"delete": {"daysAfterModificationGreaterThan": 1}},
                        "version": {"delete": {"daysAfterCreationGreaterThan": 1}},
                        "snapshot": {"delete": {"daysAfterCreationGreaterThan": 1}}}}}]}}})
    add(vault, "vault", {"location": region, "tags": tags, "properties": {
        "tenantId": az["workforce_tenant_id"], "sku": {"family": "A", "name": "standard"},
        "enableRbacAuthorization": True, "enableSoftDelete": True, "softDeleteRetentionInDays": 7,
        "enablePurgeProtection": True, "publicNetworkAccess": "Disabled",
        "networkAcls": {"bypass": "None", "defaultAction": "Deny", "ipRules": [], "virtualNetworkRules": []}}}, True)
    identities = {}
    for key in IDENTITIES:
        identity = rg + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-idejon-lab-" + key.replace("_", "-")
        add(identity, "identity", {"location": region, "tags": tags}, True)
        identities[key] = {"id": identity, "client_id": {"$ref": identity + "#properties.clientId"},
                           "principal_id": {"$ref": identity + "#properties.principalId"}}
    foundation = f"repo:{gh['owner']}@{gh['owner_id']}/{gh['foundation_repository']}@{gh['foundation_repository_id']}"
    approval_id = gh['foundation_repository_id'] if gh['approval_repository'] == gh['foundation_repository'] else gh.get('approval_repository_id')
    if not re.fullmatch(r"[1-9][0-9]*", str(approval_id)):
        raise Refused("Expected immutable GitHub ID for approval_repository_id")
    subjects = {
        "foundation_plan": foundation + ":environment:foundation-plan",
        "foundation_apply": foundation + ":environment:foundation-apply",
        "approval_writer": f"repo:{gh['owner']}@{gh['owner_id']}/{gh['approval_repository']}@{approval_id}:environment:foundation-approve",
        "private_executor": f"repo:{gh['owner']}/{gh['runner_execution_repository']}:ref:refs/heads/{gh['default_branch']}",
    }
    for key, subject in subjects.items():
        add(identities[key]["id"] + "/federatedIdentityCredentials/github", "identity", {"properties": {
            "issuer": "https://token.actions.githubusercontent.com", "subject": subject, "audiences": ["api://AzureADTokenExchange"]}})

    def role(key, scope, role_name, principal=None, include=True):
        name = str(uuid.uuid5(uuid.NAMESPACE_URL, project + ":" + key + ":" + scope + ":" + role_name))
        resource_id = scope + "/providers/Microsoft.Authorization/roleAssignments/" + name
        if not include:
            return resource_id
        return add(resource_id, "rbac", {"properties": {
            "roleDefinitionId": sub + "/providers/Microsoft.Authorization/roleDefinitions/" + ROLES[role_name],
            "principalId": principal or identities[key]["principal_id"],
            "principalType": "User" if principal else "ServicePrincipal"}})

    def container_scope(key):
        return storage + "/blobServices/default/containers/" + containers[key]

    role("foundation_plan", mgmt, "reader")
    role("foundation_apply", mgmt, "contributor")
    role("foundation_apply", identities["enrollment"]["id"], "identity_operator")
    # Backend lease operations require write on the state container even for plan.
    for key in ("foundation_plan", "foundation_apply"):
        role(key, container_scope("state"), "blob_contributor")
        role(key, container_scope("plans"), "blob_contributor")
        role(key, storage, "reader")
    role("approval_writer", container_scope("plans"), "blob_reader")
    role("approval_writer", container_scope("approvals"), "blob_contributor")
    role("approval_writer", storage, "reader")
    role("foundation_apply", container_scope("approvals"), "blob_reader")
    role("foundation_apply", container_scope("consumption"), "blob_contributor")
    role("private_executor", storage, "reader")
    for key in ("plans", "approvals", "proof"):
        role("private_executor", container_scope(key), "blob_reader")
    role("private_executor", container_scope("consumption"), "blob_contributor")
    role("enrollment", container_scope("bootstrap_artifacts"), "blob_reader")
    # Only calculate the stable assignment name now. Secret read is deliberately
    # absent until the separately reviewed post-seed grant phase.
    enrollment_secret_assignment = role("enrollment", vault + "/secrets/" + secret_name, "secret_user", include=False)
    for administrator in az["administrator_object_ids"]:
        for key in ("proof", "bootstrap_artifacts"):
            role("administrator-" + administrator, container_scope(key), "blob_contributor", administrator)
    # Per-environment execution. Each environment gets its own resource group and identity;
    # state and saved plans live in a second account with no public network access.
    # Free private repositories have no environment reviewers, so every environment
    # identity trusts the execution repository's main branch.
    env_storage_name = "stidejonlabenv" + suffix
    env_storage = rg + "/providers/Microsoft.Storage/storageAccounts/" + env_storage_name
    add(env_storage, "storage", {"location": region, "tags": tags, "kind": "StorageV2", "sku": {"name": "Standard_LRS"},
        "properties": {"supportsHttpsTrafficOnly": True, "minimumTlsVersion": "TLS1_2", "allowSharedKeyAccess": False,
                       "allowBlobPublicAccess": False, "defaultToOAuthAuthentication": True, "publicNetworkAccess": "Disabled",
                       "networkAcls": {"bypass": "None", "defaultAction": "Deny"}}}, True)
    add(env_storage + "/blobServices/default", "storage", {"properties": {"isVersioningEnabled": True,
        "deleteRetentionPolicy": {"enabled": True, "days": 7}, "containerDeleteRetentionPolicy": {"enabled": True, "days": 7}}})
    environments = {}
    for env in ENVIRONMENTS:
        env_rg_name = f"rg-{project}-{env}"
        env_rg = sub + "/resourceGroups/" + env_rg_name
        add(env_rg, "rg", {"location": region, "tags": tags}, True)
        identity = rg + f"/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-{project}-{env}"
        add(identity, "identity", {"location": region, "tags": tags}, True)
        principal = {"$ref": identity + "#properties.principalId"}
        add(identity + "/federatedIdentityCredentials/github", "identity", {"properties": {
            "issuer": "https://token.actions.githubusercontent.com",
            "subject": f"repo:{gh['owner']}@{gh['owner_id']}/{gh['runner_execution_repository']}@{gh['runner_execution_repository_id']}"
                       f":ref:refs/heads/{gh['default_branch']}",
            "audiences": ["api://AzureADTokenExchange"]}})
        names = {"state": f"{env}-state", "plans": f"{env}-plans"}
        for name in names.values():
            add(env_storage + "/blobServices/default/containers/" + name, "storage", {"properties": {"publicAccess": "None"}})

        def grant_env(scope, role_name):
            name = str(uuid.uuid5(uuid.NAMESPACE_URL, project + ":" + env + ":" + scope + ":" + role_name))
            add(scope + "/providers/Microsoft.Authorization/roleAssignments/" + name, "rbac", {"properties": {
                "roleDefinitionId": sub + "/providers/Microsoft.Authorization/roleDefinitions/" + ROLES[role_name],
                "principalId": principal, "principalType": "ServicePrincipal"}})

        grant_env(env_rg, "contributor")
        grant_env(env_storage, "reader")
        for name in names.values():
            grant_env(env_storage + "/blobServices/default/containers/" + name, "blob_contributor")
        # One-time plan claims use the existing locked ledger, which needs a policy read.
        grant_env(storage, "reader")
        grant_env(container_scope("consumption"), "blob_contributor")
        # Foundry. Bootstrap only reserves the name and grants developers data access on the group; the
        # environment pipeline creates the resource. Key sign-in is off there, so a developer needs this role.
        foundry_name = f"aif-{project}-{env}-{suffix}"
        developer_grants = [role("developer-" + oid, env_rg, "foundry_user", oid) for oid in developer_ids(az)]
        environments[env] = {"resource_group": {"name": env_rg_name, "id": env_rg},
            "identity": {"id": identity, "client_id": {"$ref": identity + "#properties.clientId"}, "principal_id": principal},
            "state": {"storage_account_name": env_storage_name, "storage_account_id": env_storage,
                      "state_container": names["state"], "plans_container": names["plans"]},
            "foundry": {"account_name": foundry_name,
                        "account_id": env_rg + "/providers/Microsoft.CognitiveServices/accounts/" + foundry_name,
                        "developer_assignment_ids": developer_grants}}
    # Peering needs local write plus peer/action on the remote VNet. One custom role holds only that
    # action; it is assignable in the management RG and each environment RG, and the role definition
    # is added after those groups so the assignments below follow it.
    management_vnet = mgmt + "/providers/Microsoft.Network/virtualNetworks/" + MANAGEMENT_VNET
    peer_role_guid = str(uuid.uuid5(uuid.NAMESPACE_URL, project + ":role:" + PEER_ROLE_NAME))
    # Assignments use the canonical subscription-form ID; the definition is written at its first assignable scope.
    peer_role = sub + "/providers/Microsoft.Authorization/roleDefinitions/" + peer_role_guid
    peer_role_operation = mgmt + "/providers/Microsoft.Authorization/roleDefinitions/" + peer_role_guid
    add(peer_role_operation, "rbac", {"properties": {"roleName": PEER_ROLE_NAME, "description": PEER_ROLE_DESCRIPTION,
        "type": "CustomRole", "permissions": [{"actions": [PEER_ACTION], "notActions": [], "dataActions": [], "notDataActions": []}],
        "assignableScopes": [mgmt] + [record["resource_group"]["id"] for record in environments.values()]}})

    def grant_peer(key, scope, principal):
        name = str(uuid.uuid5(uuid.NAMESPACE_URL, project + ":" + key + ":" + scope + ":" + PEER_ROLE_NAME))
        return add(scope + "/providers/Microsoft.Authorization/roleAssignments/" + name, "rbac", {"properties": {
            "roleDefinitionId": peer_role, "principalId": principal, "principalType": "ServicePrincipal"}})

    for env, record in environments.items():
        # The environment identity names the management VNet as remote; foundation_apply names the
        # environment VNet as remote, so it is granted on the whole environment RG (survives VNet recreate).
        identity_grant = grant_peer(env + "-identity", management_vnet, record["identity"]["principal_id"])
        apply_grant = grant_peer("foundation_apply-" + env, record["resource_group"]["id"],
                                 identities["foundation_apply"]["principal_id"])
        record["peering"] = {"identity_assignment_id": identity_grant, "foundation_apply_assignment_id": apply_grant}
    # Session private endpoints. The identity is kept out of `identities` so existing receipts stay valid.
    # It trusts one reviewer-free environment of the foundation repository, whose `main` is protected.
    session_identity = rg + f"/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-{project}-session"
    add(session_identity, "identity", {"location": region, "tags": tags}, True)
    session_principal = {"$ref": session_identity + "#properties.principalId"}
    add(session_identity + "/federatedIdentityCredentials/github", "identity", {"properties": {
        "issuer": "https://token.actions.githubusercontent.com", "subject": foundation + ":environment:" + SESSION_ENVIRONMENT,
        "audiences": ["api://AzureADTokenExchange"]}})
    session_roles = {}
    # The link role is also assigned on the vault and the state account, which are in the bootstrap group.
    # The Foundry role is assignable in the environment groups only.
    session_scopes = {"endpoints": [mgmt], "link": [mgmt, rg],
                      "foundry": [record["resource_group"]["id"] for record in environments.values()]}
    for key, spec in SESSION_ROLES.items():
        guid = str(uuid.uuid5(uuid.NAMESPACE_URL, project + ":role:" + spec["name"]))
        # As with the peering role: written at the first assignable scope, referenced by the subscription-form ID.
        operation = session_scopes[key][0] + "/providers/Microsoft.Authorization/roleDefinitions/" + guid
        add(operation, "rbac", {"properties": {"roleName": spec["name"], "description": spec["description"],
            "type": "CustomRole", "permissions": [{"actions": list(spec["actions"]), "notActions": [],
                                                   "dataActions": [], "notDataActions": []}],
            "assignableScopes": session_scopes[key]}})
        session_roles[key] = {"name": spec["name"], "operation_id": operation,
                              "id": sub + "/providers/Microsoft.Authorization/roleDefinitions/" + guid}

    def grant_session(role_key, scope):
        name = str(uuid.uuid5(uuid.NAMESPACE_URL, project + ":session:" + scope + ":" + SESSION_ROLES[role_key]["name"]))
        return add(scope + "/providers/Microsoft.Authorization/roleAssignments/" + name, "rbac", {"properties": {
            "roleDefinitionId": session_roles[role_key]["id"], "principalId": session_principal,
            "principalType": "ServicePrincipal"}})

    foundation_targets = {"private_endpoints_subnet": {"name": SESSION_SUBNET, "id": management_vnet + "/subnets/" + SESSION_SUBNET},
        **{key: {"name": name, "id": mgmt + "/providers/Microsoft.Network/privateDnsZones/" + name}
           for key, name in SESSION_ZONES.items()}}
    session_assignments = {"management_resource_group": grant_session("endpoints", mgmt),
        **{key: grant_session("link", target["id"]) for key, target in foundation_targets.items()},
        "vault": grant_session("link", vault), "environment_state_account": grant_session("link", env_storage),
        # On the whole environment group, so a Foundry resource created there later needs no new grant.
        **{env + "_foundry_accounts": grant_session("foundry", record["resource_group"]["id"])
           for env, record in environments.items()}}
    add(env_storage + "/managementPolicies/default", "storage", {"properties": {"policy": {"rules": [{
        "enabled": True, "name": "expire-private-plans", "type": "Lifecycle", "definition": {
            "filters": {"blobTypes": ["blockBlob"], "prefixMatch": [f"{env}-plans/" for env in ENVIRONMENTS]},
            "actions": {"baseBlob": {"delete": {"daysAfterModificationGreaterThan": 1}},
                        "version": {"delete": {"daysAfterCreationGreaterThan": 1}},
                        "snapshot": {"delete": {"daysAfterCreationGreaterThan": 1}}}}}]}}})
    receipt = {"schema_version": 1, "project": project, "tenant_id": az["workforce_tenant_id"],
        "subscription_id": az["subscription_id"], "region": region,
        "resource_groups": {"bootstrap": {"name": bootstrap_rg, "id": rg}, "management": {"name": management_rg, "id": mgmt}},
        "backend": {"resource_group_name": bootstrap_rg, "storage_account_name": storage_name,
            "container_name": containers["state"], "key": "foundation/management.tfstate", "use_oidc": True, "use_azuread_auth": True},
        "artifact_storage": {"resource_group_name": bootstrap_rg, "account_name": storage_name,
            **{key + "_container": value for key, value in containers.items() if key != "state"}},
        "identities": identities, "environments": environments,
        "peering_grants": {"role_definition": {"name": PEER_ROLE_NAME, "id": peer_role, "operation_id": peer_role_operation},
                           "management_virtual_network": {"name": MANAGEMENT_VNET, "id": management_vnet}},
        "session_grants": {"environment": SESSION_ENVIRONMENT,
            "identity": {"id": session_identity, "client_id": {"$ref": session_identity + "#properties.clientId"},
                         "principal_id": session_principal},
            "role_definitions": session_roles, "foundation_targets": foundation_targets,
            "assignment_ids": session_assignments},
        "vault": {"id": vault, "name": vault_name, "uri": f"https://{vault_name}.vault.azure.net/",
            "arc_secret_name": secret_name, "enrollment_secret_assignment_id": enrollment_secret_assignment},
        "github": {**{x: gh[x] for x in ("owner", "foundation_repository", "approval_repository", "runner_execution_repository", "default_branch")},
            "plan_environment": "foundation-plan", "apply_environment": "foundation-apply", "approval_environment": "foundation-approve"},
        "replay_protection_verified": False, "runner_activation_authorized": False}
    return resources, receipt


def comparison_key(value):
    """Compare JSON arrays exactly, except equivalent integer/float numbers.

    ARM returns lifecycle day counts as floats. Keep booleans distinct from
    numbers, preserve duplicate elements and reject extra fields inside arrays.
    This normalization is only for comparison, never request hashes/signatures.
    """
    def normalize(item):
        if isinstance(item, float) and item.is_integer():
            return int(item)
        if isinstance(item, dict):
            return {key: normalize(val) for key, val in item.items()}
        if isinstance(item, list):
            return [normalize(val) for val in item]
        return item
    return canonical(normalize(value))


def subset(want, actual):
    if isinstance(want, dict):
        return isinstance(actual, dict) and all(key in actual and subset(value, actual[key]) for key, value in want.items())
    if isinstance(want, list):
        return isinstance(actual, list) and sorted(comparison_key(x) for x in want) == sorted(comparison_key(x) for x in actual)
    return want == actual


def resolve(value, transport):
    if isinstance(value, dict) and set(value) == {"$ref"}:
        resource, path = value["$ref"].split("#", 1)
        actual = transport.request("GET", resource, VERSIONS["identity"])
        for part in path.split("."):
            if not isinstance(actual, dict) or part not in actual:
                raise Refused("Managed identity is not fully provisioned; re-run read-only planning")
            actual = actual[part]
        return required_guid(actual, "resolved identity ID")
    if isinstance(value, dict):
        return {k: resolve(v, transport) for k, v in value.items()}
    if isinstance(value, list):
        return [resolve(v, transport) for v in value]
    return value


def observed_shape(resource, actual):
    if actual is None:
        return None
    if resource["owned"]:
        expected_tags = resource["body"]["tags"]
        if not subset(expected_tags, actual.get("tags", {})):
            raise Refused("Existing resource has no matching explicit ownership marker; automatic adoption forbidden")
    # Only stable intended fields form the optimistic-concurrency snapshot.
    def project(want, got):
        if isinstance(want, dict):
            if "$ref" in want:
                return got
            return {k: project(v, got.get(k)) for k, v in want.items()} if isinstance(got, dict) else got
        return got
    return project(resource["body"], actual)


def management_vnet_id(receipt):
    return receipt["peering_grants"]["management_virtual_network"]["id"]


def set_vnet_state(receipt, present):
    """Record the review-time VNet state in the receipt. An absent VNet defers only its own assignment."""
    if not isinstance(present, bool):
        raise Refused("Management VNet state must be recorded as a boolean")
    receipt["peering_grants"]["management_virtual_network"]["present_at_review"] = present
    for record in receipt["environments"].values():
        # The grant is calculated (its ID is fixed) but NOT written while the VNet is absent.
        record["peering"]["identity_grant_deferred"] = not present
    return receipt


def session_targets(receipt):
    return receipt["session_grants"]["foundation_targets"]


def read_presence(transport, receipt):
    """Which foundation-created grant targets exist now. Nothing is read under an absent VNet."""
    vnet = management_vnet_id(receipt)
    vnet_present = transport.request("GET", vnet, VERSIONS["network"]) is not None
    session_present = {}
    for key, target in session_targets(receipt).items():
        under_vnet = target["id"].startswith(vnet + "/")
        session_present[key] = (vnet_present or not under_vnet) and transport.request(
            "GET", target["id"], VERSIONS["network" if under_vnet else "private_dns"]) is not None
    return vnet_present, session_present


def set_review_state(receipt, vnet_present, session_present):
    """Record the review-time state of every foundation-created target. An absent one defers only its own grants."""
    set_vnet_state(receipt, vnet_present)
    targets = session_targets(receipt)
    if (not isinstance(session_present, dict) or set(session_present) != set(targets)
            or not all(isinstance(value, bool) for value in session_present.values())):
        raise Refused("Session grant target state must be recorded as one boolean per target")
    vnet = management_vnet_id(receipt)
    for key, target in targets.items():
        if session_present[key] and not vnet_present and target["id"].startswith(vnet + "/"):
            raise Refused("A session grant target cannot be present under an absent management VNet")
        target["present_at_review"] = session_present[key]
        # The grant is calculated (its ID is fixed) but NOT written while the target is absent.
        target["grant_deferred"] = not session_present[key]
    return receipt


def absent_scopes(receipt, vnet_present, session_present):
    """Foundation-created scopes that did not exist at review. No operation under one is read or written."""
    scopes = [] if vnet_present else [management_vnet_id(receipt)]
    return scopes + [target["id"] for key, target in session_targets(receipt).items() if not session_present[key]]


def under(resource_id, scopes):
    return any(resource_id.startswith(scope + "/") for scope in scopes)


def make_request(config, transport, ticket):
    ticket = valid_ticket(ticket)
    account_matches(transport, config)
    resources, receipt = desired(config)
    # The foundation creates the management VNet, its subnets and the private DNS zones, and on a fresh
    # install it runs after bootstrap. So a missing one defers only operations scoped under it;
    # everything else plans normally.
    present, session_present = read_presence(transport, receipt)
    set_review_state(receipt, present, session_present)
    absent = absent_scopes(receipt, present, session_present)
    operations = []
    for resource in resources:
        if resource["method"] == "POST":
            actual = transport.request("GET", resource["id"].removesuffix("/lock"), resource["api_version"])
            state = (actual or {}).get("properties", {}).get("state")
            operations.append({**resource, "action": "skip" if state == "Locked" else "lock", "observed_state": state})
            continue
        if under(resource["id"], absent):
            # Nothing is read under an absent parent: ARM's answer there is not reliably NotFound-shaped.
            # The fixed observed value is digest(None), and execution never reads or writes this operation.
            operations.append({**resource, "action": "defer", "observed_sha256": digest(None)})
            continue
        actual = transport.request("GET", resource["id"], resource["api_version"])
        observed = observed_shape(resource, actual)
        # Existing objects must match the reviewed specification. No implicit
        # adoption or destructive drift repair, including widening existing ACLs.
        if actual is not None:
            want = resolve(resource["body"], transport)
            if not subset(want, actual):
                raise Refused("Owned resource drift requires an explicit separate reviewed change: " + resource["id"])
        operations.append({**resource, "action": "create" if actual is None else "skip", "observed_sha256": digest(observed)})
    return {"schema_version": 1, "kind": "bootstrap", "ticket": ticket.strip(), "created_at": utcnow(),
        "expires_at": (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1)).isoformat(),
        "manifest_sha256": digest(config), "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "tenant_id": config["azure"]["workforce_tenant_id"], "subscription_id": config["azure"]["subscription_id"],
        "management_vnet_present": present, "session_targets_present": session_present,
        "operations": operations, "receipt_template": receipt}


def verify_request(request, config, confirmation, ticket):
    valid_ticket(ticket)
    if request.get("schema_version") != 1 or request.get("kind") != "bootstrap":
        raise Refused("Unsupported request")
    if digest(request) != confirmation or request.get("ticket") != ticket:
        raise Refused("Exact reviewed request SHA256 and same ticket required")
    if request.get("manifest_sha256") != digest(config) or request.get("source_sha256") != hashlib.sha256(Path(__file__).read_bytes()).hexdigest():
        raise Refused("Manifest or source changed since review")
    try:
        expires = dt.datetime.fromisoformat(request["expires_at"])
        if expires.tzinfo is None or expires <= dt.datetime.now(dt.timezone.utc):
            raise ValueError()
    except (KeyError, ValueError, TypeError):
        raise Refused("Reviewed request expired or has invalid expiry") from None
    resources, receipt = desired(config)
    set_review_state(receipt, request.get("management_vnet_present"), request.get("session_targets_present"))
    if request.get("receipt_template") != receipt or len(request.get("operations", [])) != len(resources):
        raise Refused("Request deviates from allowed bootstrap specification")
    absent = absent_scopes(receipt, request["management_vnet_present"], request["session_targets_present"])
    for operation, resource in zip(request["operations"], resources):
        if any(operation.get(k) != v for k, v in resource.items()):
            raise Refused("Arbitrary operation rejected")
        if resource["method"] == "POST":
            allowed = ("skip", "lock")
        elif under(resource["id"], absent):
            # Only operations under a foundation-created scope may defer, and only while that scope is absent.
            allowed = ("defer",)
        else:
            allowed = ("skip", "create")
        if operation.get("action") not in allowed:
            raise Refused("Invalid action")


def wait_ready(transport, resource, desired_body, attempts=12):
    for attempt in range(attempts):
        actual = transport.request("GET", resource["id"], resource["api_version"])
        state = (actual or {}).get("properties", {}).get("provisioningState", "Succeeded")
        if state in ("Failed", "Canceled"):
            raise Refused("Azure provisioning failed; stop and inspect privately")
        if state == "Succeeded" and subset(desired_body, actual):
            return actual
        if attempt + 1 < attempts:
            time.sleep(2)
    raise Refused("Bounded verification did not converge; no automatic mutation retry")


def execute_request(request, config, transport, confirmation, ticket, allow_immutable_lock=False):
    verify_request(request, config, confirmation, ticket)
    account_matches(transport, config, administrator=True)
    if not allow_immutable_lock and any(op["action"] == "lock" for op in request["operations"]):
        raise Refused("Locked retention is irreversible for existing blobs; explicit --allow-immutable-lock required")
    # The presence of each foundation-created target decides which operations were reviewed; if one
    # changed, the plan is stale.
    vnet_now, session_now = read_presence(transport, request["receipt_template"])
    if vnet_now != request["management_vnet_present"]:
        raise Refused("Management virtual network appeared or disappeared since review; re-plan")
    if session_now != request["session_targets_present"]:
        raise Refused("A session grant target appeared or disappeared since review; re-plan")
    # Validate EVERY snapshot before the first write so drift doesn't produce a
    # partially applied new request. Creation is additionally conditional.
    for op in request["operations"]:
        if op["method"] == "POST":
            actual = transport.request("GET", op["id"].removesuffix("/lock"), op["api_version"])
            if (actual or {}).get("properties", {}).get("state") != op["observed_state"]:
                raise Refused("Immutability policy changed since review; re-plan")
        elif op["action"] == "defer":
            continue  # never read under an absent target; the presence checks above guard it
        else:
            actual = transport.request("GET", op["id"], op["api_version"])
            if digest(observed_shape(op, actual)) != op["observed_sha256"]:
                raise Refused("Resource changed since review; re-plan before any write")
    for op in request["operations"]:
        if op["action"] in ("skip", "defer"):
            continue
        if op["action"] == "lock":
            policy = transport.request("GET", op["id"].removesuffix("/lock"), op["api_version"])
            etag = (policy or {}).get("etag")
            if not etag:
                raise Refused("Missing immutable policy ETag")
            transport.request("POST", op["id"], op["api_version"], {}, {"If-Match": etag})
            continue
        body = resolve(op["body"], transport)
        transport.request("PUT", op["id"], op["api_version"], body, {"If-None-Match": "*"})
        wait_ready(transport, op, body)
    receipt = resolve(request["receipt_template"], transport)
    receipt.update({"generated_at": utcnow(), "request_sha256": digest(request)})
    for name in (receipt["artifact_storage"]["consumption_container"], receipt["artifact_storage"]["proof_container"]):
        policy_id = next(op["id"].removesuffix("/lock") for op in request["operations"] if op["id"].endswith("/containers/" + name + "/immutabilityPolicies/default/lock"))
        policy = transport.request("GET", policy_id, VERSIONS["storage"])
        if (policy or {}).get("properties", {}).get("state") != "Locked" or policy["properties"].get("immutabilityPeriodSinceCreationInDays", 0) < 1:
            raise Refused("Immutable ledger verification failed; do not enable execution")
    receipt["replay_protection_verified"] = True
    return receipt


def sensitive_permissions(role):
    permissions = (role or {}).get("properties", {}).get("permissions")
    if not isinstance(permissions, list) or not permissions:
        raise Refused("Missing role definition permissions")
    dangerous = {
        "actions": ["Microsoft.Authorization/roleAssignments/write", "Microsoft.Authorization/roleDefinitions/write",
                    "Microsoft.KeyVault/vaults/write", "Microsoft.KeyVault/vaults/accessPolicies/write"],
        "dataActions": ["Microsoft.KeyVault/vaults/secrets/getSecret/action", "Microsoft.KeyVault/vaults/secrets/readMetadata/action",
                        "Microsoft.KeyVault/vaults/secrets/setSecret/action", "Microsoft.KeyVault/vaults/secrets/delete"],
    }
    for permission in permissions:
        # A custom/new Key Vault data action is not provably harmless merely
        # because it isn't one of the known get/set verbs below. Fail closed.
        if any(pattern.lower().startswith("microsoft.keyvault/") for pattern in permission.get("dataActions", [])):
            return True
        for kind, targets in dangerous.items():
            exceptions = permission.get("not" + kind[0].upper() + kind[1:], [])
            for target in targets:
                granted = any(fnmatch.fnmatchcase(target.lower(), pattern.lower()) for pattern in permission.get(kind, []))
                excluded = any(fnmatch.fnmatchcase(target.lower(), pattern.lower()) for pattern in exceptions)
                if granted and not excluded:
                    return True
    return False


def verify_revocation(transport, receipt, source_request_sha256):
    """Read-only conservative report. A local report alone NEVER authorizes jobs."""
    identity = receipt["identities"]["enrollment"]
    principal = identity["principal_id"]
    vault = transport.request("GET", receipt["vault"]["id"], VERSIONS["vault"])
    if not vault or vault.get("properties", {}).get("enableRbacAuthorization") is not True:
        raise Refused("Revocation cannot be proven for an access-policy vault")
    actual_identity = transport.request("GET", identity["id"], VERSIONS["identity"])
    if not actual_identity or actual_identity.get("properties", {}).get("principalId") != principal:
        raise Refused("Enrollment identity principal changed")
    # Group grants count. A Graph denial or incomplete response must fail closed.
    groups = transport.paged(f"https://graph.microsoft.com/v1.0/servicePrincipals/{principal}/transitiveMemberOf/microsoft.graph.group?$select=id")
    principals = {principal.lower(), *(required_guid(g.get("id"), "transitive group").lower() for g in groups)}
    scope = receipt["vault"]["id"] + "/secrets/" + receipt["vault"]["arc_secret_name"]
    removed = transport.request("GET", receipt["vault"]["enrollment_secret_assignment_id"], VERSIONS["rbac"])
    if removed is not None:
        raise Refused("The exact bootstrap secret-read assignment still exists")
    assignments = transport.paged(ARM + scope + "/providers/Microsoft.Authorization/roleAssignments?api-version=" + VERSIONS["rbac"] + "&$filter=atScope()")
    forbidden = []
    for assignment in assignments:
        properties = assignment.get("properties", {})
        if properties.get("principalId", "").lower() not in principals:
            continue
        role_id = properties.get("roleDefinitionId")
        if not role_id or not role_id.startswith("/subscriptions/"):
            # Management-group role IDs need broader read handling; fail closed.
            raise Refused("Cannot prove inherited role authority with this subscription-only verifier")
        role = transport.request("GET", role_id, VERSIONS["rbac"])
        if assignment.get("id", "").lower() == receipt["vault"]["enrollment_secret_assignment_id"].lower() or sensitive_permissions(role):
            forbidden.append(assignment["id"])
    if forbidden:
        raise Refused("Enrollment principal or inherited/group authority still permits secret access or escalation")
    return {"schema_version": 1, "kind": "bootstrap-revocation-report", "tenant_id": receipt["tenant_id"],
        "subscription_id": receipt["subscription_id"], "enrollment_identity_id": identity["id"],
        "enrollment_client_id": identity["client_id"], "enrollment_principal_id": principal,
        "secret_scope": scope, "removed_assignment_id": receipt["vault"]["enrollment_secret_assignment_id"],
        "checked_at": utcnow(), "source_request_sha256": source_request_sha256,
        "principal_ids_checked": sorted(principals), "remaining_secret_read_assignment_ids": [],
        "verified": True, "runner_activation_authorized": False,
        "authority": "local-read-only-report; requires administrator-protected immutable publication plus fresh verifier checks"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--ticket", required=True)
    parser.add_argument("--request", type=Path, help="Save exact read-only request (0600, no overwrite)")
    parser.add_argument("--execute", type=Path, help="Administrator terminal ONLY: execute reviewed request")
    parser.add_argument("--administrator-session", action="store_true")
    parser.add_argument("--confirm-request-sha256")
    parser.add_argument("--allow-immutable-lock", action="store_true")
    parser.add_argument("--receipt", type=Path)
    args = parser.parse_args(argv)
    try:
        config = validate_manifest(json.loads(args.manifest.read_text()))
        if args.execute:
            if not args.administrator_session or not args.confirm_request_sha256 or not args.receipt:
                raise Refused("Execute requires administrator-session, exact request SHA256 and private receipt output")
            staging = Path.home() / "source" / "scripts"
            if not Path(__file__).resolve().is_relative_to(staging.resolve()):
                raise Refused("Mutation source must first be reviewed and staged under ~/source/scripts in a separate administrator terminal")
            request = json.loads(args.execute.read_text())
            receipt = execute_request(request, config, Azure(write=True), args.confirm_request_sha256, args.ticket, args.allow_immutable_lock)
            write_private(args.receipt, receipt)
            print("Administrator bootstrap verified; private receipt saved. Runner activation remains unauthorized.")
        else:
            request = make_request(config, Azure(), args.ticket)
            if args.request:
                write_private(args.request, request)
            summary = {"mode": "read-only", "request_sha256": digest(request), "operation_counts": {
                action: sum(op["action"] == action for op in request["operations"]) for action in ("create", "skip", "lock", "defer")},
                "management_vnet_present": request["management_vnet_present"],
                "session_targets_present": request["session_targets_present"],
                "request_saved": bool(args.request), "runner_activation_authorized": False}
            print(json.dumps(summary, indent=2))
        return 0
    except (Refused, OSError, KeyError, ValueError, subprocess.TimeoutExpired) as exc:
        print("REFUSED: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

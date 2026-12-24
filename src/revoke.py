#!/usr/bin/env python3
# BLAST RADIUS: subscription
# Scope: One named enrollment secret RBAC assignment; optional one immutable nonsecret proof blob in owned bootstrap storage.
# TICKET: Same explicit administrator change reference must bind request creation and exact-digest execution.
"""Administrator-only reviewed revocation and protected evidence publication.

Default: save a GET-only revocation request. Never enables ARC or creates secrets.
"""
import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import bootstrap as b


def source_digest():
    return b.digest({path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                     for path in (Path(__file__), Path(b.__file__))})


def check_receipt(transport, config, receipt):
    _, template = b.desired(config)
    fields = ("tenant_id", "subscription_id", "resource_groups", "backend", "artifact_storage", "identities", "vault", "github")
    # Resolve only what is compared. An identity added to the template by a later change may not be deployed yet.
    expected = b.resolve({field: template[field] for field in fields}, transport)
    for field in fields:
        if receipt.get(field) != expected[field]:
            raise b.Refused("Receipt doesn't match the current reviewed target: " + field)
    if not receipt.get("replay_protection_verified"):
        raise b.Refused("Bootstrap immutable storage acceptance is required first")


def make_request(transport, config, receipt, ticket, publish=False, revocation_sha=None):
    ticket = b.valid_ticket(ticket)
    b.account_matches(transport, config)
    check_receipt(transport, config, receipt)
    request = {"schema_version": 1, "kind": "publish-revocation-proof" if publish else "revoke-bootstrap-secret-read",
        "manifest_sha256": b.digest(config), "receipt_sha256": b.digest(receipt), "source_sha256": source_digest(),
        "ticket": ticket, "created_at": b.utcnow(),
        "expires_at": (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=15)).isoformat(),
        "assignment_id": receipt["vault"]["enrollment_secret_assignment_id"]}
    if publish:
        if not revocation_sha or len(revocation_sha) != 64 or any(x not in "0123456789abcdef" for x in revocation_sha):
            raise b.Refused("Exact reviewed revocation request SHA256 required for proof provenance")
        proof = b.verify_revocation(transport, receipt, revocation_sha)
        proof["authority"] = "administrator-published-immutable-bootstrap-proof"
        proof["bootstrap_receipt_sha256"] = b.digest(receipt)
        request["proof"] = proof
        request["blob_name"] = "revocation/" + b.digest(proof) + ".json"
    else:
        actual = transport.request("GET", request["assignment_id"], b.VERSIONS["rbac"])
        if actual is not None:
            expected = {"principalId": receipt["identities"]["enrollment"]["principal_id"],
                "roleDefinitionId": "/subscriptions/" + receipt["subscription_id"] + "/providers/Microsoft.Authorization/roleDefinitions/" + b.ROLES["secret_user"]}
            if not b.subset(expected, actual.get("properties", {})):
                raise b.Refused("Refusing to delete an assignment with different principal or role")
        request["assignment_sha256"] = b.digest(actual)
    return request


def execute(transport, config, receipt, request, confirmation, ticket):
    b.valid_ticket(ticket)
    if b.digest(request) != confirmation or request.get("ticket") != ticket:
        raise b.Refused("Exact reviewed request SHA256 and matching ticket required")
    if request.get("schema_version") != 1 or request.get("kind") not in ("revoke-bootstrap-secret-read", "publish-revocation-proof"):
        raise b.Refused("Unsupported administrator request")
    if request.get("manifest_sha256") != b.digest(config) or request.get("receipt_sha256") != b.digest(receipt) or request.get("source_sha256") != source_digest():
        raise b.Refused("Source, manifest or receipt changed since review")
    expiry = dt.datetime.fromisoformat(request["expires_at"])
    if expiry.tzinfo is None or expiry <= dt.datetime.now(dt.timezone.utc):
        raise b.Refused("Administrator request expired")
    b.account_matches(transport, config, administrator=True)
    check_receipt(transport, config, receipt)
    if request.get("assignment_id") != receipt["vault"]["enrollment_secret_assignment_id"]:
        raise b.Refused("Deletion outside the one reviewed secret assignment is forbidden")
    if request["kind"] == "revoke-bootstrap-secret-read":
        actual = transport.request("GET", request["assignment_id"], b.VERSIONS["rbac"])
        if b.digest(actual) != request.get("assignment_sha256"):
            raise b.Refused("Assignment changed since review")
        if actual is not None:
            transport.request("DELETE", request["assignment_id"], b.VERSIONS["rbac"])
        return b.verify_revocation(transport, receipt, b.digest(request))
    proof = request.get("proof", {})
    expected_name = "revocation/" + b.digest(proof) + ".json"
    if request.get("blob_name") != expected_name or proof.get("bootstrap_receipt_sha256") != b.digest(receipt):
        raise b.Refused("Proof or protected content address changed")
    fresh = b.verify_revocation(transport, receipt, proof.get("source_request_sha256"))
    for field in ("tenant_id", "subscription_id", "enrollment_identity_id", "enrollment_client_id", "enrollment_principal_id",
                  "secret_scope", "removed_assignment_id", "principal_ids_checked", "remaining_secret_read_assignment_ids"):
        if fresh.get(field) != proof.get(field):
            raise b.Refused("Revocation authority changed since proof review")
    artifacts = receipt["artifact_storage"]
    storage_id = receipt["resource_groups"]["bootstrap"]["id"] + "/providers/Microsoft.Storage/storageAccounts/" + artifacts["account_name"]
    policy_id = storage_id + "/blobServices/default/containers/" + artifacts["proof_container"] + "/immutabilityPolicies/default"
    policy = transport.request("GET", policy_id, b.VERSIONS["storage"])
    properties = (policy or {}).get("properties", {})
    if properties.get("state") != "Locked" or properties.get("immutabilityPeriodSinceCreationInDays", 0) < 1:
        raise b.Refused("Proof container has no locked retention policy")
    # Only this fixed Azure CLI verb can cross the data-plane write boundary.
    # Body is nonsecret, exact reviewed content; no bearer token is requested.
    if not transport.write:
        raise b.Refused("Read-only transport forbids proof publication")
    transport.command(["storage", "blob", "upload", "--auth-mode", "login", "--account-name", artifacts["account_name"],
        "--container-name", artifacts["proof_container"], "--name", expected_name, "--data", b.canonical(proof),
        "--content-type", "application/json", "--overwrite", "false", "--if-none-match", "*"])
    return {"schema_version": 1, "kind": "protected-revocation-proof-location", "account_name": artifacts["account_name"],
        "container_name": artifacts["proof_container"], "blob_name": expected_name, "proof_sha256": b.digest(proof),
        "proof_request_sha256": b.digest(request), "runner_activation_authorized": False,
        "next": "Independent activation verifier must authenticate to this fixed origin, check target/age/permissions and recheck live revocation; general jobs remain disabled"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("bootstrap_receipt", type=Path)
    parser.add_argument("--ticket", required=True)
    parser.add_argument("--request", type=Path)
    parser.add_argument("--publish", action="store_true")
    parser.add_argument("--revocation-request-sha256")
    parser.add_argument("--execute", type=Path)
    parser.add_argument("--administrator-session", action="store_true")
    parser.add_argument("--confirm-request-sha256")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        config = b.validate_manifest(json.loads(args.manifest.read_text()))
        receipt = json.loads(args.bootstrap_receipt.read_text())
        if args.execute:
            if not args.administrator_session or not args.output or not args.confirm_request_sha256:
                raise b.Refused("Administrator session, exact request SHA256 and private output path required")
            if not Path(__file__).resolve().is_relative_to((Path.home() / "source" / "scripts").resolve()):
                raise b.Refused("Review and stage under ~/source/scripts before separate administrator execution")
            result = execute(b.Azure(write=True), config, receipt, json.loads(args.execute.read_text()), args.confirm_request_sha256, args.ticket)
            b.write_private(args.output, result)
            print("Administrator operation verified. ARC activation remains unauthorized.")
        else:
            request = make_request(b.Azure(), config, receipt, args.ticket, args.publish, args.revocation_request_sha256)
            if args.request:
                b.write_private(args.request, request)
            print(json.dumps({"mode": "read-only", "kind": request["kind"], "request_sha256": b.digest(request), "saved": bool(args.request)}, indent=2))
        return 0
    except (b.Refused, OSError, KeyError, ValueError, subprocess.TimeoutExpired) as exc:
        print("REFUSED: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

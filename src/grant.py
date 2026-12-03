#!/usr/bin/env python3
# BLAST RADIUS: subscription
# Scope: One fixed secret-scoped enrollment read assignment in the owned bootstrap vault; no secret data plane access.
# TICKET: The same real administrator change reference is required for request and exact-digest execution.
"""Separately reviewed post-seed secret-read grant; default mode is GET-only."""
import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

import bootstrap as b
import revoke


def source_digest():
    return b.digest({path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                     for path in (Path(__file__), Path(b.__file__), Path(revoke.__file__))})


def operation(receipt):
    return {"method": "PUT", "id": receipt["vault"]["enrollment_secret_assignment_id"],
        "api_version": b.VERSIONS["rbac"], "owned": False,
        "body": {"properties": {"roleDefinitionId": "/subscriptions/" + receipt["subscription_id"] + "/providers/Microsoft.Authorization/roleDefinitions/" + b.ROLES["secret_user"],
            "principalId": receipt["identities"]["enrollment"]["principal_id"], "principalType": "ServicePrincipal"}}}


def check_private_vault(transport, receipt):
    vault = transport.request("GET", receipt["vault"]["id"], b.VERSIONS["vault"])
    properties = (vault or {}).get("properties", {})
    if properties.get("enableRbacAuthorization") is not True:
        raise b.Refused("Enrollment grant requires the expected RBAC vault")
    if properties.get("publicNetworkAccess") != "Disabled":
        raise b.Refused("Post-seed enrollment read requires vault publicNetworkAccess Disabled; seeding must use the private recovery path")


def make_request(transport, config, receipt, ticket, secret_version, seed_confirmed):
    ticket = b.valid_ticket(ticket)
    b.account_matches(transport, config)
    revoke.check_receipt(transport, config, receipt)
    if not ticket.strip() or not seed_confirmed or not re.fullmatch(r"[a-f0-9]{32}", secret_version or ""):
        raise b.Refused("Real ticket, explicit administrator seed-complete confirmation and exact 32-hex secret version required")
    check_private_vault(transport, receipt)
    op = operation(receipt)
    actual = transport.request("GET", op["id"], op["api_version"])
    if actual is not None and not b.subset(op["body"], actual):
        raise b.Refused("Existing enrollment assignment has different authority")
    if actual is None:
        # Reject unexpected inherited/group secret access before adding the
        # single controlled temporary grant. No secret value is requested.
        b.verify_revocation(transport, receipt, b.digest(receipt))
    return {"schema_version": 1, "kind": "grant-enrollment-secret-read", "ticket": ticket,
        "created_at": b.utcnow(), "expires_at": (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=15)).isoformat(),
        "manifest_sha256": b.digest(config), "receipt_sha256": b.digest(receipt), "source_sha256": source_digest(),
        "administrator_confirms_secret_seeded": True, "secret_version": secret_version,
        "secret_version_uri": receipt["vault"]["uri"] + "secrets/" + receipt["vault"]["arc_secret_name"] + "/" + secret_version,
        "operation": op, "observed_sha256": b.digest(actual), "action": "create" if actual is None else "skip"}


def execute(transport, config, receipt, request, confirmation, ticket):
    b.valid_ticket(ticket)
    if b.digest(request) != confirmation or request.get("ticket") != ticket:
        raise b.Refused("Exact reviewed request SHA256 and same ticket required")
    if request.get("schema_version") != 1 or request.get("kind") != "grant-enrollment-secret-read":
        raise b.Refused("Unsupported post-seed grant request")
    if request.get("manifest_sha256") != b.digest(config) or request.get("receipt_sha256") != b.digest(receipt) or request.get("source_sha256") != source_digest():
        raise b.Refused("Source, target manifest or receipt changed")
    expiry = dt.datetime.fromisoformat(request["expires_at"])
    if expiry.tzinfo is None or expiry <= dt.datetime.now(dt.timezone.utc):
        raise b.Refused("Post-seed grant request expired")
    b.account_matches(transport, config, administrator=True)
    revoke.check_receipt(transport, config, receipt)
    check_private_vault(transport, receipt)
    expected = operation(receipt)
    if request.get("operation") != expected or request.get("action") not in ("create", "skip"):
        raise b.Refused("Secret-read widening or arbitrary operation forbidden")
    if request.get("administrator_confirms_secret_seeded") is not True or not re.fullmatch(r"[a-f0-9]{32}", request.get("secret_version", "")):
        raise b.Refused("Administrator must explicitly confirm the exact seeded secret version")
    uri = receipt["vault"]["uri"] + "secrets/" + receipt["vault"]["arc_secret_name"] + "/" + request["secret_version"]
    if request.get("secret_version_uri") != uri:
        raise b.Refused("Seeded secret target changed")
    actual = transport.request("GET", expected["id"], expected["api_version"])
    if b.digest(actual) != request.get("observed_sha256"):
        raise b.Refused("Enrollment role assignment changed since review")
    if request["action"] != ("create" if actual is None else "skip"):
        raise b.Refused("Requested action does not match the reviewed assignment snapshot")
    if actual is None:
        b.verify_revocation(transport, receipt, b.digest(receipt))
        transport.request("PUT", expected["id"], expected["api_version"], expected["body"], {"If-None-Match": "*"})
        b.wait_ready(transport, expected, expected["body"])
    return {"schema_version": 1, "kind": "temporary-enrollment-secret-read", "request_sha256": b.digest(request),
        "bootstrap_receipt_sha256": b.digest(receipt), "tenant_id": receipt["tenant_id"], "subscription_id": receipt["subscription_id"],
        "enrollment_identity_id": receipt["identities"]["enrollment"]["id"], "assignment_id": expected["id"],
        "secret_version": request["secret_version"], "secret_version_uri": uri,
        "administrator_confirms_secret_seeded": True, "verified_at": b.utcnow(), "runner_activation_authorized": False,
        "next": "Enroll at maxRunners:0; mandatory reviewed revocation and protected proof before one controlled runner"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("bootstrap_receipt", type=Path)
    parser.add_argument("--ticket", required=True)
    parser.add_argument("--secret-version")
    parser.add_argument("--administrator-confirms-secret-seeded", action="store_true")
    parser.add_argument("--request", type=Path)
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
                raise b.Refused("Administrator session, exact request SHA256 and private output required")
            if not Path(__file__).resolve().is_relative_to((Path.home() / "source" / "scripts").resolve()):
                raise b.Refused("Review and stage under ~/source/scripts before separate administrator execution")
            result = execute(b.Azure(write=True), config, receipt, json.loads(args.execute.read_text()), args.confirm_request_sha256, args.ticket)
            b.write_private(args.output, result)
            print("Temporary secret-scoped grant verified; ARC remains at zero runners until revocation.")
        else:
            request = make_request(b.Azure(), config, receipt, args.ticket, args.secret_version, args.administrator_confirms_secret_seeded)
            if args.request:
                b.write_private(args.request, request)
            print(json.dumps({"mode": "read-only", "kind": request["kind"], "request_sha256": b.digest(request), "saved": bool(args.request)}, indent=2))
        return 0
    except (b.Refused, OSError, KeyError, ValueError, subprocess.TimeoutExpired) as exc:
        print("REFUSED: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

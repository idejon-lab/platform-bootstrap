# BLAST RADIUS: In-memory mocks and temporary files only; tests never contact Azure or GitHub.
# TICKET: Source validation only; no administrator mutation ticket applies.
import copy
import datetime as dt
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import bootstrap as b
import grant
import revoke


def config():
    # Synthetic UUIDs; never loaded from a developer's private installation file.
    return {"schema_version": 1, "project": "idejon-lab", "azure": {
        "workforce_tenant_id": "11111111-1111-4111-8111-111111111111",
        "subscription_id": "22222222-2222-4222-8222-222222222222",
        "administrator_object_ids": ["33333333-3333-4333-8333-333333333333"], "region": "northcentralus"},
        "github": {"owner": "idejon-lab", "default_branch": "main", "foundation_repository": "platform-configs",
            "owner_id": "123", "foundation_repository_id": "456", "runner_execution_repository_id": "789",
            "approval_repository": "platform-configs", "runner_execution_repository": "platform-execution", "runner_execution_visibility": "private"},
        "state": {"bootstrap": {"resource_group_name": "rg-idejon-lab-bootstrap", "storage_account_name": None,
            "container_name": "foundation-state", "shared_key_enabled": False, "anonymous_access_enabled": False},
            "plans": {"container_name": "deployment-plans"}, "approval_receipts": {"container_name": "deployment-approvals"}},
        "recovery": {"operator_public_cidrs": ["8.8.8.8/32"]}}


class FakeAzure:
    def __init__(self, cfg=None):
        self.cfg = cfg or config()
        self.objects = {}
        self.calls = []
        self.write = True
        self.groups = []
        self.assignments = []
        self.deny_groups = False
        self.commands = []

    def account(self):
        return {"id": self.cfg["azure"]["subscription_id"], "tenantId": self.cfg["azure"]["workforce_tenant_id"], "user": {"type": "user"}}

    def request(self, method, resource_id, api_version=None, body=None, headers=None):
        self.calls.append((method, resource_id, body, headers))
        if resource_id == "https://graph.microsoft.com/v1.0/me?$select=id":
            return {"id": self.cfg["azure"]["administrator_object_ids"][0]}
        if method == "GET":
            return copy.deepcopy(self.objects.get(resource_id))
        if method == "PUT":
            if resource_id in self.objects:
                raise b.Refused("Mock conditional creation refused overwrite")
            value = copy.deepcopy(body)
            if "/userAssignedIdentities/" in resource_id and "/" not in resource_id.split("/userAssignedIdentities/", 1)[1]:
                value["properties"] = {"principalId": str(uuid.uuid5(uuid.NAMESPACE_URL, resource_id + "principal")),
                    "clientId": str(uuid.uuid5(uuid.NAMESPACE_URL, resource_id + "client"))}
            if "/immutabilityPolicies/" in resource_id:
                value["properties"]["state"] = "Unlocked"
                value["etag"] = "mock-etag"
            self.objects[resource_id] = value
            return copy.deepcopy(value)
        if method == "POST" and resource_id.endswith("/lock"):
            self.objects[resource_id.removesuffix("/lock")]["properties"]["state"] = "Locked"
            return {}
        if method == "DELETE":
            self.objects.pop(resource_id, None)
            return {}
        raise AssertionError((method, resource_id))

    def paged(self, url):
        if "graph.microsoft.com" in url:
            if self.deny_groups:
                raise b.Refused("Graph denied")
            return copy.deepcopy(self.groups)
        return copy.deepcopy(self.assignments)

    def command(self, args):
        self.commands.append(args)
        return {}


class BootstrapTests(unittest.TestCase):
    def test_lifecycle_float_days_are_equivalent_but_policy_changes_refused(self):
        cfg = config()
        resources, _ = b.desired(cfg)
        resource = next(r for r in resources if r['id'].endswith('/managementPolicies/default'))
        actual = copy.deepcopy(resource['body'])
        actions = actual['properties']['policy']['rules'][0]['definition']['actions']
        for kind, field in [('baseBlob', 'daysAfterModificationGreaterThan'),
                            ('snapshot', 'daysAfterCreationGreaterThan'),
                            ('version', 'daysAfterCreationGreaterThan')]:
            actions[kind]['delete'][field] = 1.0
        self.assertTrue(b.subset(resource['body'], actual))
        transport = FakeAzure(cfg)
        transport.objects[resource['id']] = actual
        b.wait_ready(transport, resource, resource['body'], attempts=1)
        request = b.make_request(cfg, transport, 'lab-float-regression')
        self.assertEqual(next(o for o in request['operations'] if o['id'] == resource['id'])['action'], 'skip')
        for value in (2.0, 1.5, True, '1'):
            actions['baseBlob']['delete']['daysAfterModificationGreaterThan'] = value
            with self.subTest(value=value), self.assertRaises(b.Refused):
                b.make_request(cfg, transport, 'lab-float-regression')
        actions['baseBlob']['delete']['daysAfterModificationGreaterThan'] = 1.0
        actual['properties']['policy']['rules'].append(copy.deepcopy(actual['properties']['policy']['rules'][0]))
        with self.assertRaises(b.Refused):
            b.make_request(cfg, transport, 'lab-float-regression')

    def setUp(self):
        self.cfg = config()
        self.azure = FakeAzure(self.cfg)

    def plan(self):
        return b.make_request(self.cfg, self.azure, "LAB-TEST-1")

    def apply_mock(self):
        request = self.plan()
        receipt = b.execute_request(request, self.cfg, self.azure, b.digest(request), "LAB-TEST-1", True)
        return receipt

    def grant_mock(self, receipt):
        request = grant.make_request(self.azure, self.cfg, receipt, "LAB-GRANT", "a" * 32, True)
        return grant.execute(self.azure, self.cfg, receipt, request, b.digest(request), "LAB-GRANT")

    def test_default_planning_only_gets_and_exact_federation(self):
        request = self.plan()
        self.assertTrue(all(call[0] == "GET" for call in self.azure.calls))
        fics = [op for op in request["operations"] if "/federatedIdentityCredentials/" in op["id"]]
        self.assertEqual(5, len(fics))
        subjects = {op["body"]["properties"]["subject"] for op in fics}
        self.assertIn("repo:idejon-lab@123/platform-configs@456:environment:foundation-approve", subjects)
        self.assertIn("repo:idejon-lab@123/platform-configs@456:environment:foundation-apply", subjects)
        self.assertIn("repo:idejon-lab/platform-execution:ref:refs/heads/main", subjects)
        self.assertFalse(any("*" in sub for sub in subjects))

    def test_environment_identity_is_confined_to_its_group_and_private_state(self):
        resources, receipt = b.desired(config())
        env = receipt["environments"]["dev01"]
        self.assertNotIn("dev01", receipt["identities"])  # existing receipts stay valid
        principal = env["identity"]["principal_id"]
        roles = [r for r in resources if "/roleAssignments/" in r["id"] and r["body"]["properties"]["principalId"] == principal]
        contributor = [r["id"] for r in roles if r["body"]["properties"]["roleDefinitionId"].endswith(b.ROLES["contributor"])]
        self.assertEqual(1, len(contributor))
        self.assertTrue(contributor[0].startswith(env["resource_group"]["id"] + "/providers/Microsoft.Authorization/"))
        self.assertFalse([r for r in roles if "/vaults/" in r["id"] or "/containers/foundation-state/" in r["id"]])
        account = next(r for r in resources if r["id"] == env["state"]["storage_account_id"])
        self.assertEqual("Disabled", account["body"]["properties"]["publicNetworkAccess"])
        self.assertFalse(account["body"]["properties"]["allowSharedKeyAccess"])
        subject = next(r for r in resources if r["id"].endswith("id-idejon-lab-dev01/federatedIdentityCredentials/github"))
        self.assertEqual("repo:idejon-lab@123/platform-execution@789:ref:refs/heads/main", subject["body"]["properties"]["subject"])

    def test_readonly_transport_cannot_put(self):
        with mock.patch("subprocess.run") as process:
            with self.assertRaises(b.Refused):
                b.Azure().request("PUT", "/subscriptions/example", "2022-04-01", {})
            process.assert_not_called()

    def test_unknown_owner_never_adopted(self):
        resources, _ = b.desired(self.cfg)
        self.azure.objects[resources[0]["id"]] = {"location": "northcentralus", "tags": {"project": "someone-else"}}
        with self.assertRaisesRegex(b.Refused, "ownership"):
            self.plan()
        self.assertFalse(any(call[0] != "GET" for call in self.azure.calls))

    def test_manifest_requires_safe_wireguard_recovery_allowlist(self):
        for ranges in ([], ["0.0.0.0/0"], ["10.0.0.0/24"], ["8.8.8.0/23"]):
            self.cfg["recovery"]["operator_public_cidrs"] = ranges
            with self.assertRaises(b.Refused):
                b.desired(self.cfg)

    def test_vault_public_access_is_disabled_from_creation(self):
        resources, receipt = b.desired(self.cfg)
        vault = next(op["body"]["properties"] for op in resources if op["id"] == receipt["vault"]["id"])
        self.assertEqual("Disabled", vault["publicNetworkAccess"])
        self.assertEqual({"bypass": "None", "defaultAction": "Deny", "ipRules": [], "virtualNetworkRules": []}, vault["networkAcls"])

    def test_placeholder_ticket_refused(self):
        for ticket in ("", "YOUR-CHANGE-REFERENCE", "TBD", "<ticket>"):
            with self.assertRaises(b.Refused):
                b.make_request(self.cfg, self.azure, ticket)

    def test_narrow_scope_and_approval_write_separation(self):
        resources, receipt = b.desired(self.cfg)
        roles = [op for op in resources if "/roleAssignments/" in op["id"]]
        contributor = [op for op in roles if op["body"]["properties"]["roleDefinitionId"].endswith(b.ROLES["contributor"])]
        scopes = sorted(op["id"].split("/providers/Microsoft.Authorization/")[0] for op in contributor)
        self.assertEqual(sorted([receipt["resource_groups"]["management"]["id"],
                                 receipt["environments"]["dev01"]["resource_group"]["id"]]), scopes)
        approval_roles = [op for op in roles if "/containers/deployment-approvals/" in op["id"]]
        private_ref = receipt["identities"]["private_executor"]["principal_id"]
        private_approval = [op for op in approval_roles if op["body"]["properties"]["principalId"] == private_ref]
        self.assertEqual(1, len(private_approval))
        self.assertTrue(private_approval[0]["body"]["properties"]["roleDefinitionId"].endswith(b.ROLES["blob_reader"]))
        self.assertFalse(any(op["id"].endswith("/secrets/arc-github-app") for op in resources))

    def test_exact_confirmation_source_and_arbitrary_mutations_rejected(self):
        request = self.plan()
        with self.assertRaisesRegex(b.Refused, "Exact"):
            b.execute_request(request, self.cfg, self.azure, "bad", "LAB-TEST-1", True)
        altered = copy.deepcopy(request)
        altered["operations"][0]["id"] = "/subscriptions/elsewhere/resourceGroups/x"
        with self.assertRaisesRegex(b.Refused, "Arbitrary"):
            b.verify_request(altered, self.cfg, b.digest(altered), "LAB-TEST-1")
        altered = copy.deepcopy(request)
        altered["source_sha256"] = "changed"
        with self.assertRaisesRegex(b.Refused, "source changed"):
            b.verify_request(altered, self.cfg, b.digest(altered), "LAB-TEST-1")

    def test_expiry_and_immutable_lock_require_explicit_review(self):
        request = self.plan()
        with self.assertRaisesRegex(b.Refused, "irreversible"):
            b.execute_request(request, self.cfg, self.azure, b.digest(request), "LAB-TEST-1")
        request["expires_at"] = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=1)).isoformat()
        with self.assertRaisesRegex(b.Refused, "expired"):
            b.verify_request(request, self.cfg, b.digest(request), "LAB-TEST-1")

    def test_drift_before_execution_writes_nothing(self):
        request = self.plan()
        first = request["operations"][0]
        self.azure.objects[first["id"]] = copy.deepcopy(first["body"])
        with self.assertRaisesRegex(b.Refused, "changed since review"):
            b.execute_request(request, self.cfg, self.azure, b.digest(request), "LAB-TEST-1", True)
        self.assertFalse(any(call[0] != "GET" for call in self.azure.calls))

    def test_mock_creation_followed_by_noop_replan(self):
        receipt = self.apply_mock()
        self.assertTrue(receipt["replay_protection_verified"])
        self.assertFalse(receipt["runner_activation_authorized"])
        self.assertTrue(all(isinstance(item["client_id"], str) for item in receipt["identities"].values()))
        before = len(self.azure.calls)
        request = self.plan()
        self.assertTrue(all(op["action"] == "skip" for op in request["operations"]))
        self.assertTrue(all(call[0] == "GET" for call in self.azure.calls[before:]))

    def test_private_output_is_0600_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "receipt.json"
            b.write_private(path, {"not_a_secret": True})
            self.assertEqual(0o600, path.stat().st_mode & 0o777)
            with self.assertRaises(FileExistsError):
                b.write_private(path, {})

    def test_revocation_refuses_present_direct_assignment(self):
        receipt = self.apply_mock()
        self.grant_mock(receipt)
        with self.assertRaisesRegex(b.Refused, "still exists"):
            b.verify_revocation(self.azure, receipt, "a" * 64)

    def test_revocation_checks_group_inheritance_and_custom_permissions(self):
        receipt = self.apply_mock()
        self.azure.groups = [{"id": "44444444-4444-4444-8444-444444444444"}]
        role = "/subscriptions/" + receipt["subscription_id"] + "/providers/Microsoft.Authorization/roleDefinitions/custom"
        self.azure.objects[role] = {"properties": {"permissions": [{"actions": ["Microsoft.Authorization/*/write"], "dataActions": []}]}}
        self.azure.assignments = [{"id": "inherited-group-assignment", "properties": {"principalId": self.azure.groups[0]["id"], "roleDefinitionId": role}}]
        with self.assertRaisesRegex(b.Refused, "inherited/group"):
            b.verify_revocation(self.azure, receipt, "a" * 64)
        self.azure.assignments = []
        report = b.verify_revocation(self.azure, receipt, "a" * 64)
        self.assertTrue(report["verified"])
        self.assertEqual(2, len(report["principal_ids_checked"]))
        self.assertFalse(report["runner_activation_authorized"])
        self.azure.deny_groups = True
        with self.assertRaises(b.Refused):
            b.verify_revocation(self.azure, receipt, "a" * 64)

    def test_access_policy_vault_and_missing_role_definition_fail_closed(self):
        receipt = self.apply_mock()
        self.azure.objects[receipt["vault"]["id"]]["properties"]["enableRbacAuthorization"] = False
        with self.assertRaisesRegex(b.Refused, "access-policy"):
            b.verify_revocation(self.azure, receipt, "a" * 64)
        with self.assertRaises(b.Refused):
            b.sensitive_permissions({})

    def test_revocation_and_protected_publication_are_separate_reviewed_requests(self):
        receipt = self.apply_mock()
        self.grant_mock(receipt)
        req = revoke.make_request(self.azure, self.cfg, receipt, "LAB-REVOKE")
        report = revoke.execute(self.azure, self.cfg, receipt, req, b.digest(req), "LAB-REVOKE")
        self.assertTrue(report["verified"])
        self.assertEqual([], self.azure.commands)
        publish = revoke.make_request(self.azure, self.cfg, receipt, "LAB-PROOF", True, b.digest(req))
        location = revoke.execute(self.azure, self.cfg, receipt, publish, b.digest(publish), "LAB-PROOF")
        self.assertFalse(location["runner_activation_authorized"])
        self.assertEqual(1, len(self.azure.commands))
        command = self.azure.commands[0]
        self.assertEqual(["storage", "blob", "upload"], command[:3])
        self.assertIn("--if-none-match", command)
        self.assertEqual("bootstrap-proofs", command[command.index("--container-name") + 1])

    def test_bootstrap_has_no_secret_read_until_separately_confirmed_seed_grant(self):
        receipt = self.apply_mock()
        assignment = receipt["vault"]["enrollment_secret_assignment_id"]
        self.assertNotIn(assignment, self.azure.objects)
        for confirmed, version in ((False, "a" * 32), (True, ""), (True, "latest")):
            with self.assertRaises(b.Refused):
                grant.make_request(self.azure, self.cfg, receipt, "LAB-GRANT", version, confirmed)
        request = grant.make_request(self.azure, self.cfg, receipt, "LAB-GRANT", "a" * 32, True)
        self.assertNotIn(assignment, self.azure.objects)
        self.assertTrue(request["administrator_confirms_secret_seeded"])
        result = grant.execute(self.azure, self.cfg, receipt, request, b.digest(request), "LAB-GRANT")
        self.assertIn(assignment, self.azure.objects)
        self.assertEqual("a" * 32, result["secret_version"])
        self.assertFalse(result["runner_activation_authorized"])
        request2 = grant.make_request(self.azure, self.cfg, receipt, "LAB-GRANT", "a" * 32, True)
        self.assertEqual("skip", request2["action"])
        # No value-returning data-plane calls, including during grant verification.
        self.assertFalse(any(call[1].startswith("https://") and "graph.microsoft.com" not in call[1] for call in self.azure.calls))

    def test_postseed_grant_cannot_widen_to_vault_or_substitute_secret(self):
        receipt = self.apply_mock()
        request = grant.make_request(self.azure, self.cfg, receipt, "LAB-GRANT", "a" * 32, True)
        request["operation"]["id"] = receipt["vault"]["id"] + "/providers/Microsoft.Authorization/roleAssignments/other"
        with self.assertRaisesRegex(b.Refused, "widening"):
            grant.execute(self.azure, self.cfg, receipt, request, b.digest(request), "LAB-GRANT")

    def test_postseed_grant_requires_private_vault_at_plan_and_execution(self):
        receipt = self.apply_mock()
        request = grant.make_request(self.azure, self.cfg, receipt, "LAB-GRANT", "a" * 32, True)
        self.azure.objects[receipt["vault"]["id"]]["properties"]["publicNetworkAccess"] = "Enabled"
        with self.assertRaisesRegex(b.Refused, "publicNetworkAccess Disabled"):
            grant.make_request(self.azure, self.cfg, receipt, "LAB-GRANT", "a" * 32, True)
        before = len(self.azure.calls)
        with self.assertRaisesRegex(b.Refused, "publicNetworkAccess Disabled"):
            grant.execute(self.azure, self.cfg, receipt, request, b.digest(request), "LAB-GRANT")
        self.assertTrue(all(call[0] == "GET" for call in self.azure.calls[before:]))

    def test_no_tenant_write_or_secret_payload_in_requests(self):
        request = self.plan()
        for operation in request["operations"]:
            self.assertTrue(operation["id"].startswith("/subscriptions/" + self.cfg["azure"]["subscription_id"] + "/resourceGroups/"))
        serialized = b.canonical(request)
        for key in ("client_secret", "access_token", "private_key", "account_key"):
            self.assertNotIn(key, serialized)


if __name__ == "__main__":
    unittest.main()

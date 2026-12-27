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
        transport.objects[b.desired(cfg)[1]['peering_grants']['management_virtual_network']['id']] = {'name': b.MANAGEMENT_VNET}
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
        # The foundation creates the management VNet; planning needs it to exist.
        self.management_vnet = b.desired(self.cfg)[1]["peering_grants"]["management_virtual_network"]["id"]
        self.azure.objects[self.management_vnet] = {"name": b.MANAGEMENT_VNET}
        # It also creates the private-endpoints subnet and the private DNS zones the session grants name.
        self.session_targets = {key: target["id"] for key, target in
                                b.desired(self.cfg)[1]["session_grants"]["foundation_targets"].items()}
        for target in self.session_targets.values():
            self.azure.objects[target] = {"name": target.rsplit("/", 1)[1]}

    def session(self, request):
        return request["receipt_template"]["session_grants"]

    def test_peering_role_has_only_remote_peer_action_and_narrow_scopes(self):
        resources, receipt = b.desired(config())
        sub = "/subscriptions/" + self.cfg["azure"]["subscription_id"]
        role_id = receipt["peering_grants"]["role_definition"]["id"]
        operation_id = receipt["peering_grants"]["role_definition"]["operation_id"]
        self.assertTrue(role_id.startswith(sub + "/providers/Microsoft.Authorization/roleDefinitions/"))
        self.assertTrue(operation_id.startswith(receipt["resource_groups"]["management"]["id"] + "/providers/Microsoft.Authorization/roleDefinitions/"))
        self.assertEqual(role_id.rsplit("/", 1)[1], operation_id.rsplit("/", 1)[1])
        role_index = next(i for i, r in enumerate(resources) if r["id"] == operation_id)
        props = resources[role_index]["body"]["properties"]
        self.assertEqual("idejon-lab-vnet-remote-peer", props["roleName"])
        self.assertEqual("CustomRole", props["type"])
        self.assertIn("remote side of a peering only", props["description"])
        self.assertEqual([{"actions": ["Microsoft.Network/virtualNetworks/peer/action"], "notActions": [],
                           "dataActions": [], "notDataActions": []}], props["permissions"])
        self.assertEqual(sorted([receipt["resource_groups"]["management"]["id"],
                                 receipt["environments"]["dev01"]["resource_group"]["id"]]),
                         sorted(props["assignableScopes"]))
        grants = [i for i, r in enumerate(resources) if r["body"].get("properties", {}).get("roleDefinitionId") == role_id]
        self.assertEqual(2, len(grants))
        self.assertTrue(all(i > role_index for i in grants))  # definition is created before any assignment

    def test_peering_assignments_have_exact_principal_role_and_scope(self):
        resources, receipt = b.desired(config())
        role_id = receipt["peering_grants"]["role_definition"]["id"]
        dev = receipt["environments"]["dev01"]
        by_id = {r["id"]: r for r in resources}
        identity_grant = by_id[dev["peering"]["identity_assignment_id"]]
        self.assertEqual(role_id, identity_grant["body"]["properties"]["roleDefinitionId"])
        self.assertEqual(dev["identity"]["principal_id"], identity_grant["body"]["properties"]["principalId"])
        self.assertEqual(self.management_vnet, identity_grant["id"].split("/providers/Microsoft.Authorization/")[0])
        apply_grant = by_id[dev["peering"]["foundation_apply_assignment_id"]]
        self.assertEqual(role_id, apply_grant["body"]["properties"]["roleDefinitionId"])
        self.assertEqual(receipt["identities"]["foundation_apply"]["principal_id"], apply_grant["body"]["properties"]["principalId"])
        self.assertEqual(dev["resource_group"]["id"], apply_grant["id"].split("/providers/Microsoft.Authorization/")[0])
        self.assertEqual(receipt["peering_grants"]["management_virtual_network"]["id"], self.management_vnet)
        self.assertTrue(self.management_vnet.endswith("/resourceGroups/rg-idejon-lab-management/providers/Microsoft.Network/virtualNetworks/vnet-idejon-lab-management"))

    def test_peering_grant_never_subscription_scope_or_builtin_network_role(self):
        resources, receipt = b.desired(config())
        sub = "/subscriptions/" + self.cfg["azure"]["subscription_id"]
        assignments = [r for r in resources if "/providers/Microsoft.Authorization/roleAssignments/" in r["id"]]
        self.assertFalse([r for r in assignments if r["id"].split("/providers/Microsoft.Authorization/")[0] == sub])
        peer_assignments = [r for r in assignments if r["body"]["properties"]["roleDefinitionId"] == receipt["peering_grants"]["role_definition"]["id"]]
        self.assertEqual(2, len(peer_assignments))
        self.assertFalse([r for r in peer_assignments if r["body"]["properties"]["roleDefinitionId"].endswith("4d97b98b-1d4f-4787-a291-c67834d212e7")])
        self.assertEqual(1, len([r for r in assignments if r["id"].startswith(self.management_vnet + "/providers/")]))

    def test_present_management_vnet_creates_its_assignment(self):
        request = self.plan()
        self.assertTrue(request["management_vnet_present"])
        self.assertFalse([op for op in request["operations"] if op["action"] == "defer"])
        peering = request["receipt_template"]["environments"]["dev01"]["peering"]
        self.assertEqual("create", next(op["action"] for op in request["operations"] if op["id"] == peering["identity_assignment_id"]))
        self.assertFalse(peering["identity_grant_deferred"])
        self.assertTrue(request["receipt_template"]["peering_grants"]["management_virtual_network"]["present_at_review"])

    def test_deferred_assignment_is_not_written_while_other_resources_are(self):
        del self.azure.objects[self.management_vnet]
        request = self.plan()
        self.assertFalse(request["management_vnet_present"])
        peering = request["receipt_template"]["environments"]["dev01"]["peering"]
        deferred = [op["id"] for op in request["operations"] if op["action"] == "defer"]
        subnet_grant = self.session(request)["assignment_ids"]["private_endpoints_subnet"]
        self.assertEqual([peering["identity_assignment_id"], subnet_grant], deferred)
        self.assertFalse(any(call[1] in deferred for call in self.azure.calls))  # not even read at plan time
        self.assertNotIn(self.session_targets["private_endpoints_subnet"], [call[1] for call in self.azure.calls])
        others = [op["action"] for op in request["operations"] if op["id"] not in deferred]
        self.assertTrue(others and all(action in ("create", "lock") for action in others))  # everything else plans normally
        self.assertTrue(peering["identity_grant_deferred"])
        self.assertFalse(request["receipt_template"]["peering_grants"]["management_virtual_network"]["present_at_review"])
        receipt = b.execute_request(request, self.cfg, self.azure, b.digest(request), "LAB-TEST-1", True)
        self.assertFalse(any(call[0] == "PUT" and call[1] in deferred for call in self.azure.calls))
        self.assertFalse([item for item in deferred if item in self.azure.objects])
        self.assertTrue(receipt["environments"]["dev01"]["peering"]["identity_grant_deferred"])
        self.assertIn(peering["foundation_apply_assignment_id"], self.azure.objects)

    def test_forged_defer_is_refused_outside_management_vnet_or_when_vnet_present(self):
        request = self.plan()
        forged = copy.deepcopy(request)
        forged["operations"][0]["action"] = "defer"  # bootstrap resource group, not under the VNet
        with self.assertRaisesRegex(b.Refused, "Invalid action"):
            b.verify_request(forged, self.cfg, b.digest(forged), "LAB-TEST-1")
        identity = request["receipt_template"]["environments"]["dev01"]["peering"]["identity_assignment_id"]
        forged = copy.deepcopy(request)
        next(op for op in forged["operations"] if op["id"] == identity)["action"] = "defer"  # VNet present
        with self.assertRaisesRegex(b.Refused, "Invalid action"):
            b.verify_request(forged, self.cfg, b.digest(forged), "LAB-TEST-1")

    def test_forged_create_under_absent_vnet_is_refused(self):
        del self.azure.objects[self.management_vnet]
        request = self.plan()
        identity = request["receipt_template"]["environments"]["dev01"]["peering"]["identity_assignment_id"]
        forged = copy.deepcopy(request)
        next(op for op in forged["operations"] if op["id"] == identity)["action"] = "create"
        with self.assertRaisesRegex(b.Refused, "Invalid action"):
            b.verify_request(forged, self.cfg, b.digest(forged), "LAB-TEST-1")
        forged = copy.deepcopy(request)
        forged["management_vnet_present"] = True  # flag and receipt must agree
        with self.assertRaisesRegex(b.Refused, "deviates"):
            b.verify_request(forged, self.cfg, b.digest(forged), "LAB-TEST-1")

    def test_vnet_appearing_after_review_refuses_execution_without_writes(self):
        del self.azure.objects[self.management_vnet]
        request = self.plan()
        self.azure.objects[self.management_vnet] = {"name": b.MANAGEMENT_VNET}
        self.azure.calls.clear()
        with self.assertRaisesRegex(b.Refused, "re-plan"):
            b.execute_request(request, self.cfg, self.azure, b.digest(request), "LAB-TEST-1", True)
        self.assertFalse(any(call[0] != "GET" for call in self.azure.calls))

    def test_vnet_removed_after_review_refuses_execution_without_writes(self):
        request = self.plan()
        del self.azure.objects[self.management_vnet]
        self.azure.calls.clear()
        with self.assertRaisesRegex(b.Refused, "re-plan"):
            b.execute_request(request, self.cfg, self.azure, b.digest(request), "LAB-TEST-1", True)
        self.assertFalse(any(call[0] != "GET" for call in self.azure.calls))

    def test_replan_after_deferred_execute_defers_again_and_skips_the_rest(self):
        del self.azure.objects[self.management_vnet]
        request = self.plan()
        b.execute_request(request, self.cfg, self.azure, b.digest(request), "LAB-TEST-1", True)
        again = self.plan()
        self.assertFalse(again["management_vnet_present"])
        deferred = [op["id"] for op in again["operations"] if op["action"] == "defer"]
        self.assertEqual([again["receipt_template"]["environments"]["dev01"]["peering"]["identity_assignment_id"],
                          self.session(again)["assignment_ids"]["private_endpoints_subnet"]], deferred)
        self.assertTrue(all(op["action"] == "skip" for op in again["operations"] if op["id"] not in deferred))

    def test_plan_after_vnet_appears_creates_exactly_the_deferred_assignments(self):
        del self.azure.objects[self.management_vnet]
        first = self.plan()
        b.execute_request(first, self.cfg, self.azure, b.digest(first), "LAB-TEST-1", True)
        self.azure.objects[self.management_vnet] = {"name": b.MANAGEMENT_VNET}
        request = self.plan()
        self.assertTrue(request["management_vnet_present"])
        creates = [op["id"] for op in request["operations"] if op["action"] == "create"]
        identity = request["receipt_template"]["environments"]["dev01"]["peering"]["identity_assignment_id"]
        self.assertEqual([identity, self.session(request)["assignment_ids"]["private_endpoints_subnet"]], creates)
        self.assertFalse([op for op in request["operations"] if op["action"] == "defer"])
        b.execute_request(request, self.cfg, self.azure, b.digest(request), "LAB-TEST-1", True)
        self.assertFalse(b.make_request(self.cfg, self.azure, "LAB-TEST-1")["receipt_template"]["environments"]["dev01"]["peering"]["identity_grant_deferred"])

    def test_drifted_role_definition_is_refused(self):
        request = self.plan()
        role_op = request["receipt_template"]["peering_grants"]["role_definition"]["operation_id"]
        body = next(op["body"] for op in request["operations"] if op["id"] == role_op)
        drifted = copy.deepcopy(body)
        drifted["properties"]["permissions"][0]["actions"].append("Microsoft.Network/virtualNetworks/read")
        self.azure.objects[role_op] = drifted
        with self.assertRaisesRegex(b.Refused, "drift"):
            self.plan()

    def test_missing_or_non_boolean_vnet_flag_is_refused(self):
        request = self.plan()
        for value in ("missing", "yes", 1):
            forged = copy.deepcopy(request)
            if value == "missing":
                del forged["management_vnet_present"]
            else:
                forged["management_vnet_present"] = value
            with self.subTest(value=value), self.assertRaisesRegex(b.Refused, "boolean"):
                b.verify_request(forged, self.cfg, b.digest(forged), "LAB-TEST-1")

    def test_role_definition_is_written_before_both_assignments(self):
        request = self.plan()
        b.execute_request(request, self.cfg, self.azure, b.digest(request), "LAB-TEST-1", True)
        writes = [call[1] for call in self.azure.calls if call[0] == "PUT"]
        peering = request["receipt_template"]["environments"]["dev01"]["peering"]
        role_op = request["receipt_template"]["peering_grants"]["role_definition"]["operation_id"]
        self.assertIn(role_op, writes)
        self.assertLess(writes.index(role_op), writes.index(peering["identity_assignment_id"]))
        self.assertLess(writes.index(role_op), writes.index(peering["foundation_apply_assignment_id"]))

    def test_no_operation_at_bare_subscription_scope(self):
        sub = "/subscriptions/" + self.cfg["azure"]["subscription_id"]
        resources, _ = b.desired(config())
        self.assertFalse([r["id"] for r in resources if r["id"].startswith(sub + "/providers/")])
        self.assertFalse([op["id"] for op in self.plan()["operations"] if op["id"].startswith(sub + "/providers/")])

    # ---- session private endpoint grants ----

    def test_session_roles_have_exact_actions_and_scopes(self):
        resources, receipt = b.desired(config())
        grants = receipt["session_grants"]
        mgmt, boot = receipt["resource_groups"]["management"]["id"], receipt["resource_groups"]["bootstrap"]["id"]
        by_id = {r["id"]: r for r in resources}
        expected = {
            "endpoints": ("idejon-lab-session-endpoints", [mgmt], [
                "Microsoft.Network/privateEndpoints/read", "Microsoft.Network/privateEndpoints/write",
                "Microsoft.Network/privateEndpoints/delete",
                "Microsoft.Network/privateEndpoints/privateDnsZoneGroups/read",
                "Microsoft.Network/privateEndpoints/privateDnsZoneGroups/write",
                "Microsoft.Network/privateEndpoints/privateDnsZoneGroups/delete",
                "Microsoft.Network/networkInterfaces/read", "Microsoft.Resources/subscriptions/resourceGroups/read"]),
            "link": ("idejon-lab-session-link", [mgmt, boot], [
                "Microsoft.Network/virtualNetworks/subnets/read", "Microsoft.Network/virtualNetworks/subnets/join/action",
                "Microsoft.Network/privateDnsZones/read", "Microsoft.Network/privateDnsZones/join/action",
                "Microsoft.KeyVault/vaults/read", "Microsoft.KeyVault/vaults/PrivateEndpointConnectionsApproval/action",
                "Microsoft.Storage/storageAccounts/read",
                "Microsoft.Storage/storageAccounts/PrivateEndpointConnectionsApproval/action"]),
            "foundry": ("idejon-lab-session-foundry", [receipt["environments"]["dev01"]["resource_group"]["id"]], [
                "Microsoft.CognitiveServices/accounts/read",
                "Microsoft.CognitiveServices/accounts/privateEndpointConnections/read",
                "Microsoft.CognitiveServices/accounts/privateEndpointConnectionsApproval/action"]),
        }
        self.assertEqual(set(expected), set(grants["role_definitions"]))
        for key, (name, scopes, actions) in expected.items():
            role = grants["role_definitions"][key]
            self.assertEqual(name, role["name"])
            # Written at its first assignable scope.
            self.assertTrue(role["operation_id"].startswith(scopes[0] + "/providers/Microsoft.Authorization/roleDefinitions/"))
            self.assertEqual("/subscriptions/" + self.cfg["azure"]["subscription_id"]
                             + "/providers/Microsoft.Authorization/roleDefinitions/" + role["operation_id"].rsplit("/", 1)[1], role["id"])
            props = by_id[role["operation_id"]]["body"]["properties"]
            self.assertEqual("CustomRole", props["type"])
            self.assertEqual(name, props["roleName"])
            self.assertEqual([{"actions": actions, "notActions": [], "dataActions": [], "notDataActions": []}], props["permissions"])
            self.assertEqual(scopes, props["assignableScopes"])
            self.assertFalse([action for action in actions if "*" in action])
        self.assertEqual(4, len({grants["role_definitions"]["endpoints"]["id"], grants["role_definitions"]["link"]["id"],
                                 grants["role_definitions"]["foundry"]["id"], receipt["peering_grants"]["role_definition"]["id"]}))

    def test_roles_applied_before_the_foundry_change_are_unchanged(self):
        # An applied role definition is never modified (drift is refused), so these bodies must stay byte-identical.
        resources, receipt = b.desired(config())
        roles = receipt["session_grants"]["role_definitions"]
        digests = {key: b.digest(next(r for r in resources if r["id"] == roles[key]["operation_id"])["body"])
                   for key in ("endpoints", "link")}
        self.assertEqual({"endpoints": "bd9a046b384ae5fe42411cd7244dce5e8228782cbc068a03cdfaaa30456b4ad8", "link": "13f87ed6c047f0fb35a1507ecd90a12edfa48ea7c605c168f9ccb8e85db8beea"}, digests)

    def test_everything_planned_before_the_foundry_change_is_unchanged(self):
        # Digest of all 74 resources (IDs, bodies, order) planned by the source before this change, taken from
        # that source. Whatever is already applied must come out identical, or the next plan refuses it as drift.
        resources, receipt = b.desired(config())
        grants = receipt["session_grants"]
        added = {grants["role_definitions"]["foundry"]["operation_id"], grants["assignment_ids"]["dev01_foundry_accounts"],
                 *(grants["assignment_ids"][key] for key in ("cognitive_dns_zone", "openai_dns_zone", "foundry_dns_zone"))}
        self.assertEqual(5, len(added))
        kept = [r for r in resources if r["id"] not in added]
        self.assertEqual(74, len(kept))
        self.assertEqual("11e46021ac9de71a44d5c2245c45592394b6c36e764b271ea07d85e87532d19a", b.digest(kept))

    def test_approval_actions_exist_only_in_the_link_and_foundry_roles(self):
        resources, receipt = b.desired(config())
        roles = receipt["session_grants"]["role_definitions"]
        holders = [r["id"] for r in resources if "approval/action" in b.canonical(r["body"]).lower()]
        self.assertEqual([roles["link"]["operation_id"], roles["foundry"]["operation_id"]], holders)
        endpoints = b.SESSION_ROLES["endpoints"]["actions"]
        self.assertFalse([a for a in endpoints if "join" in a.lower() or "approval" in a.lower()])
        # Each role approves only on its own kind of target.
        self.assertFalse([a for a in b.SESSION_ROLES["link"]["actions"] if "cognitiveservices" in a.lower()])
        foundry = b.SESSION_ROLES["foundry"]["actions"]
        self.assertTrue(all(a.startswith("Microsoft.CognitiveServices/accounts/") for a in foundry))
        # The Foundry role is held on a whole resource group, so it must not write, delete, deploy or list keys.
        self.assertFalse([a for a in foundry if any(word in a.lower() for word in (
            "write", "delete", "listkeys", "regeneratekey", "deployments", "projects", "join"))])
        self.assertEqual(1, len([a for a in foundry if a.endswith("/action")]))
        # No session role reaches secrets, keys, blobs, role assignments or machines.
        for spec in b.SESSION_ROLES.values():
            self.assertFalse([a for a in spec["actions"] if any(word in a.lower() for word in (
                "secrets", "listkeys", "blobservices", "authorization", "virtualmachines"))])

    def test_session_assignments_have_exact_principal_role_and_scope(self):
        resources, receipt = b.desired(config())
        grants = receipt["session_grants"]
        principal = grants["identity"]["principal_id"]
        self.assertEqual({"$ref": grants["identity"]["id"] + "#properties.principalId"}, principal)
        self.assertTrue(grants["identity"]["id"].endswith(
            "/resourceGroups/rg-idejon-lab-bootstrap/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-idejon-lab-session"))
        mine = [r for r in resources if "/roleAssignments/" in r["id"] and r["body"]["properties"]["principalId"] == principal]
        self.assertEqual(sorted(grants["assignment_ids"].values()), sorted(r["id"] for r in mine))
        self.assertEqual(10, len(mine))

        def scope(item):
            return item.split("/providers/Microsoft.Authorization/")[0]

        by_id = {r["id"]: r for r in resources}
        mgmt = receipt["resource_groups"]["management"]["id"]
        want = {"management_resource_group": ("endpoints", mgmt),
                "private_endpoints_subnet": ("link", self.session_targets["private_endpoints_subnet"]),
                "vault_dns_zone": ("link", self.session_targets["vault_dns_zone"]),
                "blob_dns_zone": ("link", self.session_targets["blob_dns_zone"]),
                "cognitive_dns_zone": ("link", self.session_targets["cognitive_dns_zone"]),
                "openai_dns_zone": ("link", self.session_targets["openai_dns_zone"]),
                "foundry_dns_zone": ("link", self.session_targets["foundry_dns_zone"]),
                "vault": ("link", receipt["vault"]["id"]),
                "environment_state_account": ("link", receipt["environments"]["dev01"]["state"]["storage_account_id"]),
                "dev01_foundry_accounts": ("foundry", receipt["environments"]["dev01"]["resource_group"]["id"])}
        self.assertEqual(set(want), set(grants["assignment_ids"]))
        for key, (role, expected_scope) in want.items():
            assignment = by_id[grants["assignment_ids"][key]]
            self.assertEqual(expected_scope, scope(assignment["id"]))
            self.assertEqual(grants["role_definitions"][role]["id"], assignment["body"]["properties"]["roleDefinitionId"])
            self.assertEqual("ServicePrincipal", assignment["body"]["properties"]["principalType"])
        # The link role is never assigned on a resource group, and nothing reaches the foundation state account.
        groups = {mgmt, receipt["resource_groups"]["bootstrap"]["id"], receipt["environments"]["dev01"]["resource_group"]["id"]}
        link = grants["role_definitions"]["link"]["id"]
        self.assertFalse([r["id"] for r in mine if r["body"]["properties"]["roleDefinitionId"] == link and scope(r["id"]) in groups])
        # The Foundry role is assigned on the environment group only: never on management or bootstrap.
        foundry = grants["role_definitions"]["foundry"]["id"]
        self.assertEqual([receipt["environments"]["dev01"]["resource_group"]["id"]],
                         [scope(r["id"]) for r in mine if r["body"]["properties"]["roleDefinitionId"] == foundry])
        foundation_state = (receipt["resource_groups"]["bootstrap"]["id"] + "/providers/Microsoft.Storage/storageAccounts/"
                            + receipt["backend"]["storage_account_name"])
        self.assertNotEqual(foundation_state, receipt["environments"]["dev01"]["state"]["storage_account_id"])
        self.assertFalse([r["id"] for r in mine if r["id"].startswith(foundation_state + "/")])
        self.assertTrue(self.session_targets["private_endpoints_subnet"].endswith(
            "/virtualNetworks/vnet-idejon-lab-management/subnets/snet-private-endpoints"))
        self.assertTrue(self.session_targets["vault_dns_zone"].endswith("/privateDnsZones/privatelink.vaultcore.azure.net"))
        self.assertTrue(self.session_targets["blob_dns_zone"].endswith("/privateDnsZones/privatelink.blob.core.windows.net"))
        for key, zone in (("cognitive_dns_zone", "privatelink.cognitiveservices.azure.com"),
                          ("openai_dns_zone", "privatelink.openai.azure.com"),
                          ("foundry_dns_zone", "privatelink.services.ai.azure.com")):
            self.assertEqual(receipt["resource_groups"]["management"]["id"] + "/providers/Microsoft.Network/privateDnsZones/" + zone,
                             self.session_targets[key])

    def test_session_identity_trusts_one_environment_and_leaves_existing_receipt_fields(self):
        resources, receipt = b.desired(config())
        identity = receipt["session_grants"]["identity"]["id"]
        fic = next(r for r in resources if r["id"] == identity + "/federatedIdentityCredentials/github")["body"]["properties"]
        self.assertEqual("repo:idejon-lab@123/platform-configs@456:environment:foundation-session", fic["subject"])
        self.assertEqual(["api://AzureADTokenExchange"], fic["audiences"])
        self.assertEqual("https://token.actions.githubusercontent.com", fic["issuer"])
        self.assertEqual("foundation-session", receipt["session_grants"]["environment"])
        # revoke.py compares these fields with a saved receipt, so they must not change.
        self.assertEqual(set(b.IDENTITIES), set(receipt["identities"]))
        self.assertNotIn("session", receipt["identities"])
        self.assertNotIn("session_environment", receipt["github"])

    def test_saved_receipt_from_before_the_session_change_still_passes_the_revoke_check(self):
        receipt = self.apply_mock()
        old = {key: value for key, value in receipt.items() if key != "session_grants"}
        # Receipts saved before the Foundry change have no `foundry` record under an environment either.
        old["environments"] = {env: {key: value for key, value in record.items() if key != "foundry"}
                               for env, record in old["environments"].items()}
        self.assertNotIn("foundry", old["environments"]["dev01"])
        # The new source is merged but not yet applied: the session identity does not exist.
        del self.azure.objects[receipt["session_grants"]["identity"]["id"]]
        revoke.check_receipt(self.azure, self.cfg, old)
        request = grant.make_request(self.azure, self.cfg, old, "LAB-GRANT", "a" * 32, True)
        self.assertEqual("create", request["action"])

    def test_environment_group_is_written_before_everything_scoped_to_it(self):
        # First install: the Foundry role definition and the grants on the environment group need the group to exist.
        self.cfg["azure"]["developer_object_ids"] = ["44444444-4444-4444-8444-444444444444"]
        request = self.plan()
        b.execute_request(request, self.cfg, self.azure, b.digest(request), "LAB-TEST-1", True)
        writes = [call[1] for call in self.azure.calls if call[0] == "PUT"]
        group = request["receipt_template"]["environments"]["dev01"]["resource_group"]["id"]
        scoped = [item for item in writes if item.startswith(group + "/providers/Microsoft.Authorization/")]
        grants = request["receipt_template"]["session_grants"]
        developer = request["receipt_template"]["environments"]["dev01"]["foundry"]["developer_assignment_ids"]
        for item in [grants["role_definitions"]["foundry"]["operation_id"], grants["assignment_ids"]["dev01_foundry_accounts"]] + developer:
            self.assertIn(item, scoped)
        for item in scoped:
            self.assertLess(writes.index(group), writes.index(item))

    def test_session_writes_follow_identity_and_role_definitions(self):
        request = self.plan()
        receipt = b.execute_request(request, self.cfg, self.azure, b.digest(request), "LAB-TEST-1", True)
        writes = [call[1] for call in self.azure.calls if call[0] == "PUT"]
        grants = self.session(request)
        first_grant = min(writes.index(item) for item in grants["assignment_ids"].values())
        for earlier in [grants["identity"]["id"]] + [role["operation_id"] for role in grants["role_definitions"].values()]:
            self.assertLess(writes.index(earlier), first_grant)
        self.assertTrue(all(item in self.azure.objects for item in grants["assignment_ids"].values()))
        # Each grant also follows the resource it is scoped on, when bootstrap itself creates that resource.
        own_scopes = {"management_resource_group": request["receipt_template"]["resource_groups"]["management"]["id"],
                      "vault": request["receipt_template"]["vault"]["id"],
                      "environment_state_account": request["receipt_template"]["environments"]["dev01"]["state"]["storage_account_id"]}
        for key, scope in own_scopes.items():
            self.assertLess(writes.index(scope), writes.index(grants["assignment_ids"][key]))
        resolved = receipt["session_grants"]
        self.assertIsInstance(resolved["identity"]["client_id"], str)
        self.assertEqual(resolved["identity"]["principal_id"],
                         self.azure.objects[grants["assignment_ids"]["vault"]]["properties"]["principalId"])
        self.assertFalse([t for t in resolved["foundation_targets"].values() if t["grant_deferred"] or not t["present_at_review"]])

    def test_absent_dns_zone_defers_only_its_own_grant(self):
        del self.azure.objects[self.session_targets["blob_dns_zone"]]
        request = self.plan()
        grants = self.session(request)
        self.assertEqual({"private_endpoints_subnet": True, "vault_dns_zone": True, "blob_dns_zone": False,
                          "cognitive_dns_zone": True, "openai_dns_zone": True, "foundry_dns_zone": True},
                         request["session_targets_present"])
        deferred = [op["id"] for op in request["operations"] if op["action"] == "defer"]
        self.assertEqual([grants["assignment_ids"]["blob_dns_zone"]], deferred)
        self.assertFalse(any(call[1] in deferred for call in self.azure.calls))  # not even read at plan time
        self.assertTrue(grants["foundation_targets"]["blob_dns_zone"]["grant_deferred"])
        self.assertFalse(grants["foundation_targets"]["blob_dns_zone"]["present_at_review"])
        self.assertFalse(grants["foundation_targets"]["vault_dns_zone"]["grant_deferred"])
        receipt = b.execute_request(request, self.cfg, self.azure, b.digest(request), "LAB-TEST-1", True)
        self.assertNotIn(deferred[0], self.azure.objects)
        self.assertIn(grants["assignment_ids"]["vault_dns_zone"], self.azure.objects)
        self.assertTrue(receipt["session_grants"]["foundation_targets"]["blob_dns_zone"]["grant_deferred"])
        # Once the foundation creates the zone, the next plan creates exactly that grant.
        self.azure.objects[self.session_targets["blob_dns_zone"]] = {"name": "zone"}
        again = self.plan()
        self.assertEqual(deferred, [op["id"] for op in again["operations"] if op["action"] == "create"])
        self.assertFalse([op for op in again["operations"] if op["action"] == "defer"])

    def test_absent_subnet_under_present_vnet_defers_only_the_subnet_grant(self):
        del self.azure.objects[self.session_targets["private_endpoints_subnet"]]
        request = self.plan()
        self.assertTrue(request["management_vnet_present"])
        deferred = [op["id"] for op in request["operations"] if op["action"] == "defer"]
        self.assertEqual([self.session(request)["assignment_ids"]["private_endpoints_subnet"]], deferred)
        peering = request["receipt_template"]["environments"]["dev01"]["peering"]
        self.assertEqual("create", next(op["action"] for op in request["operations"] if op["id"] == peering["identity_assignment_id"]))

    def test_forged_session_defer_create_and_flags_are_refused(self):
        request = self.plan()
        zone_grant = self.session(request)["assignment_ids"]["vault_dns_zone"]
        forged = copy.deepcopy(request)
        next(op for op in forged["operations"] if op["id"] == zone_grant)["action"] = "defer"  # zone present
        with self.assertRaisesRegex(b.Refused, "Invalid action"):
            b.verify_request(forged, self.cfg, b.digest(forged), "LAB-TEST-1")
        forged = copy.deepcopy(request)
        next(op for op in forged["operations"] if op["id"] == self.session(request)["assignment_ids"]["vault"])["action"] = "defer"
        with self.assertRaisesRegex(b.Refused, "Invalid action"):  # the vault is bootstrap's own; never deferrable
            b.verify_request(forged, self.cfg, b.digest(forged), "LAB-TEST-1")
        forged = copy.deepcopy(request)
        forged["session_targets_present"]["vault_dns_zone"] = False  # flag and receipt must agree
        with self.assertRaisesRegex(b.Refused, "deviates"):
            b.verify_request(forged, self.cfg, b.digest(forged), "LAB-TEST-1")
        del self.azure.objects[self.session_targets["vault_dns_zone"]]
        absent = self.plan()
        forged = copy.deepcopy(absent)
        next(op for op in forged["operations"] if op["id"] == zone_grant)["action"] = "create"  # zone absent
        with self.assertRaisesRegex(b.Refused, "Invalid action"):
            b.verify_request(forged, self.cfg, b.digest(forged), "LAB-TEST-1")

    def test_missing_or_malformed_session_flags_are_refused(self):
        request = self.plan()
        good = request["session_targets_present"]
        for value in ("missing", True, {}, {**good, "vault_dns_zone": "yes"}, {**good, "vault_dns_zone": 1},
                      {**good, "extra": True}, {key: good[key] for key in list(good)[:2]}):
            forged = copy.deepcopy(request)
            if value == "missing":
                del forged["session_targets_present"]
            else:
                forged["session_targets_present"] = value
            with self.subTest(value=value), self.assertRaisesRegex(b.Refused, "one boolean per target"):
                b.verify_request(forged, self.cfg, b.digest(forged), "LAB-TEST-1")

    def test_subnet_cannot_be_recorded_present_under_an_absent_vnet(self):
        del self.azure.objects[self.management_vnet]
        request = self.plan()
        self.assertFalse(request["session_targets_present"]["private_endpoints_subnet"])
        forged = copy.deepcopy(request)
        forged["session_targets_present"]["private_endpoints_subnet"] = True
        with self.assertRaisesRegex(b.Refused, "absent management VNet"):
            b.verify_request(forged, self.cfg, b.digest(forged), "LAB-TEST-1")

    def test_session_target_changing_after_review_refuses_execution_without_writes(self):
        zone = self.session_targets["vault_dns_zone"]
        request = self.plan()
        del self.azure.objects[zone]
        self.azure.calls.clear()
        with self.assertRaisesRegex(b.Refused, "session grant target appeared or disappeared"):
            b.execute_request(request, self.cfg, self.azure, b.digest(request), "LAB-TEST-1", True)
        self.assertFalse(any(call[0] != "GET" for call in self.azure.calls))
        request = self.plan()  # reviewed while the zone is absent
        self.azure.objects[zone] = {"name": "zone"}
        self.azure.calls.clear()
        with self.assertRaisesRegex(b.Refused, "session grant target appeared or disappeared"):
            b.execute_request(request, self.cfg, self.azure, b.digest(request), "LAB-TEST-1", True)
        self.assertFalse(any(call[0] != "GET" for call in self.azure.calls))

    def test_subnet_appearing_after_review_refuses_execution_without_writes(self):
        subnet = self.session_targets["private_endpoints_subnet"]
        del self.azure.objects[subnet]
        request = self.plan()  # VNet present, subnet absent
        self.azure.objects[subnet] = {"name": "subnet"}
        self.azure.calls.clear()
        with self.assertRaisesRegex(b.Refused, "session grant target appeared or disappeared"):
            b.execute_request(request, self.cfg, self.azure, b.digest(request), "LAB-TEST-1", True)
        self.assertFalse(any(call[0] != "GET" for call in self.azure.calls))

    def test_absent_vnet_with_zones_present_executes_and_grants_only_the_zones(self):
        del self.azure.objects[self.management_vnet]
        request = self.plan()
        self.assertEqual({"private_endpoints_subnet": False, "vault_dns_zone": True, "blob_dns_zone": True,
                          "cognitive_dns_zone": True, "openai_dns_zone": True, "foundry_dns_zone": True},
                         request["session_targets_present"])
        b.execute_request(request, self.cfg, self.azure, b.digest(request), "LAB-TEST-1", True)
        grants = self.session(request)["assignment_ids"]
        self.assertNotIn(grants["private_endpoints_subnet"], self.azure.objects)
        self.assertIn(grants["vault_dns_zone"], self.azure.objects)
        self.assertIn(grants["blob_dns_zone"], self.azure.objects)
        self.assertNotIn(self.session_targets["private_endpoints_subnet"], [call[1] for call in self.azure.calls])

    def test_drifted_session_role_definition_is_refused(self):
        request = self.plan()
        role_op = self.session(request)["role_definitions"]["link"]["operation_id"]
        drifted = copy.deepcopy(next(op["body"] for op in request["operations"] if op["id"] == role_op))
        drifted["properties"]["permissions"][0]["actions"].append("Microsoft.KeyVault/vaults/write")
        self.azure.objects[role_op] = drifted
        with self.assertRaisesRegex(b.Refused, "drift"):
            self.plan()

    FOUNDRY_ZONES = ("cognitive_dns_zone", "openai_dns_zone", "foundry_dns_zone")

    def foundry_objects(self, request):
        """What the Foundry change adds for the session identity: one role, its assignment and three zone grants."""
        grants = self.session(request)
        return ([grants["role_definitions"]["foundry"]["operation_id"], grants["assignment_ids"]["dev01_foundry_accounts"]]
                + [grants["assignment_ids"][key] for key in self.FOUNDRY_ZONES])

    def test_installation_with_session_grants_applied_plans_exactly_the_five_foundry_creates(self):
        # The lab today: everything up to the session change is applied. The foundation has added the three zones.
        request = self.plan()
        b.execute_request(request, self.cfg, self.azure, b.digest(request), "LAB-TEST-1", True)
        new = self.foundry_objects(request)
        self.assertEqual(5, len(set(new)))
        for item in new:
            del self.azure.objects[item]
        self.azure.calls.clear()
        again = self.plan()
        self.assertEqual(sorted(new), sorted(op["id"] for op in again["operations"] if op["action"] == "create"))
        self.assertTrue(all(op["action"] in ("create", "skip") for op in again["operations"]))
        b.execute_request(again, self.cfg, self.azure, b.digest(again), "LAB-TEST-1", True)
        self.assertEqual(sorted(new), sorted(call[1] for call in self.azure.calls if call[0] == "PUT"))
        role, assignment = new[0], new[1]
        writes = [call[1] for call in self.azure.calls if call[0] == "PUT"]
        self.assertLess(writes.index(role), writes.index(assignment))  # definition before its assignment

    def test_foundry_zones_not_created_yet_defer_only_their_three_grants(self):
        # Bootstrap run before the foundation adds the zones: the role and the group grant are written now.
        request = self.plan()
        b.execute_request(request, self.cfg, self.azure, b.digest(request), "LAB-TEST-1", True)
        new = self.foundry_objects(request)
        for item in new:
            del self.azure.objects[item]
        for key in self.FOUNDRY_ZONES:
            del self.azure.objects[self.session_targets[key]]
        again = self.plan()
        self.assertEqual(sorted(new[:2]), sorted(op["id"] for op in again["operations"] if op["action"] == "create"))
        self.assertEqual(sorted(new[2:]), sorted(op["id"] for op in again["operations"] if op["action"] == "defer"))
        receipt = b.execute_request(again, self.cfg, self.azure, b.digest(again), "LAB-TEST-1", True)
        for key in self.FOUNDRY_ZONES:
            self.assertTrue(receipt["session_grants"]["foundation_targets"][key]["grant_deferred"])
            self.assertNotIn(receipt["session_grants"]["assignment_ids"][key], self.azure.objects)
        # The grants that existing session runs depend on are untouched and not deferred.
        for key in ("private_endpoints_subnet", "vault_dns_zone", "blob_dns_zone"):
            self.assertFalse(receipt["session_grants"]["foundation_targets"][key]["grant_deferred"])

    def test_foundry_name_is_reserved_but_nothing_foundry_is_created(self):
        resources, receipt = b.desired(config())
        env = receipt["environments"]["dev01"]
        self.assertRegex(env["foundry"]["account_name"], r"\Aaif-idejon-lab-dev01-[0-9a-f]{8}\Z")
        self.assertEqual(env["resource_group"]["id"] + "/providers/Microsoft.CognitiveServices/accounts/"
                         + env["foundry"]["account_name"], env["foundry"]["account_id"])
        self.assertFalse([r["id"] for r in resources if "/providers/Microsoft.CognitiveServices/" in r["id"]])
        self.assertEqual([], env["foundry"]["developer_assignment_ids"])
        self.assertFalse([r["id"] for r in resources
                          if r["body"].get("properties", {}).get("roleDefinitionId", "").endswith(b.ROLES["foundry_user"])])

    def test_developer_gets_foundry_user_on_the_environment_group_and_nothing_else(self):
        cfg = config()
        developer = "44444444-4444-4444-8444-4444444444AB"
        cfg["azure"]["developer_object_ids"] = [developer]
        resources, receipt = b.desired(cfg)
        env = receipt["environments"]["dev01"]
        mine = [r for r in resources if "/roleAssignments/" in r["id"]
                and r["body"]["properties"]["principalId"] == developer.lower()]
        self.assertEqual(env["foundry"]["developer_assignment_ids"], [r["id"] for r in mine])
        self.assertEqual(1, len(mine))
        props = mine[0]["body"]["properties"]
        self.assertEqual("User", props["principalType"])
        self.assertEqual("/subscriptions/" + cfg["azure"]["subscription_id"]
                         + "/providers/Microsoft.Authorization/roleDefinitions/53ca6127-db72-4b80-b1b0-d745d6d5456d",
                         props["roleDefinitionId"])
        self.assertEqual(env["resource_group"]["id"], mine[0]["id"].split("/providers/Microsoft.Authorization/")[0])
        # Adding a developer changes nothing else in the plan.
        without = {r["id"] for r in b.desired(config())[0]}
        self.assertEqual({mine[0]["id"]}, {r["id"] for r in resources} - without)

    def test_developer_id_written_another_way_is_the_same_grant(self):
        plain = "44444444-4444-4444-8444-4444444444ab"
        ids = []
        for form in (plain, plain.upper(), "{" + plain + "}", plain.replace("-", ""), "urn:uuid:" + plain):
            cfg = config()
            cfg["azure"]["developer_object_ids"] = [form]
            resources, receipt = b.desired(cfg)
            (assignment,) = receipt["environments"]["dev01"]["foundry"]["developer_assignment_ids"]
            body = next(r for r in resources if r["id"] == assignment)["body"]
            self.assertEqual(plain, body["properties"]["principalId"])
            ids.append(assignment)
        self.assertEqual(1, len(set(ids)))

    def test_malformed_developer_ids_are_refused(self):
        good = "44444444-4444-4444-8444-444444444444"
        for value in (["not-a-guid"], "44444444-4444-4444-8444-444444444444", [good, good.upper()],
                      [good, good.replace("-", "")], [good, "{" + good + "}"],
                      ["00000000-0000-0000-0000-000000000000"], [None], {good: True}, (good,)):
            cfg = config()
            cfg["azure"]["developer_object_ids"] = value
            with self.subTest(value=value), self.assertRaises(b.Refused):
                b.desired(cfg)

    def test_existing_installation_plans_exactly_the_fifteen_session_creates(self):
        # Everything before the session change is already applied; the session objects are not.
        request = self.plan()
        b.execute_request(request, self.cfg, self.azure, b.digest(request), "LAB-TEST-1", True)
        grants = self.session(request)
        new = ([grants["identity"]["id"], grants["identity"]["id"] + "/federatedIdentityCredentials/github"]
               + [role["operation_id"] for role in grants["role_definitions"].values()] + list(grants["assignment_ids"].values()))
        self.assertEqual(15, len(set(new)))
        for item in new:
            del self.azure.objects[item]
        again = self.plan()
        self.assertEqual(sorted(new), sorted(op["id"] for op in again["operations"] if op["action"] == "create"))
        self.assertTrue(all(op["action"] in ("create", "skip") for op in again["operations"]))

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
        self.assertEqual(6, len(fics))
        subjects = {op["body"]["properties"]["subject"] for op in fics}
        self.assertIn("repo:idejon-lab@123/platform-configs@456:environment:foundation-session", subjects)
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

    def test_absent_role_definition_reads_as_missing_and_other_errors_refuse(self):
        # The text Azure returned on 22 December 2026 for a role definition that does not exist.
        absent = ('ERROR: Not Found({"error":{"code":"RoleDefinitionDoesNotExist","message":"The specified role '
                  'definition with ID \'00000000-0000-4000-8000-000000000000\' does not exist."}})')
        role = "/subscriptions/example/resourceGroups/rg/providers/Microsoft.Authorization/roleDefinitions/x"

        def failed(stderr):
            return mock.Mock(returncode=1, stderr=stderr, stdout="")

        with mock.patch("subprocess.run", return_value=failed(absent)):
            self.assertIsNone(b.Azure().request("GET", role, "2022-04-01"))
            # Only a read may be answered "missing"; the same text on a write is a failure.
            with self.assertRaises(b.Refused):
                b.Azure(write=True).request("PUT", role, "2022-04-01", {})
        with mock.patch("subprocess.run", return_value=failed(
                'ERROR: Forbidden({"error":{"code":"AuthorizationFailed","message":"denied"}})')):
            with self.assertRaisesRegex(b.Refused, "inspect privately"):
                b.Azure().request("GET", role, "2022-04-01")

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

# Bootstrap receipt v1

Generated only after administrator execution and post-write verification. A real receipt is ignored private installation material, even though its fields contain no credentials. Static example IDs are not deployment targets. Consumers must validate their expected target independently.

| Field | Value/meaning |
|---|---|
| `schema_version` | `1` |
| `project`, `tenant_id`, `subscription_id`, `region` | Explicit target binding |
| `resource_groups.bootstrap`, `.management` | Each `{name, id}` |
| `backend` | `{resource_group_name, storage_account_name, container_name, key, use_oidc:true, use_azuread_auth:true}` |
| `artifact_storage` | `{resource_group_name, account_name, plans_container, approvals_container, consumption_container, bootstrap_artifacts_container, proof_container}` |
| `identities` | `foundation_plan`, `foundation_apply`, `approval_writer`, `private_executor`, `enrollment`, each `{id,client_id,principal_id}` |
| `environments.<name>` | `resource_group`, `identity`, `state`, `peering` `{identity_assignment_id, identity_grant_deferred, foundation_apply_assignment_id}`, and `foundry` `{account_name, account_id, developer_assignment_ids}`. The Foundry name and ID are reserved only: bootstrap does not create the resource, and receipts saved before the Foundry change have no `foundry` field |
| `peering_grants` | `role_definition` `{name:"idejon-lab-vnet-remote-peer", id, operation_id}` (single `peer/action`; `id` is the subscription-form ID used by assignments, `operation_id` is the management-RG path the definition is written to) and `management_virtual_network` `{name, id, present_at_review}`. Assignment IDs are under `environments.<name>.peering`, where `identity_grant_deferred:true` means the identity assignment was NOT granted: the ID is calculated only |
| `session_grants` | `environment` (`foundation-session`), `identity` `{id,client_id,principal_id}` (kept out of `identities` so earlier receipts stay valid), `role_definitions.endpoints`, `.link` and `.foundry` each `{name, id, operation_id}`, `foundation_targets.private_endpoints_subnet`, `.vault_dns_zone`, `.blob_dns_zone`, `.cognitive_dns_zone`, `.openai_dns_zone`, `.foundry_dns_zone` each `{name, id, present_at_review, grant_deferred}`, and `assignment_ids` with keys `management_resource_group`, `private_endpoints_subnet`, `vault_dns_zone`, `blob_dns_zone`, `cognitive_dns_zone`, `openai_dns_zone`, `foundry_dns_zone`, `vault`, `environment_state_account` and `<environment>_foundry_accounts`. The Foundry role, the three Foundry zones and their assignment keys are absent from receipts saved before the Foundry change. `grant_deferred:true` means that target's assignment was NOT granted: the ID is calculated only |
| `vault` | `{id,name,uri,arc_secret_name,enrollment_secret_assignment_id}`; stable assignment ID is calculated but not granted during initial bootstrap; no secret value or version |
| `github` | `{owner,foundation_repository,approval_repository,runner_execution_repository,default_branch,plan_environment,apply_environment,approval_environment}` |
| `request_sha256`, `generated_at` | Exact reviewed request digest and verification timestamp |
| `replay_protection_verified` | Initial policy verification result; consumer must read actual ARM Locked state and retention >=1 day again |
| `runner_activation_authorized` | Always `false`; no bootstrap receipt can activate a runner |

The nonsecret enrollment revocation report contains `schema_version`, `kind`, target IDs, enrollment resource/client/principal IDs, secret scope, removed assignment ID, `principal_ids_checked`, `remaining_secret_read_assignment_ids:[]`, `checked_at`, `source_request_sha256`, `verified:true` and `runner_activation_authorized:false`. Local report authority is explicitly local and non-authorizing.

The separate post-seed grant receipt (`kind: temporary-enrollment-secret-read`) includes target IDs, enrollment identity resource ID, assignment ID, `secret_version`, `secret_version_uri`, `administrator_confirms_secret_seeded:true`, `bootstrap_receipt_sha256`, `request_sha256`, `verified_at`, and `runner_activation_authorized:false`. The administrator confirms seeding explicitly; no grant source calls a secret-value API. Vault public network access must be disabled from creation and is checked live again when planning and executing the grant. Initial foundation is K3s only (`runner_bootstrap = null`); seed through operator WireGuard after manually approving the private endpoint, then grant and apply the separate enrollment update. Runtime must use the pinned version because secret-scoped RBAC cannot restrict versions.

Protected publication changes `authority` to `administrator-published-immutable-bootstrap-proof`, binds `bootstrap_receipt_sha256` and writes `revocation/<SHA256-of-canonical-proof>.json` to the fixed proof container. A protected-location record contains the account/container/blob, proof digest and publication request digest. The digest uses sorted-key compact ASCII JSON, not pretty-printed file bytes.

An activation consumer must pin expected account/container/subscription itself; a supplied location is not a trusted discovery mechanism. Require fresh `checked_at` (15-minute maximum for the initial proof), exact target/UAMI/assignment/secret and bootstrap receipt binding, authenticated blob retrieval, digest verification, actual locked retention, restricted writer authority, complete group/inherited role checks and a fresh runtime negative access check. Stop if any prerequisite cannot be proven. Cache/source/request booleans do not replace these checks.

No proof grants general deployment. Initial enrollment uses `maxRunners:0`. Separate activation allows at most the one controlled acceptance runner after proof; general jobs require the subsequent acceptance gate.

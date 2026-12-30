# platform-bootstrap

Administrator bootstrap source. Its resources are deployed; it is not a running service. It establishes persistent Azure prerequisites so public GitHub runners can provision a dedicated development runner foundation. It never creates tenant applications, consents, directory roles, GitHub organizations, secrets, Terraform state contents or private runner registrations.

This public repository is published under MIT and contains no cloud credentials. CI only runs mocked unit tests. Publication is not deployment acceptance; no SemVer release tag has been created.

## Read-only planning

Requires Python 3.11+ and Azure CLI in the operator's already authenticated session. It never signs in or selects a subscription. Use the project manifest, with real values only in the ignored local file. Supply a real change/ticket reference, administrator object IDs and narrow public IPv4 source CIDRs for WireGuard recovery; the example intentionally cannot deploy. Recovery source CIDRs never become vault public access rules.

```sh
python3 src/bootstrap.py /Users/jon/source/alz/bootstrap/config/lab.local.json \
  --ticket YOUR-CHANGE-REFERENCE --request requests/bootstrap.local.json
```

Default mode performs `az account show` and ARM **GETs only**. It prints counts and the exact request SHA256; the private 0600 request contains every proposed resource, role scope, OIDC subject, irreversible operation and pre-write snapshot. It refuses unknown ownership, mismatched accounts, broad vault IP ranges and drift in an existing owned resource. It does not silently adopt or repair infrastructure. Save requests and receipts outside tracked source (the default `requests/` and `receipts/` directories are ignored).

Resource creation is deterministic and safe to re-plan after a partial failure: matching owned resources become skips, and a peering assignment under a management VNet that is still absent becomes `defer` (not written, not read; see the peering paragraph). On failure, stop and inspect privately, then generate/review a new request. Mutations are never automatically retried. GET retries are bounded; CLI calls have 60-second timeouts. Existing configuration drift requires a separate reviewed change.

## Administrator boundary

The executable administrator copy must be reviewed and staged under `~/source/scripts` in a separate administrator terminal before execution is permitted. This is an execution-policy boundary; the canonical project source remains here. The assistant does **not** stage or execute it. A reviewed request expires after one hour and is bound to source bytes, manifest, ticket and an exact SHA256. Administrator execution requires the configured interactive user's Graph object ID, explicit `--administrator-session`, `--execute`, `--confirm-request-sha256`, `--receipt` and, for the initial irreversible immutable policies, `--allow-immutable-lock`.

Changing any source byte, input, target, role, ticket or proposed operation invalidates the review. All initial snapshots are rechecked before the first mutation. ARM conditional creates and bounded post-write verification are additional protections, whose provider behavior still needs disposable-environment acceptance. There is no broad update, delete, resource adoption or tenant-write mode. The execution fence is operational protection, not a security sandbox against a user who edits the source.

## Persistent resources and identity split

| Resource/identity | Scope and reason |
|---|---|
| `rg-idejon-lab-bootstrap` | Owned persistent bootstrap resources; never granted to Terraform Contributor |
| `rg-idejon-lab-management` | Precreated Terraform foundation boundary |
| Bootstrap StorageV2 account | Standard LRS, HTTPS/TLS 1.2, public authenticated endpoint, no shared keys or public blobs |
| Foundation state container | Blob Contributor for foundation plan/apply because backend locks require write; separate from every artifact container |
| Plans container | Private authenticated content, 1-day lifecycle rule; versions/soft deletion can retain deleted contents for 7 days |
| Approvals container | Approval writer Blob Contributor; private executor Blob Reader; no executor write |
| Consumption container | Foundation apply and private executor Blob Contributor, locked 1-day immutable retention plus conditional first-create claim |
| Runner artifacts container | Enrollment identity Blob Reader only; artifacts must be nonsecret and content-verified |
| Proof container | Declared administrators write; executor read; locked 1-day immutable retention |
| `foundation_plan` UAMI | Reader on management RG, backend/plan data access, Reader on bootstrap storage metadata |
| `foundation_apply` UAMI | Contributor on management RG and the peering role on each environment RG (below), backend/plan access, read approvals/write claims, Managed Identity Operator on enrollment UAMI only |
| `approval_writer` UAMI | Read plans/storage policy metadata, write approval receipts; no infrastructure Contributor |
| `private_executor` UAMI | Read plan/approval/proof content and storage policy metadata; write consumption claims; **no environment deployment rights yet** |
| Session UAMI (`id-idejon-lab-session`) | Two custom roles (below): private endpoints in the management RG; join on one subnet and two private DNS zones; connection approval on the vault and the environment state account. No data access, no Contributor. A third role and three more zones for Foundry (below), applied on 30 December 2026 |
| Enrollment UAMI | Initially nonsecret artifact Reader only; separately reviewed post-seed fixed ARC secret grant, then mandatory removal before runners |
| ARC vault | RBAC model, purge protection, soft delete, public network disabled from creation, default deny/no bypass, empty IP rules |

Named objects carry an ownership hash derived from project and subscription. Storage/vault names are deterministic unless a storage name is explicitly supplied. Child resources are accepted only after their owned parents and their exact expected configuration match. Vault public network access is disabled from creation: there is no public seeding window. Its private endpoint is created outside this tool. Management-RG Contributor does not imply approval authority at the vault: a connection is approved by an administrator. The session identity holds the approval action on the vault so that connections it creates are approved at creation; that worked for both endpoints on 26 December 2026 (see Session endpoint grants).

Public GitHub OIDC subjects use fixed environments `foundation-plan`, `foundation-apply`, `foundation-approve` and `foundation-session`. Private executor subject is the fixed `platform-execution` repository `main` ref; it has no production apply rights. Each federation audience is exactly `api://AzureADTokenExchange`, issuer exactly `https://token.actions.githubusercontent.com`, with no subject wildcards. Workflows must independently verify reviewer and branch policies. Public fork PR jobs never request these identities.

## Development environments

For each name in `ENVIRONMENTS` (now `dev01`) bootstrap creates `rg-idejon-lab-dev01`, an identity with
Contributor on that group, Reader on the environment state account and the bootstrap storage account, Blob Contributor on its own `dev01-state` and `dev01-plans` containers and on the bootstrap consumption container, and the peering grant described below. It also gets `dev01-state` and `dev01-plans` containers in a second storage
account with public network access disabled and shared keys off. The identity trusts the execution
repository's `main` branch, so set `github.runner_execution_repository_id` in the manifest. Free private
repositories have no branch protection or environment reviewers: anyone who can push to that `main` can
use any environment identity. The private endpoint and DNS zone for the account belong to the
foundation. `private_executor` is not used for environment deployment.

**Peering grant (applied to the lab installation on 22 December 2026 and read back).** One custom role,
`idejon-lab-vnet-remote-peer`, has the single action `Microsoft.Network/virtualNetworks/peer/action`.
Its assignable scopes are `rg-idejon-lab-management` and each environment resource group, and it grants
nothing else. The definition is written at the management resource group scope (`operation_id`); assignments
reference the canonical subscription-form `id`. Two assignments use it: the environment identity (`dev01`) on the
management VNet `vnet-idejon-lab-management`, and `foundation_apply` on each environment resource group, so that
grant survives a destroy and recreate of the environment VNet. If the management VNet is absent, the plan marks
only the VNet-scoped identity assignment `defer`: it is not written, the receipt sets `identity_grant_deferred`
to `true`, and every other operation plans normally (the foundation creates the VNet, and on a fresh install it
runs after bootstrap). Execution refuses if the VNet's presence changed since review. A deferred grant is not a
grant: plan again after the foundation creates the VNet. The receipt records the role definition, both assignment
IDs, and `present_at_review` under `peering_grants` and `environments.<name>.peering`. Peering itself is created
by the roots, not by this tool.

Two consequences, neither exercised live. (a) A second environment changes the role definition's assignable
scopes. This tool refuses drift on existing resources, so adding an environment needs a separately reviewed change
to how the role is updated; it is not a silent re-plan. (b) If execution stops after the role definition is created
because an assignment PUT ran before the definition replicated, re-plan and execute again: the definition is then a
`skip` and the remaining creates proceed.

## Session endpoint grants

**Applied to the lab installation on 23 December 2026 and read back; the identity created both endpoints on 26 December 2026.**
Azure accepted both role definitions and all six assignments as written, and the identity holds exactly those
six. The lab's private endpoints are created per working
session and removed afterwards by one identity, `id-idejon-lab-session`, with no approval step. Microsoft documents
that a private endpoint connection is approved at creation when the creator holds the target's
`PrivateEndpointConnectionsApproval/action`; in this installation both connections (state account and vault) were
approved that way on 26 December 2026. The identity trusts only
`repo:<owner>/<foundation repository>:environment:foundation-session` (immutable IDs included, as for the other
environments). That environment must allow `main` only; it is meant to run with no reviewer, so a scheduled
removal can run unattended. Bootstrap does not create or check the GitHub environment.

Two custom roles, each written at the management resource group scope and referenced by its subscription-form ID
(a third, for Foundry, is described in the next section):

| Role | Actions | Assignable scopes | Assigned on |
|---|---|---|---|
| `idejon-lab-session-endpoints` | Private endpoint read, write, delete; private DNS zone group read, write, delete; network interface read; resource group read | Management RG | Management RG |
| `idejon-lab-session-link` | Subnet read and join; private DNS zone read and join; vault read and connection approval; storage account read and connection approval | Management RG, bootstrap RG | `snet-private-endpoints`; `privatelink.vaultcore.azure.net`; `privatelink.blob.core.windows.net`; the vault; the environment state account (and the three Foundry zones below, not applied) |

The link role is never assigned on a resource group, so the identity cannot place an endpoint in another subnet,
join another zone, or approve on another resource, including the foundation state account. Its assignable
scopes are still the two resource groups, as for the peering role: whether ARM accepts single resources that
do not exist yet as assignable scopes was not confirmed. So the definition would permit a wider assignment by
anyone who can already write role assignments there; this tool makes none, and the tests pin that. Neither role holds
a data action, a secret, key or blob action, or a role-assignment action.

What the approval grant changes: the session identity can approve **any** pending connection to the vault or the
environment state account, not only the lab's own. It gives no data access; secrets and blobs still need their
own roles. Consumers should list the connections on both targets and refuse to continue if one is foreign.

The subnet and the DNS zones are created by the foundation, like the management VNet. If one is absent the
plan marks only its own assignment `defer`: nothing under it is read or written, the receipt sets
`grant_deferred` to `true` for that target, and every other operation plans normally. A subnet under an absent
VNet is recorded absent without being read. Execution refuses if any target's presence changed since review.
A deferred grant is not a grant: plan again after the foundation creates the target. The plan summary prints
`session_targets_present` with one boolean per target.

The identity is recorded under `session_grants`, not `identities`, so receipts saved before this change still
pass the receipt check in `revoke.py` and `grant.py`. That check now resolves only the fields it compares, so it
also passes between merging this source and applying it, while the session identity does not exist. On an installation that already had everything else, the plan showed ten
creates: the identity, its federated credential, two role definitions and six assignments. The Foundry grants
below add to that.

Not verified live: whether Key Vault and Storage accept the approval action alone at endpoint creation (Microsoft
notes some services check `privateEndpointConnections/write`), and whether creating an endpoint with a DNS zone
group needs an action beyond those listed. A refused create names the missing action.

## Foundry grants

**Applied to the lab installation on 30 December 2026.** The plan showed six creates (the role, its
assignment, three zone grants and one developer grant), 74 skips and no defers. Read from Azure afterwards:
the role with its three actions, its assignment to the session identity on the environment resource group,
the link role on each of the three zones, and `Foundry User` for the one listed developer on that group.

The environment pipeline creates a Foundry resource (`Microsoft.CognitiveServices/accounts`, kind
`AIServices`) in each environment resource group, with public network access and key sign-in disabled. The
session identity creates its private endpoint per working session, as for the vault and the state account.
Bootstrap adds four things and creates no Foundry resource:

| Addition | What | Scope |
|---|---|---|
| Role `idejon-lab-session-foundry` | Account read, private endpoint connection read, connection approval. No write, delete, key or data action | Assignable in the environment resource groups only; written at the first of them |
| Its assignment | To the session identity | Each environment resource group |
| Three more `idejon-lab-session-link` assignments | Zone read and join | `privatelink.cognitiveservices.azure.com`, `privatelink.openai.azure.com`, `privatelink.services.ai.azure.com` |
| Built-in `Foundry User`, optional | To each user in `azure.developer_object_ids` | Each environment resource group |

It is a separate role because an applied role definition is never changed: this tool refuses a definition
that differs from the reviewed one. The tests pin the two earlier definitions by digest, and pin every resource
the previous source planned (IDs, bodies and order) by one digest taken from that source.

As with the peering role, a second environment changes this role's assignable scopes, which the tool refuses as
drift on an existing definition. Adding an environment needs a separately reviewed change; it is not a silent
re-plan.

What the approval grant changes: unlike the link role, this one is held on a **resource group**. The session
identity can read every Foundry account in an environment group and approve **any** pending private endpoint
connection to one, including accounts created later. That is deliberate, so a new or temporary Foundry resource
needs no administrator step. It cannot change, delete or deploy anything, list keys or call a model.

The three zones are created by the foundation. Until they exist their grants are marked `defer`, as described
above; plan again afterwards. On an installation that has everything else the plan shows:

- zones present: five creates (the role, its assignment, three zone grants), plus one per developer;
- zones absent: two creates and three defers, plus one create per developer.

`azure.developer_object_ids` is an optional list of Entra user object IDs in the manifest. Each gets one
assignment of the built-in `Foundry User` role on every environment resource group; bootstrap grants a developer
nothing else. Key sign-in is off on the Foundry resource, so a person needs this role to call a model;
subscription Owner alone does not include it. Leaving the key out plans no developer grant. IDs are reduced to
canonical form before use, so one user written two ways is refused as a duplicate. The tool does not check
that an ID is a user and not a group or an application; a wrong kind fails at execution. Changing the manifest
changes its digest, so plan again after editing it.

`Foundry User` is Microsoft's role, not this tool's, and it is wider than calling a model. Read from Azure on
27 December 2026, it holds every Cognitive Services data action except fine-tuned model deployment and agent
user impersonation, read on Cognitive Services resources, **list keys** on an account, **list secrets** on
project connections, and write on resource group deployments (which grants nothing on the resources a
deployment would create). Listing keys matters only if key sign-in is left enabled on the resource. Microsoft
can change a built-in role's contents; this tool pins only its ID.

The receipt gains, per environment, `foundry.account_name` and `foundry.account_id` (a reserved name ending in
the ownership hash; bootstrap does not create the resource) and `foundry.developer_assignment_ids`. Under
`session_grants` it gains the role, the three zone targets and the new assignment IDs. Consumers read receipt
fields by name, so the earlier fields are unchanged; a consumer that needs the new ones needs the new receipt.

Verified live on 30 December 2026, after the environment pipeline created the `dev01` Foundry resource: the
session identity created the resource's private endpoint and the connection was approved at creation; its
`status`, `up` and `down` runs read the account and its connections with the two read actions listed; and the
listed developer called a model deployment through that endpoint with an Entra token and no key. The
administrator account, which holds no data role, was refused for lacking the data action.

Not verified live: the grants with a second environment, and a developer grant to anything but a user.

## ARC secret handoff and revocation

The dedicated organization-owned GitHub App is installed **only** on private `idejon-lab/platform-execution`; ARC uses that repository's `githubConfigUrl`. The app needs repository Administration: write and Metadata: read for repository-scoped ARC. Organization ownership does not imply organization-wide runner access. The app key never appears in this repository, Terraform variables/state or bootstrap outputs.

Initial bootstrap grants **no secret-read access**. First deploy the foundation with K3s only and `runner_bootstrap = null`. The operator establishes WireGuard recovery, makes sure the vault private endpoint exists and is approved, and verifies private DNS/routing. (At the first installation the endpoint was part of the foundation and the administrator approved its connection by hand. Since 24 December 2026 the session `up-vault` run in `platform-configs` creates it with automatic approval; a first installation by that route has not been done.) Through that private path, an administrator seeds fixed vault secret `arc-github-app` with JSON keys `github_app_id`, `github_app_installation_id`, `github_app_private_key`, `registry_username` and `registry_token` (a classic read-only `read:packages` GitHub token so the cluster can pull the private runner image; enrollment keeps it out of the ARC secret). This source does not create the key, seed the secret or grant the administrator permission to read it.

Then `src/grant.py` creates a separately reviewed request only after explicit administrator seed-complete confirmation and the exact 32-hex version. Both planning and execution require the live vault's `publicNetworkAccess` to be `Disabled`. It never calls a secret-value API or widens the grant to the vault. Its short-lived request binds that version, target, UAMI, narrow role assignment, source and bootstrap receipt; the grant receipt carries the approved version for enrollment configuration. A second reviewed Terraform update enables the enrollment extension at zero runners. Secret-scoped RBAC applies to all versions of that named secret, so the enrollment service must independently fetch only the pinned version.

```sh
python3 src/grant.py /Users/jon/source/alz/bootstrap/config/lab.local.json \
  receipts/bootstrap.local.json --ticket YOUR-POST-SEED-REFERENCE \
  --secret-version EXACT-32-HEX-VERSION --administrator-confirms-secret-seeded \
  --request requests/grant-enrollment.local.json
```

Enrollment begins with zero schedulable runners. After private enrollment delivers the Kubernetes secret, `src/revoke.py` creates a separate GET-only request for deletion of **one named secret-read assignment**. Exact reviewed execution then deletes that assignment and generates a local report. Authority checks require an RBAC vault, the expected UAMI principal, direct assignment absence, transitive group membership, inherited assignments and inspected role-definition permissions. Graph/ARM denial, missing permissions, management-group role-definition paths or incomplete authority information fail closed. Additional secret-read, vault-update or RBAC escalation rights fail verification. A denied vault request alone proves nothing.

A second separately reviewed publication request rechecks authority and writes the exact nonsecret report to a content-addressed blob in the immutable proof container with `If-None-Match: *`. The resulting location record remains **non-authorizing**. The independent activation adapter must authenticate to this fixed account/container, fetch the digest-named report, verify locked retention and protected writer authority, bind target, request, identity and fresh timestamp, and repeat live revocation checks. Local `verified: true` and a caller-selected URL must never authorize runners. Then permit one controlled acceptance job; general jobs remain disabled until that job proves the runtime boundary and stale credentials have been removed.

A revocation request expires after 15 minutes. Request and receipt files are never overwritten, so delete an expired request file before planning again.

Read-only revocation request example:

```sh
python3 src/revoke.py /Users/jon/source/alz/bootstrap/config/lab.local.json \
  receipts/bootstrap.local.json --ticket YOUR-REVOCATION-REFERENCE \
  --request requests/revoke.local.json
```

## Remaining installation prerequisites

The repository is a reviewed implementation starting point, not proof of live Azure/GitHub acceptance. Before administrator execution: confirm the owner/operator identity inventory, connected networks, WireGuard recovery source ranges, provider registrations, quotas, budget notification recipient/scope, public environment reviewer/main-only policies and private execution repository isolation. Provider registration is **not automated by this source** and no tenant-wide security changes are supported. Cost alerts at $20 require explicit recipients/scope; no budget is silently created and alerts do not cap spend.

Validate ARM schema/conditional-create behavior, post-seed secret-scoped RBAC, private vault routing/approval, actual RBAC propagation and immutable retention in a disposable install. Locked retention is deliberately irreversible for retained blobs; a ledger claim expires only after the one-day protection period, whereas approval validity must be at most one hour. Use unique receipt identities and claim names. Replay protection requires the actual locked policy, not just a receipt boolean.

The separate private environment root must provision narrowly scoped apply identities/backends before environment workflows can be enabled. Public foundation apply and private environment execution have different authority. The dedicated single-node amd64 K3s proof accepts downtime. External ID, application gateway and ARM64 pools are later milestones.

## Validation and release

```sh
python3 -m unittest discover -s tests -v
python3 -m compileall -q src tests
```

Tests use in-memory transports and synthetic identifiers, including actual mocked create/re-plan and revocation/publication behavior. No tests invoke `az`, Terraform, GitHub or a live secret. Public source was published after history/secrets/license review. Any future release requires a reviewed SemVer tag in this individual repository; no release tag has been created and there is no implied remote version.

See [receipt contract](docs/receipt-contract.md) and [API references](docs/references.md).

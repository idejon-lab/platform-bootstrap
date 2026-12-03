# Primary implementation references

These are the official API contracts used to review the source; they do not constitute a live acceptance test.

- [Azure role assignments at a scope](https://learn.microsoft.com/en-us/rest/api/authorization/role-assignments/list-for-scope?view=rest-authorization-2022-04-01): `atScope()` includes assignments at or above the secret scope.
- [Azure built-in roles](https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles): fixed built-in role IDs; Blob Data Contributor includes delete, which makes a client-only replay claim insufficient.
- [Create/update container immutability policy](https://learn.microsoft.com/en-us/rest/api/storagerp/blob-containers/create-or-update-immutability-policy) and [lock policy](https://learn.microsoft.com/en-us/rest/api/storagerp/blob-containers/lock-immutability-policy?view=rest-storagerp-2023-04-01): container policy creation and separate ETag-bound lock.
- [Azure CLI blob upload preconditions](https://learn.microsoft.com/en-us/cli/azure/storage/blob?view=azure-cli-latest): explicit Entra login authentication and first-create precondition.
- [GitHub ARC authentication](https://docs.github.com/en/actions/tutorials/use-actions-runner-controller/authenticate-to-the-api): repository-scoped GitHub App Administration write/Metadata read, distinct from organization runner permissions.
- [GitHub OIDC with Azure](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-azure): exact trusted subject and audience.
- [HashiCorp AzureRM backend](https://developer.hashicorp.com/terraform/language/backend/azurerm): Entra/OIDC backend authentication and state locking.

The immutable consumption ledger is a deliberate tightening of the initial client-only conditional-create idea. It prevents a compromised executor with delete-capable Blob Data Contributor from deleting its own claim and replaying an otherwise-valid approval. A one-day locked policy exceeds the maximum one-hour receipt lifetime. Locked retention adds operational persistence and requires explicit administrator review.

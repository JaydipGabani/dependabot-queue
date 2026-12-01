# GitHub authentication

Start in `observe` with **no credentials**. The worker never reads `GH_TOKEN`, `GITHUB_TOKEN`, a PAT, `gh`/Git credential stores or a kubeconfig. No webhook is needed. Keep the worker, its vault and its identities separate from other automation.

| Mode | Installation token | Delegated user token |
| --- | --- | --- |
| `observe`, no `QUEUE_AUTH_CONFIG` | None; public, anonymous reads | None |
| `observe`, configured | Read only | Not loaded |
| `approve` | Read only | Submit an approval, never merge, rebase or rerun |
| `merge` | Reads, rebase comment, rerun failed jobs, squash merge | Submit an approval; **never** merge as the user |
| `merge --maintainer-rebase` | Reads (including the maintainer's push permission), rerun failed jobs, squash merge | Submit an approval or the exact `@dependabot rebase` PR comment |

`GET /user` verifies the exact configured login before every delegated write. By default only
the review POST uses that credential. With `--maintainer-rebase` the only extra delegated
operation is `POST /repos/{owner}/{repo}/issues/{pr}/comments` with the fixed rebase command.
The installation token checks the maintainer's effective push access first; the returned
comment must match the verified account ID, login, type and command. There is no fallback to
another identity. `FromEnv` validates files locally. Installation tokens are minted when needed.

## Install and authorize one GitHub App

Use the existing personally owned **`jaydip-dependabot-queue`** registration for both identities. Installing the app lets the worker act as the app; a separate maintainer authorization of **the same app** lets it submit a review as that user. Neither step substitutes for the other.

1. **Choose installation visibility.** A private personal app (*Only on this account*) can be installed only on its owning personal account, not on `open-policy-agent`, even if the owner maintains OPA repositories. To use this personal registration across owners, set it to public (*Any account*) and give an OPA organization owner the [installation link](https://github.com/apps/jaydip-dependabot-queue/installations/new). Public makes the app **installable**, not installed or granted access; it does not require a Marketplace listing. If OPA requires a private app instead, the registration must be owned by OPA. See [GitHub's visibility rules](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/making-a-github-app-public-or-private).
2. Have OPA approve the installation on **Only select repositories**: `open-policy-agent/gatekeeper`, `open-policy-agent/gatekeeper-library`, `open-policy-agent/cert-controller`, `open-policy-agent/frameworks`. Leave webhooks disabled and do not grant branch-protection or ruleset bypass. Configure the numeric **App ID**. The worker can discover the **OPA installation ID** at runtime; discovery does not install or authorize the app. Do not run PR code with either credential.
3. **Grant permissions for the highest mode you intend to run.** Authenticated observation needs **Metadata** (implicit), **Checks**, **Commit statuses**, **Actions**, **Contents** and **Pull requests**, all read-only. For `approve`, grant **Pull requests: write** on the app for the maintainer review; the *installation token* remains read-only. For `merge`, grant **Actions: write** (rerun failed jobs) and **Contents: write** (SHA-bound squash merge). Installation-authored rebase comments need **Pull requests: write**; with `--maintainer-rebase`, the installation token is narrowed to **Pull requests: read**, and the delegated token supplies the existing PR write permission. Set repository **Administration** to **No access**. Do not grant bypass, Workflows, Issues, organization or account permissions, or substitute a personal credential.
4. Generate the app's RSA private key and provision the PEM as a Key Vault **secret**. From a private operator workstation, use a protected PEM file (0600, outside the repository) and a trusted, preauthenticated Azure CLI with debug logging off. This imports the file itself so CSI mounts PEM, not a quoted or base64-encoded string:

   ```sh
   az keyvault secret set --vault-name "$vault" --name worker-app-key \
     --file "$pem_path" --encoding utf-8 --output none --only-show-errors
   ```

   Use an unencrypted PKCS#1 or PKCS#8 key of at least 2048 bits. Only the file **path** is a command argument. Do not put the key in Git, a ConfigMap, an env var, an image, a log or a Kubernetes Secret. Protect and dispose of the downloaded copy according to your key-handling policy.
5. For `approve` or `merge`, enable device flow and expiring user-to-server tokens on `jaydip-dependabot-queue`. Have the intended maintainer authorize it under the correct SSO session if applicable, using this registration's **OAuth client ID**, not its App ID. Unlike installation tokens, the delegated token is **not narrowed at mint to review-only**: it can exercise the intersection of the app's grants and the maintainer's access. With one merge-capable app, that may include merging if the token is used outside this worker. The worker uses it only for the specific operations in the table above. Branch rules still decide whether a review counts.

The OPA installation ID does not scope the delegated token or the app signing key. Other installations accessible to the maintainer can expand the user token's reach; the signing key can mint tokens for any installation of the app. Protect the key and review installations rather than relying on the worker's allowlist alone.

**Optional tighter boundary:** If delegated-token exposure must exclude Contents and Actions writes at GitHub itself, use a second reviewer app with just **Pull requests: write** and implicit **Metadata: read**, installed on the same four repos. Use its client ID for maintainer authorization and rotation; keep the worker App ID, OPA installation ID and PEM unchanged. A second registration is not needed for the standard setup.

### How the worker verifies an installation token

1. On a cache miss the worker signs a short RS256 app JWT using the mounted PEM. If `installation_id` is omitted, it sends that JWT to the fixed [repository installation endpoint](https://docs.github.com/en/rest/apps/apps?apiVersion=2022-11-28#get-a-repository-installation-for-the-authenticated-app): `GET https://api.github.com/repos/open-policy-agent/gatekeeper/installation`. It requires a positive installation ID, the configured App ID, organization target and account type, the exact `open-policy-agent` login, `repository_selection: selected`, and an explicitly null `suspended_at` with no suspending user. A 404, suspension, or mismatch stops the mint. A configured installation ID skips this lookup; a failed explicit ID is never replaced by discovery.
2. The worker posts the four fixed repository names and mode-specific permissions to `/app/installations/{id}/access_tokens` on `api.github.com`. It checks the token kind, expiry, and returned permissions (only implicit `metadata: read` may be extra), and rejects any reported selection other than `selected`. The lookup's `selected` flag is **not** proof of which repositories the token can access.
3. If the mint includes `repositories`, its full names must match the four OPA repositories exactly, with no duplicates or extras. GitHub's [mint response schema](https://docs.github.com/en/rest/apps/apps?apiVersion=2022-11-28#create-an-installation-access-token-for-an-app) makes that field optional. **Only when it is omitted**, the worker authenticates **the newly minted token**, not the JWT or reviewer, to [`GET /installation/repositories`](https://docs.github.com/en/rest/apps/installations?apiVersion=2022-11-28#list-repositories-accessible-to-the-app-installation) on `api.github.com`. One page of up to five must show `total_count: 4`, all four exact full names, and no pagination. An empty, null, malformed or conflicting mint list is rejected, not retried through another source. Missing permissions or unverifiable repository evidence never authorize use of the token.

The worker never uses URLs from installation records, redirects or pagination links. Only a verified token is cached, in memory. Cache hits make **no** authentication requests; at the five-minute renewal margin the worker reopens the mounted PEM and repeats discovery (if enabled) and scope verification. A failed renewal returns no stale token. Keep the node clock synchronized.

## Wire the worker

Set **only** `QUEUE_AUTH_CONFIG=/etc/dependabot-queue/auth.json` for worker authentication. Mount that non-secret JSON from an operator-controlled read-only ConfigMap. This example uses discovery; substitute the real App ID and canonical, case-sensitive GitHub login:

```json
{
  "app_id": "<numeric worker app ID>",
  "private_key_file": "/mnt/secrets-store/worker-app-key",
  "reviewer_login": "<expected maintainer login>",
  "reviewer_token_file": "/mnt/secrets-store/reviewer-access"
}
```

To pin the known OPA installation instead, add `"installation_id": "<OPA installation ID>"`. Both IDs must be positive decimal **strings** without signs, spaces or leading zeros. Omit the field for discovery; `null`, `""` and JSON numbers are invalid.

Omit the two `reviewer_` fields in configured `observe`; do not mount the reviewer secret in that mode. File paths must be absolute. Configuration changes (IDs, paths, login or mode) require a worker restart. Credential **contents** do not.

Use a **separate, read-only Secrets Store CSI volume** at `/mnt/secrets-store`. In the Azure `SecretProviderClass`, select `worker-app-key` and, only for mutation modes, `reviewer-access` by `objectName`, `objectType: secret` and an **unpinned** `objectVersion` (latest). Use `objectAlias` if the local filenames differ. Set `clientID`, `tenantId` and `keyvaultName` for the dedicated reader identity. Enable [CSI autorotation](https://learn.microsoft.com/azure/aks/csi-secrets-store-configuration-options); mount the volume directory, **not `subPath` or environment values**. Set restrictive readable file permissions for the worker UID/group and verify readability without printing contents. Do not configure synced `secretObjects`.

`reviewer-access` is a **single** JSON secret with `token` (GitHub App user access token) and `expires_at` (UTC RFC 3339). The worker reopens that file and checks `ghu_` plus the expiry margin (more than two minutes remain; no more than eight hours plus one minute's clock skew), then authenticates it to `https://api.github.com/user`. A PAT, installation token, OAuth-app token, wrong user/type, revoked token, unverifiable response, stale file or redirect cannot authorize an approval. Expiry metadata is trusted from the credential publisher; limit who can write both that secret and the expected login. An access envelope from an untrusted publisher is not proof of which app issued it.

## Publish fresh reviewer credentials

The Linux `rotate` command is a separate **one-shot** job for AKS Workload Identity and public Azure Key Vault. The worker never reads refresh material or writes vault secrets. Neither anonymous nor authenticated `observe` needs a rotator or a user authorization.

**Bootstrap inputs:** the public **OAuth client ID** of `jaydip-dependabot-queue` (or the optional reviewer app), canonical maintainer login, vault DNS label, tenant and managed identity GUIDs, AKS OIDC issuer, namespace, service account names, and the worker app installation inputs above.

1. Enable the cluster's [OIDC issuer and Workload Identity](https://learn.microsoft.com/azure/aks/workload-identity-deploy-cluster). Federate **separate** user-assigned identities to the exact subjects `system:serviceaccount:<namespace>:<reader-sa>` and `system:serviceaccount:<namespace>:<rotator-sa>`, audience `api://AzureADTokenExchange`. Annotate each service account with its own `azure.workload.identity/client-id`; set `azure.workload.identity/use: "true"` on the respective pod templates. No wildcard subjects, static Azure client secrets, node identity fallback or application Kubernetes API privileges.
2. Use an RBAC-enabled dedicated vault. The CSI identity needs `Microsoft.KeyVault/vaults/secrets/getSecret/action` on only `worker-app-key` and, where needed, `reviewer-access`. The rotator identity needs only `getSecret/action` and `setSecret/action` on `reviewer-rotation` (private state) and `reviewer-access` (publication); **no access to the worker signing key**. Scope data actions to those secret resource IDs; never give the worker access to `reviewer-rotation`, including older versions. The bootstrap operator must be authorized separately. If assigning at individual secret scope requires existing objects, provision the initial private state and an empty `{}` access record before assignment. Protect the CSI configuration, pod templates, service accounts and federation from edits by untrusted users.
3. **Stop the writer.** Use one dedicated namespace in one cluster for this vault's rotator, including manual Jobs. Create a new CronJob suspended, or suspend the existing one (substitute its actual name and context):

   ```sh
   kubectl --context "$context" -n "$namespace" patch cronjob "$rotator" \
     --type=merge -p '{"spec":{"suspend":true}}'
   kubectl --context "$context" -n "$namespace" get cronjobs,jobs
   ```

   Suspension does **not** stop an existing Job: wait for every Job and its pods to finish. Do not kill an in-progress refresh. Keep GitOps/controllers from resuming the schedule, and prohibit manual Jobs, other vault writers and simultaneous recovery during enrollment. Use `observe` or suspend the worker during recovery.

4. **Enroll from your own private, unrecorded Linux TTY** (not an agent, CI, a pipeline, remote support session or shared terminal). Use trusted local tools and an already-authenticated Azure CLI. For an AKS subscription administrator, use the [one-command wrapper](../scripts/enroll-aks.sh):

   ```sh
   bash scripts/enroll-aks.sh "$subscription" "$resource_group" "$cluster" "$vault" "$app_client_id" "$reviewer"
   ```

   To use a **trusted SSH workstation**, add `--trusted-ssh` immediately after `scripts/enroll-aks.sh`
   (or pass it directly to `enroll.py`). The remote host receives the GitHub tokens during the exchange.
   Use a private, unrecorded foreground terminal accessible only to you, on a host whose administrators
   you trust with those tokens. The flag does not permit CI, pipes, shared/recorded terminals or unattended
   confirmation. Enrollment prompts expire after 15 minutes; the wrapper still revokes its temporary role.

   This requires Bash, `python3`, `jq`, `az`, `kubectl`, and `kubelogin`. It uses a private temporary kubeconfig rather than switching contexts, checks that the rotator is suspended, and offers a temporary Secrets Officer grant on **only** `reviewer-rotation`. This grants read/delete as well as set on that single secret. It never grants access to the signing key, never removes an existing assignment, and verifies removal of its own assignment on exit. On an untrappable interruption, reconcile the specific assignment ID printed before the grant. It does not resume a rotator or start a PR review.

   If you already have the narrower required permissions and a trusted kubeconfig, use the helper directly. All flags below are **public identifiers**:

   ```sh
   python3 -I scripts/enroll.py --subscription "$subscription" --client-id "$app_client_id" --reviewer-login "$reviewer" \
     --vault "$vault" --context "$context" --namespace "$namespace"
   ```

   Confirm the displayed target. Open **`https://github.com/login/device`** yourself, enter the short code **only there**, and verify `jaydip-dependabot-queue` and your maintainer account. Never paste codes or tokens into chat, CI or a ticket. The helper requests `offline_access`, polls respecting GitHub's interval, checks both token kinds and deadlines, and verifies the exact case-sensitive `GET /user` login. Only a valid refresh grant is piped into `az keyvault secret set --file /dev/stdin --output none` for `reviewer-rotation`. It does not persist the device response or access token, receive a PEM, or create a Kubernetes Secret. The rotator exchanges under the configured client ID before publishing access to the CSI volume.

   The bootstrap operator needs **version metadata** and **set** on `reviewer-rotation` only; the helper does not list the vault or read any existing secret value. Grant namespace-scoped list for CronJobs, Jobs and pods, and create/get/list/delete for coordination Leases. The helper acquires the non-secret `dependabot-queue-enrollment` Lease, checks that **all** schedules are suspended and no Job is pending/running, and rechecks writer state and vault version IDs before publication. Existing state is refused by default. Only for deliberate recovery after draining writers and revoking the prior grant, add `--replace-existing` and type the explicit replacement confirmation. Key Vault secret-set is **not a compare-and-swap**: the Lease coordinates enrollment helpers, not the rotator or out-of-band writers. The maintenance window above is required.

   An interrupted enrollment can leave a Lease or an ambiguous vault write. Do not automatically delete the Lease, retry with replacement, or purge a soft-deleted secret. Verify no enrollment process or writer remains and inspect **version metadata** without reading values. Only then may a designated operator clear the stale Lease (`kubectl --context "$context" -n "$namespace" delete lease dependabot-queue-enrollment`). If the grant's disposition is uncertain, revoke and re-enroll rather than guessing.

5. Package the rotator separately or include its binary in a trusted image:

   ```sh
   CGO_ENABLED=0 GOOS=linux go build -trimpath -o bin/rotate ./internal/auth/cmd/rotate
   ```

   Invoke `rotate /etc/dependabot-queue/rotator.json`; the absolute path contains only:

   ```json
   {
     "vault_name": "<vault DNS label, not a URL>",
     "client_id": "<OAuth client ID of the app authorized by the maintainer>",
     "reviewer_login": "<same canonical maintainer login>"
   }
   ```

   Configure a dedicated CronJob e.g. `*/15 * * * *` with `concurrencyPolicy: Forbid`, `parallelism: 1`, `completions: 1`, `backoffLimit: 0`, `restartPolicy: Never` and a deadline allowing the two-minute reconciliation timeout. **Every** writer, including one-off recovery Jobs, must mount the **same** Azure Disk `ReadWriteOncePod` PVC at `/var/lib/dependabot-queue-rotator` (writable by the rotator UID). The binary takes an exclusive file lock there. Do not use a pod-local directory, `emptyDir` or a second cluster/writer for the same vault state. The volume stores a lock, not credentials.

   The WI webhook provides `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and `AZURE_FEDERATED_TOKEN_FILE`. Only the rotator consumes them directly. It exchanges the projected assertion at `login.microsoftonline.com` for the `https://vault.azure.net/.default` scope and accesses only `https://<vault_name>.vault.azure.net`; it never follows a discovered vault URL. GitHub calls go only to `github.com` (refresh form body) and `api.github.com` (identity). Provide trusted CA roots and direct HTTPS egress; no proxy, device login, CLI token or custom host fallback is used by the binaries.

   After enrollment succeeds and only this writer is authorized, resume with the same `kubectl patch cronjob` command and `{"spec":{"suspend":false}}`. Check the Job result and that `reviewer-access` is published and projected by managed CSI using version metadata only. Keep the worker in observation until that step succeeds.

## Rotation, verification and recovery

* The rotator checks the private pair and repairs missing/stale publication without re-exchanging a still-fresh refresh token. At one hour remaining it persists a `refreshing` intent, exchanges the **single-use** refresh token, saves **both** new credentials in a single private vault version, verifies `/user`, then publishes only the access envelope. Successful refresh invalidates the previous access **and** refresh token. Until CSI projects the new version, approvals can temporarily receive 401. They must remain held, not fall back to another credential.
* There is no cross-service transaction. A crash, loss of the exchange response or failed private-state write can leave `phase: refreshing`. The next run refuses to replay the old grant. Suspend writers, check the latest private phase **without logging secret values**; if still ambiguous, revoke that reviewer app authorization and reseed from a new maintainer device authorization. Never restore an old Key Vault version as a shortcut. If the private pair was saved but publication failed, fix vault/identity availability and rerun normally. Alert on failed or missed Jobs, stale CSI versions, rejected identity and approaching expiry.
* Rotate the worker app key by generating a second key, writing a new vault version, waiting for CSI propagation and confirming a successful mint (e.g. restart in authenticated `observe` to clear the cache). Then remove the old GitHub key. Deleting a key does not guarantee instant invalidation of an already issued installation token; in an incident suspend/revoke the installation and remove the compromised key.
* Test offline: `go test -race ./internal/auth/... ./internal/github` and `python3 -I -B -m unittest discover -s scripts -p test_enroll.py`. The tests generate a local RSA key, fake GitHub, Entra, Key Vault, CLI calls and CSI file replacement, and check which credential reaches each operation. No account, cluster or existing token is needed.
* Before a rollout, verify GitHub shows only the four selected repositories, no bypass, the intended app permissions, and the correct maintainer grant. Check volume/CSI version metadata and the rotator's exit code, not Secret values. Run anonymous then authenticated `observe` first. Only after an authorized approval-only pilot, verify the recorded reviewer and tested head in GitHub and that the intended branch rule actually counts the review. Enable `merge` separately; never declare rule satisfaction from `/user` alone.
* To stop worker writes, switch to `observe` (or suspend the worker) and suspend the rotator. To return to anonymous observation, also remove `QUEUE_AUTH_CONFIG` and the secret mount. If credentials may have escaped, revoke the maintainer's grant and suspend or uninstall the affected app installation; changing worker mode alone does not revoke credentials.

GitHub references: [app JWT](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app), [installation grants](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app), [user-token expiry and refresh](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/refreshing-user-access-tokens).

# GitHub authentication

Start in `observe` with **no credentials**. The worker never reads `GH_TOKEN`, `GITHUB_TOKEN`, a PAT, `gh`/Git credential stores or a kubeconfig. No webhook is needed. Keep the worker, its vault and its identities separate from other automation.

| Mode | Installation token | Delegated user token |
| --- | --- | --- |
| `observe`, no `QUEUE_AUTH_CONFIG` | None; public, anonymous reads | None |
| `observe`, configured | Read only | Not loaded |
| `approve` | Read only | Submit an approval, never merge, rebase or rerun |
| `merge` | Reads, rebase comment, rerun failed jobs, squash merge | Submit an approval; **never** merge as the user |

`GET /user` is the identity check before each use of the approval credential. Only the review POST uses that credential for a repository operation. Missing or invalid configured credentials are errors; there is no anonymous or ambient fallback. `FromEnv` validates files locally, not over the network. Installation tokens are minted when first needed.

## Install and authorize one GitHub App

Use the existing personally owned **`jaydip-dependabot-queue`** registration for both identities. Installing the app lets the worker act as the app; a separate maintainer authorization of **the same app** lets it submit a review as that user. Neither step substitutes for the other.

1. **Choose installation visibility.** A private personal app (*Only on this account*) can be installed only on its owning personal account, not on `open-policy-agent`, even if the owner maintains OPA repositories. To use this personal registration across owners, set it to public (*Any account*) and give an OPA organization owner the [installation link](https://github.com/apps/jaydip-dependabot-queue/installations/new). Public makes the app **installable**, not installed or granted access; it does not require a Marketplace listing. If OPA requires a private app instead, the registration must be owned by OPA. See [GitHub's visibility rules](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/making-a-github-app-public-or-private).
2. Have OPA approve the installation on **Only select repositories**: `open-policy-agent/gatekeeper`, `open-policy-agent/gatekeeper-library`, `open-policy-agent/cert-controller`, `open-policy-agent/frameworks`. Leave webhooks disabled and do not grant branch-protection or ruleset bypass. Use the numeric **App ID** and the **OPA installation ID**, not a personal installation ID. Do not run PR code with either credential.
3. **Grant permissions for the highest mode you intend to run.** Authenticated observation needs **Metadata** (implicit), **Checks**, **Commit statuses**, **Actions**, **Contents** and **Pull requests**, all read-only. For `approve`, raise **Pull requests** to **write** on the app so the maintainer can approve; the *installation token* is still minted read-only. For `merge`, also grant **Actions: write** (rerun failed jobs) and **Contents: write** (SHA-bound squash merge); the installation uses **Pull requests: write** for the `@dependabot rebase` comment. An OPA owner must approve increases in installation permissions. No Issues, Administration, Workflows, organization or account permissions are requested. Hold PRs that need a missing permission; do not auto-elevate.
4. Generate the app's RSA private key and provision the PEM as a Key Vault **secret** (e.g. `worker-app-key`). Use an unencrypted PKCS#1 or PKCS#8 key of at least 2048 bits. Do not put it in Git, a ConfigMap, an env var, an image, a log, a command argument or a Kubernetes Secret.
5. For `approve` or `merge`, enable device flow and expiring user-to-server tokens on `jaydip-dependabot-queue`. Have the intended maintainer authorize it under the correct SSO session if applicable, using this registration's **OAuth client ID**, not its App ID. Unlike installation tokens, the delegated token is **not narrowed at mint to review-only**: it can exercise the intersection of the app's grants and the maintainer's access. With one merge-capable app, that may include merging if the token is used outside this worker. Here `GET /user` verifies the identity; the only repository request using the token is `POST /repos/{owner}/{repo}/pulls/{number}/reviews` with `APPROVE` and the tested head SHA. Branch rules still decide whether that review counts.

The configured OPA installation ID does not scope the delegated token or the app signing key. Other installations accessible to the maintainer can expand the user token's reach; the signing key can mint tokens for any installation of the app. Protect the key and review installations rather than relying on the worker's allowlist alone.

**Optional tighter boundary:** If delegated-token exposure must exclude Contents and Actions writes at GitHub itself, use a second reviewer app with just **Pull requests: write** and implicit **Metadata: read**, installed on the same four repos. Use its client ID for maintainer authorization and rotation; keep the worker App ID, OPA installation ID and PEM unchanged. A second registration is not needed for the standard setup.

The worker signs a short RS256 app JWT, posts an explicit four-name `repositories` list and mode-specific `permissions` to GitHub, then checks all four returned full names (including the owner) and the returned permissions. It never asks for a default, all-repository grant. A scoped installation token stays only in memory until its five-minute renewal margin. Each renewal reopens the mounted PEM; a failed renewal returns no stale token. Keep the node clock synchronized.

## Wire the worker

Set **only** `QUEUE_AUTH_CONFIG=/etc/dependabot-queue/auth.json` for worker authentication. Mount that non-secret JSON from an operator-controlled read-only ConfigMap. Substitute the real IDs and canonical, case-sensitive GitHub login:

```json
{
  "app_id": "<numeric worker app ID>",
  "installation_id": "<numeric installation ID>",
  "private_key_file": "/mnt/secrets-store/worker-app-key",
  "reviewer_login": "<expected maintainer login>",
  "reviewer_token_file": "/mnt/secrets-store/reviewer-access"
}
```

Omit the two `reviewer_` fields in configured `observe`; do not mount the reviewer secret in that mode. File paths must be absolute. Configuration changes (IDs, paths, login or mode) require a worker restart. Credential **contents** do not.

Use a **separate, read-only Secrets Store CSI volume** at `/mnt/secrets-store`. In the Azure `SecretProviderClass`, select `worker-app-key` and, only for mutation modes, `reviewer-access` by `objectName`, `objectType: secret` and an **unpinned** `objectVersion` (latest). Use `objectAlias` if the local filenames differ. Set `clientID`, `tenantId` and `keyvaultName` for the dedicated reader identity. Enable [CSI autorotation](https://learn.microsoft.com/azure/aks/csi-secrets-store-configuration-options); mount the volume directory, **not `subPath` or environment values**. Set restrictive readable file permissions for the worker UID/group and verify readability without printing contents. Do not configure synced `secretObjects`.

`reviewer-access` is a **single** JSON secret with `token` (GitHub App user access token) and `expires_at` (UTC RFC 3339). The worker reopens that file and checks `ghu_` plus the expiry margin (more than two minutes remain; no more than eight hours plus one minute's clock skew), then authenticates it to `https://api.github.com/user`. A PAT, installation token, OAuth-app token, wrong user/type, revoked token, unverifiable response, stale file or redirect cannot authorize an approval. Expiry metadata is trusted from the credential publisher; limit who can write both that secret and the expected login. An access envelope from an untrusted publisher is not proof of which app issued it.

## Publish fresh reviewer credentials

The Linux `rotate` command is a separate **one-shot** job for AKS Workload Identity and public Azure Key Vault. The worker never reads refresh material or writes vault secrets. Neither anonymous nor authenticated `observe` needs a rotator or a user authorization.

**Bootstrap inputs:** the public **OAuth client ID** of `jaydip-dependabot-queue` (or the optional reviewer app), canonical maintainer login, vault DNS label, tenant and managed identity GUIDs, AKS OIDC issuer, namespace, service account names, and the worker app installation inputs above.

1. Enable the cluster's [OIDC issuer and Workload Identity](https://learn.microsoft.com/azure/aks/workload-identity-deploy-cluster). Federate **separate** user-assigned identities to the exact subjects `system:serviceaccount:<namespace>:<reader-sa>` and `system:serviceaccount:<namespace>:<rotator-sa>`, audience `api://AzureADTokenExchange`. Annotate each service account with its own `azure.workload.identity/client-id`; set `azure.workload.identity/use: "true"` on the respective pod templates. No wildcard subjects, static Azure client secrets, node identity fallback or application Kubernetes API privileges.
2. Use an RBAC-enabled dedicated vault. The CSI identity needs `Microsoft.KeyVault/vaults/secrets/getSecret/action` on only `worker-app-key` and, where needed, `reviewer-access`. The rotator identity needs only `getSecret/action` and `setSecret/action` on `reviewer-rotation` (private state) and `reviewer-access` (publication); **no access to the worker signing key**. Scope data actions to those secret resource IDs; never give the worker access to `reviewer-rotation`, including older versions. The bootstrap operator must be authorized separately. If assigning at individual secret scope requires existing objects, provision the initial private state and an empty `{}` access record before assignment. Protect the CSI configuration, pod templates, service accounts and federation from edits by untrusted users.
3. Suspend the rotator and ensure no writer is running during seed/recovery. On a protected admin machine initiate GitHub's [device flow](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app#using-the-device-flow-to-generate-a-user-access-token): `POST https://github.com/login/device/code` with form field `client_id`. Use `Accept: application/json`. The maintainer enters the one-time user code at `https://github.com/login/device` and verifies the app, organization and account. Poll `POST https://github.com/login/oauth/access_token` with form fields `client_id`, `device_code` and `grant_type=urn:ietf:params:oauth:grant-type:device_code`. Respect `interval`, `slow_down`, denial and expiry. Do not follow redirects or put secret form fields in URLs. Only use the **device** flow here: its refresh needs no OAuth client secret.
4. Verify the returned `ghu_` access token using `GET https://api.github.com/user` (Bearer authorization; no redirect); require `type == "User"` and the exact expected login. Require `token_type=bearer`, an expiring access token, a `ghr_` refresh token and positive `refresh_token_expires_in`. Never print token values. Seed `reviewer-rotation` as **one JSON secret**. Given a protected file containing the successful OAuth response, this transform keeps secrets out of argv and stores only the refresh grant. The first rotator run must exchange it under the configured app client ID before anything is published. `$issued` is the Unix timestamp captured **just before the successful exchange**, not the later upload time.

   ```sh
   # Use a private operator-controlled directory (0700), outside any checkout.
   # No shell tracing, HTTP verbose output, shared logs or terminal recording.
   umask 077
   jq -ce --argjson t "$issued" '
     select(.token_type == "bearer" and (.access_token | startswith("ghu_"))
       and (.refresh_token | startswith("ghr_")) and .expires_in > 120
       and .expires_in <= 28800 and .refresh_token_expires_in > .expires_in)
     | {phase:"ready",refresh_token,refresh_expires_at:(($t+.refresh_token_expires_in)|todateiso8601)}' \
     "$oauth_response_file" > "$private_state_file" &&
   az keyvault secret set --vault-name "$vault" --name reviewer-rotation \
     --file "$private_state_file" --output none --only-show-errors
   ```

   Use a dedicated bootstrap identity, not the worker's identity. Protect and remove local OAuth response, state and device files according to your secret-handling policy. Never paste a secret into an issue, manifest, shell history or this config.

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

## Rotation, verification and recovery

* The rotator checks the private pair and repairs missing/stale publication without re-exchanging a still-fresh refresh token. At one hour remaining it persists a `refreshing` intent, exchanges the **single-use** refresh token, saves **both** new credentials in a single private vault version, verifies `/user`, then publishes only the access envelope. Successful refresh invalidates the previous access **and** refresh token. Until CSI projects the new version, approvals can temporarily receive 401. They must remain held, not fall back to another credential.
* There is no cross-service transaction. A crash, loss of the exchange response or failed private-state write can leave `phase: refreshing`. The next run refuses to replay the old grant. Suspend writers, check the latest private phase **without logging secret values**; if still ambiguous, revoke that reviewer app authorization and reseed from a new maintainer device authorization. Never restore an old Key Vault version as a shortcut. If the private pair was saved but publication failed, fix vault/identity availability and rerun normally. Alert on failed or missed Jobs, stale CSI versions, rejected identity and approaching expiry.
* Rotate the worker app key by generating a second key, writing a new vault version, waiting for CSI propagation and confirming a successful mint (e.g. restart in authenticated `observe` to clear the cache). Then remove the old GitHub key. Deleting a key does not guarantee instant invalidation of an already issued installation token; in an incident suspend/revoke the installation and remove the compromised key.
* Test offline: `go test -race ./internal/auth/... ./internal/github`. The tests generate a local RSA key, fake GitHub, Entra, Key Vault and CSI file replacement, and check which credential reaches each repository operation. No account, cluster or existing token is needed.
* Before a rollout, verify GitHub shows only the four selected repositories, no bypass, the intended app permissions, and the correct maintainer grant. Check volume/CSI version metadata and the rotator's exit code, not Secret values. Run anonymous then authenticated `observe` first. Only after an authorized approval-only pilot, verify the recorded reviewer and tested head in GitHub and that the intended branch rule actually counts the review. Enable `merge` separately; never declare rule satisfaction from `/user` alone.
* To stop worker writes, switch to `observe` (or suspend the worker) and suspend the rotator. To return to anonymous observation, also remove `QUEUE_AUTH_CONFIG` and the secret mount. If credentials may have escaped, revoke the maintainer's grant and suspend or uninstall the affected app installation; changing worker mode alone does not revoke credentials.

GitHub references: [app JWT](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app), [installation grants](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app), [user-token expiry and refresh](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/refreshing-user-access-tokens).

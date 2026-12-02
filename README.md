# Dependabot Queue

An outbound-only Go worker for four `open-policy-agent` repositories: `gatekeeper`,
`gatekeeper-library`, `cert-controller`, and `frameworks`. It uses GitHub's API; it does not
clone repositories, execute PR code, look for labels, or receive webhooks. It is independent
of any review service on the cluster.

## What it does

Each repository has its own worker. Within a repository it processes the oldest eligible
non-draft Dependabot PR first. An older PR whose CI cannot be retried, or still fails
after its retry budget is spent, stays open and yields to newer PRs. An older PR with
pending CI waits **in that repository only**.
Observation reports every selected candidate, including those behind a waiting PR.

| Situation | Behavior in `merge` mode |
| --- | --- |
| Wrong bot ID, fork, non-`master` base, or unverified/human commits | Skip regardless of file policy; never check out or execute PR code. |
| Behind/conflicting branch | Request `@dependabot rebase` for this head/base. A posted comment is not a successful rebase. Reinspect the head, base and checks before approving. |
| Failed CI | The merge overlay retries failed jobs in each verified affected Actions workflow in up to **two rounds per PR head commit**, including failed tests, cancellations and timeouts. Wait for the results; never approve an unsuccessful check. Without `--retry-failed-ci`, retry only proven runner-acquisition failures. |
| Green current commit | Submit an explicitly automated approval **on that SHA** using the authorized maintainer's GitHub App user token. |
| GitHub auto-merge is already enabled | Approve the eligible green head and let GitHub finish with the **existing** squash, merge, or rebase method. Never submit a competing direct merge. |
| GitHub counts that review and reports the PR clean, with no auto-merge enabled | Reinspect, then squash-merge with GitHub's expected-head-SHA guard. Never bypass a protection or required merge queue. |
| Crash or ambiguous write response | Quarantine the PR rather than repeat a possible review, rerun, comment, or merge. Continue other queues. |

The CLI's default file policy covers selected Go module manifests and **digest-only** changes to
existing `FROM` references in known Dockerfiles. `--all-dependabot-paths` opts into trusting
**all changed paths** in a verified Dependabot-only commit chain, including CI workflows,
vendored source, and new or deleted files. This is a trust decision: green CI isn't an
independent review of a change to CI itself. The worker still verifies the author, commits,
base, head and required checks; it does not fetch files to run them or grant itself additional
permissions.
`--all-eligible` selects PRs; it does **not** by itself enable the broader file policy.
The [queue operations guide](internal/queue/README.md) describes journal durability, limits and recovery.

The AKS worker runs in `--repository-ci` mode. It reads GitHub's [branch summary](https://docs.github.com/en/rest/branches/branches#get-a-branch)
and [active rules for the base branch](https://docs.github.com/en/rest/repos/rules#get-rules-for-a-branch)
on inspection and before a write, checks required contexts and their configured publishers,
and evaluates every reported check/status on the exact head. It also needs positive CI
evidence: a successful repository-scoped GitHub Actions job or a successful check from a
publisher the repository explicitly requires. GitHub's PR rollup must agree. No CI,
pending checks, an absent required context, or unreadable rules do **not** count as green.
A path-filtered workflow that is neither required nor reported is not a missing check.
An active required-workflow rule that cannot be verified from named status checks
holds the PR rather than inferring success.
For example, `website/yarn.lock` can pass Gatekeeper's website CI without running Go unit tests.
There is no website-specific exception or change to repository protections.

## Build and try without credentials

Linux; Go 1.25 or newer; no external Go modules. The runtime image has no shell.

```sh
go test -race -shuffle=on ./...
go vet ./...
go build -o bin/queue ./cmd/queue
./bin/queue --mode=observe --once \
  --candidates='open-policy-agent/gatekeeper#123,open-policy-agent/frameworks#456'
```

Replace example PR numbers with actual open Dependabot PRs. Omit `--candidates` to observe all four
queues. `--once` exits nonzero on an incomplete pass; the long-running worker logs errors and
resumes polling. Logs contain repository, PR, tested commit and decision, not token bodies.
Anonymous REST reads share GitHub's low per-IP quota and cannot determine authoritative review
or merge readiness. Use a bounded pilot. The default interval is **two hours anonymously**, **one
minute with a configured installation**; long-running anonymous polls below one hour are rejected.

## Deploy alongside an existing service on AKS

Build from a reviewed commit; publish to a registry your cluster already trusts. Use a verified
image digest, not a floating tag. Pass an explicit kubeconfig/context; don't change the cluster's
current context. The observer uses a separate namespace, no RBAC grants, no mounted token,
no credentials, no public endpoint and no persistent volume.

```sh
docker build --network=none -t "$IMAGE_TAG" .
docker push "$IMAGE_TAG"
# IMAGE is a fully qualified <registry>/<repo>@sha256:<digest>
kubectl --context "$CONTEXT" apply -f deploy/namespace.yaml -f deploy/network.yaml
kubectl set image --local -f deploy/observer.yaml worker="$IMAGE" -o yaml |
  kubectl --context "$CONTEXT" apply -f -
kubectl --context "$CONTEXT" -n dependabot-queue rollout status deployment/observer
kubectl --context "$CONTEXT" -n dependabot-queue logs deployment/observer
```

The included NetworkPolicy assumes cluster DNS via `kube-system/kube-dns` and public HTTPS
egress, and excludes private/link-local/metadata destinations. Adapt DNS or approved egress
for your cluster. Use an egress firewall if you need domain-level restrictions.

### Authenticated observation (no GitHub writes)

Use the [authentication guide](docs/authentication.md) to grant the reader identity
access to the named Key Vault secret. Set `READER_CLIENT_ID`, `TENANT_ID`, `VAULT_NAME`
and `APP_ID` to the public identifiers; none of them is a credential. Render the
following **only** for the selected cluster. The CSI mount is read-only and no
Kubernetes Secret or reviewer credential is created.
AKS CSI exposes these files as `root:root` and kubelet does not change the group on
a read-only CSI mount. Only the single nonroot worker gets supplementary **group** 0
to read mode `0440`; it still runs as UID/GID 65532 with no capabilities, no host
mounts, and a read-only root filesystem. Do not mount these volumes into sidecars.

```sh
envsubst '${READER_CLIENT_ID} ${TENANT_ID} ${VAULT_NAME} ${APP_ID}' \
  < deploy/reader.yaml.tmpl | kubectl --context "$CONTEXT" apply -f -
kubectl patch --local --type=strategic -f deploy/observer.yaml \
  --patch-file deploy/authenticated-observer.patch.yaml -o yaml |
  kubectl set image --local -f - worker="$IMAGE" -o yaml |
  kubectl --context "$CONTEXT" apply -f -
kubectl --context "$CONTEXT" -n dependabot-queue rollout status deployment/observer
kubectl --context "$CONTEXT" -n dependabot-queue logs deployment/observer
```

Verify `authenticated:true`, `mode:observe` and completed polls before proceeding.
Reapply the anonymous manifest above to roll back. Never print mounted files or
turn on HTTP tracing to troubleshoot authentication.

### Moving from observe to writes

1. Follow [GitHub authentication and Azure Key Vault setup](docs/authentication.md). Install on
   **only** the four repositories, without admin/bypass rights. Never put your `gh` login, PAT,
   app key, or OAuth token into Git, an image, a command argument or a PR. Confirm maintainers
   accept automated reviews for this policy.
2. Run authenticated observation with `--repository-ci` to preview the repository's checks,
   then verify a single eligible PR before promoting that policy to the standing worker.
   Without this flag the CLI retains its [embedded check policy](cmd/queue/required.json)
   and can take `--required-checks=/etc/dependabot-queue/checks.json` to add explicit jobs.
   The two policies cannot be combined.
3. Give the **single** writer a dedicated `ReadWriteOncePod` Azure Disk PVC. Mount it at
   `/state`; use `--state=/state/queue` so the worker creates its own private subdirectory.
   Use a dedicated service account and read-only CSI credential mount. Keep the rotator identity
   separate. Never start two writers with different journals for the same PRs.
4. Start `--mode=approve --candidates='open-policy-agent/gatekeeper#123'`. Verify in GitHub that
   the current head's review changed from `REVIEW_REQUIRED` to `APPROVED` and is attributed to
   the intended user. This mode **cannot** merge, comment or rerun.
5. Switch to `--mode=merge` with an explicit shortlist first. Only then opt into `--all-eligible`
   for ongoing writes. Both write modes require an explicit scope. To stop, scale the worker to
   zero and suspend the rotator; preserve the PVC and inspect any in-flight intent before resuming.

For a direct merge, merge mode rechecks that the tested head contains the current `master`,
CI is green, GitHub counts the approval, and the PR is clean. It submits a normal squash
merge pinned to that **head** SHA. GitHub enforces the repository's rules; reading the
public branch summary and active status-check rules does not change them or require
**Administration**. No worker mode requests that permission. If `master`
advances between the last read and the merge, GitHub can accept it under a loose policy;
repositories that require a fresh base at that instant should enforce strict checks on GitHub.
A required merge queue or bypass-capable identity is never used as a fallback. The worker
doesn't enable, cancel, or change GitHub auto-merge. When an existing request is present,
GitHub controls the eventual merge and attributes it according to its native auto-merge flow.

The [rotator template](deploy/rotator.yaml.tmpl) starts **suspended**. Render its public
identifiers and immutable image with `envsubst` after configuring the separate rotator identity.
Leave it suspended until private enrollment is complete. After verifying successful rotation,
the [one-shot approval pilot](deploy/approval-pilot.yaml.tmpl) uses the reviewer access
credential (not the refresh grant), one named PR, zero retries and a persistent journal.
Applying that last template is a **live review**, not a dry run. Verify the review, head SHA
and GitHub review decision afterwards; a successful Job alone is not evidence that a
maintainer approval counted.

### Enable recurring approvals after a counted pilot

Wait for the pilot Job to finish and verify its review on GitHub. Keep the pilot's
`queue-state` PVC, `approval-auth` ConfigMap, and `approval-credentials` CSI class.
Do not run a second writer or rerun the pilot while this Deployment is active.
The pilot uses `fsGroupChangePolicy: OnRootMismatch` for initial disk access. The
standing worker uses the same UID/GID **without setting fsGroup**: recursively applying
fsGroup at remount can make private `0700` directories and `0600` checkpoints group
writable, which the worker correctly rejects. If that happened, stop all journal users
and reconcile the existing disk and checksums before restoring only the private modes.
Do not delete or reinitialize the PVC to recover.

**Upgrading an existing worker with `fsGroup: 65532`:** stop it and explicitly remove
that field from the **live** Deployment before applying the rendered manifest. An omitted
field in a new manifest need not remove a value set by a different field manager.

```sh
kubectl --context "$CONTEXT" -n dependabot-queue scale deployment/worker --replicas=0
kubectl --context "$CONTEXT" -n dependabot-queue wait --for=delete pod -l app=dependabot-queue-worker --timeout=120s
kubectl --context "$CONTEXT" -n dependabot-queue patch deployment/worker --type=json \
  -p '[{"op":"test","path":"/spec/replicas","value":0},{"op":"test","path":"/spec/template/spec/securityContext/fsGroup","value":65532},{"op":"remove","path":"/spec/template/spec/securityContext/fsGroup"}]'
```

For either a fresh worker or the completed migration:

```sh
kubectl --context "$CONTEXT" apply -f deploy/network.yaml
kubectl patch --local --type=strategic -f deploy/observer.yaml \
  --patch-file deploy/authenticated-observer.patch.yaml -o yaml |
  kubectl patch --local --type=strategic -f - --patch-file deploy/approval-worker.patch.yaml -o yaml |
  kubectl set image --local -f - worker="$IMAGE" -o yaml |
  kubectl --context "$CONTEXT" apply -f -
```

Verify `deployment/worker` completed a poll with `mode:approve` before scaling the
read-only `deployment/observer` to zero. This worker approves eligible PRs in all four
repositories but does not request merges, rebases, or CI reruns. **Approval-only mode**
also skips PRs with auto-merge armed so its review does not deliberately trigger a merge.
The worker does not turn off GitHub auto-merge and cannot prevent
other actors from changing it after inspection. For rollback, scale `deployment/worker`
to zero, retain the journal, and restore one replica of `deployment/observer`.

### Enable recurring merges after a verified squash

Fence the approval writer and reuse its journal for a one-PR `--mode=merge --once`
pilot (no `--all-eligible`). Verify `merged`, `merged_by`, the tested PR head, and the
resulting squash commit on GitHub; a successful process exit can also mean the PR was
skipped. Only then enable the opt-in [merge overlay](deploy/merge-worker.patch.yaml) on
the **same** worker and release image. The overlay selects all eligible PRs and explicitly
enables `--all-dependabot-paths`; omit that flag to retain the narrow default. Its one replica
and `Recreate` strategy are unchanged. To return to approvals without losing the journal,
reapply the standing approval worker configuration above.

The overlay also selects `--maintainer-rebase`: Dependabot may reject an installation
bot's `@dependabot rebase` command even though GitHub accepted the comment. In this
mode the worker checks the configured maintainer's repository push permission,
posts that **exact** command with the verified delegated identity, and verifies the
returned comment author. CI reruns and merges still use the installation. A previously
confirmed installation comment with no progress for 10 minutes can be followed by
one maintainer comment for the same head/base. An ambiguous write is never replayed.
See the [journal and rollback rules](internal/queue/README.md#state-and-recovery).

The merge overlay enables `--retry-failed-ci --retry-budget=commit`. For example, if a PR has both a failed
unit-test run and a failed E2E run, round one requests **failed jobs only** in each run.
If only E2E stays red, round two retries only E2E. GitHub may also rerun dependent jobs;
the worker does not request a full workflow rerun. The budget counts **worker-issued**
rounds, not GitHub's attempt number on an individual run. A rebase to a **new head SHA**
gets two rounds of its own. A restart, a change to the base alone, or a maintainer rerun
does not replenish them. Returning to an earlier head uses its remaining rounds.
Omitting `--retry-budget` keeps the CLI default of two rounds for the entire PR. GitHub's own
[rerun limits](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/re-run-workflows-and-jobs)
also apply. A stale green result, an untrusted check provider, or someone else's run
never authorizes a review.
`observe` can report this policy without dispatching it, and `approve` never reruns CI.
To restore the PR-wide cap, set `--retry-budget=pr` **on this image**. To stop broad
retries, remove `--retry-failed-ci`. Keep the journal and its PVC; do not downgrade
the image after the first commit-scoped retry. See [state and recovery](internal/queue/README.md#state-and-recovery).

```sh
kubectl --context "$CONTEXT" -n dependabot-queue patch deployment/worker \
  --type=strategic --patch-file deploy/merge-worker.patch.yaml
```

Prefer a custom get/set-only Key Vault role for rotation. If the Azure role-definition
quota prevents creating it, an administrator can explicitly accept **Secrets Officer**
on each of `reviewer-rotation` and `reviewer-access` individually. That role also allows
destructive operations on those two secrets: it is not equivalent to get/set only.
Do not grant it at vault scope or on `worker-app-key`.

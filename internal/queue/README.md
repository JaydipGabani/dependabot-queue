# Operating the polling queue

`Pass` is one poll, not a timer. The caller supplies a deadline, repeats the
poll, and logs returned errors. There is one goroutine per fixed repository;
there is no network call under a shared lock. PRs within one repository are
inspected serially, oldest creation time first (PR number breaks ties).
Overlapping passes are rejected. `Close` waits for the active pass.

| Mode | GitHub behavior |
| --- | --- |
| `observe` | With no selection, inspect candidates across all four repositories. With `--candidates`, list only the named repositories and inspect only the named PRs found there. Log a reason for each evaluated PR, even behind a pending one. No journal or GitHub writes. |
| `approve` | Only submit a review for the inspected green, up-to-date head if it lacks effective automated approval and no GitHub auto-merge request is armed. Never rebase, rerun or merge. An acknowledged review is not resubmitted on that head, even if dismissed. Continue to the next PR after review. |
| `merge` | Repair as below. Approve an unreviewed green head and end that repository's turn. If native auto-merge is armed, wait for GitHub to finish with its selected method. Otherwise, on a fresh inspection, squash-merge only a green, up-to-date head with effective automated approval, `APPROVED` and `MergeReady`. |

Write modes require an explicit selection. Start with exact repository/PR
numbers; extend the pilot by adding individual numbers. The CLI's separate
`--all-eligible` opt-in sets `pilot[repo][0] = true` for each selected fixed
repository. It does not relax eligibility checks. Nil/empty/false-only
selections grant no write mode. Unselected PRs never block a pilot. The
selection is copied at startup and cannot authorize a fifth repository.
For programmatic observe callers, only a nil pilot means unrestricted reads:
an explicit empty or false-only pilot makes no GitHub calls. The `[0]` sentinel
includes every listed candidate in that repository, not in other repositories.

**Queue order.** Ineligible PRs, changes requested, and non-retryable failures
yield immediately; an unclassified failure wins even over a stale base. The latest manual
reason and affected head/base are recorded. Such PRs are inspected again on
subsequent polls so a fix or a human rerun on the same head can recover.
Pending CI on the active candidate waits, without delaying other repositories.
A green PR needing another maintainer or an unmet merge requirement yields.

In merge mode a behind/conflicting PR (or missing CI under the static policy) gets one rebase
request per exact head/base pair. When upgrading to `--maintainer-rebase`, a
confirmed installation-authored request still stalled after 10 minutes may get
one replacement with the authorized maintainer identity. A maintainer request
is never repeated for that pair, even after restart or disabling the flag.
GitHub accepting a comment does not mean Dependabot accepted the command:
look for a new head, fresh checks or a Dependabot reply.

With `--repository-ci`, an up-to-date head with missing required contexts or no
positive CI stays pending instead of triggering a no-op rebase. A workflow filtered
out by the repository's paths is not expected simply because it ran on a different PR.

**Retry unit: one round, not one POST.** The merge overlay sets `--retry-budget=commit`:
each distinct head SHA of each PR gets two rounds. A new head gets its first round
even if the previous head spent both. A base-only change, restart or return to an
earlier head never resets that head's count. The CLI default (`--retry-budget=pr`)
instead counts all rounds over the PR's lifetime.
By default a `transient` failure consumes one round for one allowlisted
run/attempt. With workflow-failure retries enabled, `retryable` means all
expected checks have settled and the adapter verified every failed run. One
round freezes that full set (1–32 distinct runs, ordered by ID). An oversized
snapshot is rejected, never truncated. A stale/conflicting PR gets a rebase
instead of retrying old workflows. Missing or unsupported evidence is not green.

Each still-failed member gets its own request in the same poll, after a fresh
inspection. A pending snapshot may finish a frozen round **only** for exact,
not-yet-sent run/attempts on the same head and base. It cannot start a round.
Disappeared, passing or changed attempts are never retried from the old plan.
A settled snapshot may start the next round only if none of its failures is
an already-requested or older attempt. An unchanged retry or rebase waits
**10 minutes** from reservation, then yields rather than sending it again.
Pending CI without such a stalled failure still waits without a timeout.
After both rounds, fresh failures yield to the next PR; a later fully green
inspection can still approve or merge through the normal gates.

Observe logs the sorted `planned_run_ids` and `planned_run_count` for a proposed
retry. It does **not** open the writer's journal or report remaining budget.
In write mode, each `workflow rerun acknowledged` log entry identifies `repo`,
`pr`, `head`, `retry_budget`, `round` / `max_rounds`, `run_id` and the **prior** `run_attempt`.
Compare each distinct run ID's updated attempt in GitHub; an acknowledged POST
alone is not evidence that CI ran or passed.

The adapter, not this package, establishes provenance, checks the allowed
files and jobs, verifies that a review is effective on the *current* head,
and binds review/merge API requests to the supplied SHA. Before a rerun POST
it must still verify the selected failed attempt and head/base; a proposed
new round also relies on the complete, settled set remaining current. Reject
changed evidence **before** reservation. GitHub's rerun POST addresses a run
ID, not an atomic compare-and-swap on its attempt. Fresh verification and a
local reservation cannot exclude a human write racing GitHub. Honor context
deadlines and keep secrets out of reasons and errors.

## State and recovery

- Use a dedicated empty **0700** directory or let `Open` create that directory
  under an existing trusted PVC mount. Use a Linux filesystem supporting
  exclusive `flock`, atomic same-directory rename, file fsync and directory
  fsync. Run only one writer on the same persistent volume; different volumes
  do **not** coordinate. Observe needs neither a writable mount nor a lock.
- Each repository has one versioned, checksummed **0600** JSON journal. A
  **0600** `.queue-initialized` marker distinguishes a partial journal set
  from first startup. After fresh policy checks, credential acquisition and
  request construction, each reservation verifies the marker and all four
  journal hashes under the same lock used to persist the intent. The intent
  is synced immediately **before** HTTP dispatch, its acknowledgement **after**
  success. An initial preflight failure consumes no round; a later preflight
  failure leaves unsent frozen members eligible for fresh inspection. A
  timeout, lost response or crash between intent and ACK
  leaves `confirmed: false` and permanently quarantines **that PR**
  across modes, restarts and new heads. Other PRs continue. This trades
  automatic recovery for not posting the same write twice.
- For an unconfirmed write, compare the journal's PR, action, head/base and
  (for a retry) run/attempt with GitHub. Finish that PR manually, or leave it
  open for a maintainer. There is no automatic replay or intent-clear command.
  Do not delete a journal to unstick a PR.
- Existing v1 journals remain readable. Each legacy `retry` intent consumes a
  singleton round. A `retry-round` intent stores its frozen `members` and the
  first run/attempt **in the same checkpoint**; each `retry-member` records one
  additional POST from that round. Older records already contain their head SHA;
  upgrading needs no journal migration. Restart resumes only acknowledged partial
  rounds on matching head/base pairs, not ambiguous writes.
- To roll back the budget, **keep this binary and its journals** and select
  `--retry-budget=pr`. If the PR has already used more than two rounds across
  heads, it gets no further retries in that mode; green CI can still proceed.
  Earlier binaries reject the `retry_scope` field once a commit-scoped retry
  is recorded. Do not restore an older journal or replace the PVC to downgrade.
- New maintainer comment reservations are recorded as `rebase-as-maintainer`.
  Existing `rebase` records still mean installation comments. For rollback use
  this binary without `--maintainer-rebase`, or switch to observation. Older
  binaries do not understand the new action and refuse to open such journals;
  never discard or edit the history to make an older writer start.
- Damaged, missing, mismatched, unexpectedly changed or nonprivate state
  prevents startup or latches **all** further write reservations off in that
  process. An adapter that reuses a reservation callback or reports success
  without reserving also stops the writer. Already-dispatched calls cannot be
  recalled. Stop the writer, fix the cause, reconcile GitHub against the journals, and
  restart (or use `observe` while investigating). Do not edit a live PVC.
- No journal history is pruned: both PRs and previously seen heads can reappear.
  Each encoded journal is capped at 16 MiB; reaching the
  cap stops writes rather than dropping history. Monitor growth and plan an
  audited migration before the cap. Checksums detect accidental corruption,
  not a malicious volume owner. An empty replacement PVC or rollback of a
  whole valid backup cannot be distinguished from a new/older installation;
  do not enable writes after volume loss or rollback without reconciliation.

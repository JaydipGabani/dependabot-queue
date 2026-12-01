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

**Queue order.** Ineligible PRs, changes requested, and genuine failures yield
immediately; a real failure wins even over a stale base. The latest manual
reason and affected head/base are recorded. Such PRs are inspected again on
subsequent polls so a fix or a human rerun on the same head can recover.
Pending CI on the active candidate waits, without delaying other repositories.
A green PR needing another maintainer or an unmet merge requirement yields.

In merge mode a behind/conflicting PR or missing expected CI gets one rebase
request per exact head/base pair. When upgrading to `--maintainer-rebase`, a
confirmed installation-authored request still stalled after 10 minutes may get
one replacement with the authorized maintainer identity. A maintainer request
is never repeated for that pair, even after restart or disabling the flag.
GitHub accepting a comment does not mean Dependabot accepted the command:
look for a new head, fresh checks or a Dependabot reply. A transient failure gets at most two
worker reruns over the PR's lifetime, including across head/base changes,
temporary disappearance and restarts. A run ID/attempt is never rerun twice.
An unchanged rebase or rerun result waits **10 minutes** from reservation,
then yields without repeating the request. A newly reported pending check
still waits; there is no wall-clock expiry for actual pending CI.

The adapter, not this package, establishes provenance, checks the allowed
files and jobs, verifies that a review is effective on the *current* head,
and binds review/merge API requests to the supplied SHA. It must supply
fresh snapshots, honor context deadlines and keep secrets out of reasons and
errors. A successful local reservation does not make a GitHub call atomic.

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
  success. A preflight failure consumes no retry and leaves the PR eligible
  for fresh inspection. A timeout, lost response or crash between intent and ACK
  leaves `confirmed: false` and permanently quarantines **that PR**
  across modes, restarts and new heads. Other PRs continue. This trades
  automatic recovery for not posting the same write twice.
- For an unconfirmed write, compare the journal's PR, action, head/base and
  (for a retry) run/attempt with GitHub. Finish that PR manually, or leave it
  open for a maintainer. There is no automatic replay or intent-clear command.
  Do not delete a journal to unstick a PR.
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
- No journal history is pruned: PR numbers can reappear and retry budgets are
  lifetime limits. Each encoded journal is capped at 16 MiB; reaching the
  cap stops writes rather than dropping history. Monitor growth and plan an
  audited migration before the cap. Checksums detect accidental corruption,
  not a malicious volume owner. An empty replacement PVC or rollback of a
  whole valid backup cannot be distinguished from a new/older installation;
  do not enable writes after volume loss or rollback without reconciliation.

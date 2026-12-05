# ADR-0005: Remediation Through Git, So the Platform Does Not Fight the GitOps Controller

- **Status:** Accepted
- **Context:** The mesh configuration is owned by a GitOps controller. With self-heal on, it reverts any change
  made directly to the cluster (within about 30 seconds for Argo CD, at the next reconcile for a Flux-style
  controller). A direct fix therefore flaps between the bad value in Git and the fixed value in the cluster,
  which is worse than the incident. A remediation must also survive a worker crash without being applied twice.
- **Decision:**
  1. **Refuse the direct write.** The `self-heal-ownership` guard in `chabagan/core/safety.py` refuses a live
     change to an object a self-healing controller owns, names the controller, and the incident escalates
     (scenario G).
  2. **Change Git instead.** `chabagan/core/gitsaga.py` runs the fix as a saga: safety chain, revert pull
     request, human approval, CI, merge, sync confirmed, verify. Once Git holds the fixed value the controller
     applies it, so there is nothing left to fight.
  3. **Field-level revert.** Only the fields the attributed commit changed are set back. A later commit on the
     same file, including an `EMERGENCY-` one, is kept, and CI checks that the kept fields are untouched.
  4. **Sync windows and slow controllers.** A deny window defers the sync to the end of the window (the
     `sync-window` guard). For an interval controller the plan predicts when an out-of-band write would be
     undone, refuses a bridge patch, and holds verification for at least one interval.
  5. **Compensation.** Each step that changes something has an undo. On a failure the completed steps are
     compensated in reverse order.
  6. **Outbox and leases.** A state change and the work it causes are written in one SQLite transaction
     (`outbox` table in `chabagan/adapters/store_sqlite.py`). A worker (`chabagan/core/worker.py`) claims a
     message with a time-bounded lease, so a crashed worker's message is taken by another, and the idempotency
     key stops a retried step from applying its effect twice.
- **Consequences:** No oscillation with the controller, one effect per action, and a Git history for every
  remediation. The price is speed: a pull request, approval and sync take longer than a direct write, which is
  why a bridge patch exists for the one case where a sync window has paused self-heal. The controller, the
  repository and the cluster are simulated here (`chabagan/adapters/gitops_sim.py`, `chabagan/adapters/git_pr.py`).

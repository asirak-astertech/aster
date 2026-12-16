# Issue 210 minimal implementation plan

> **PARKED — DO NOT IMPLEMENT OR MERGE.** Read the
> [parking status](2026-12-16-issue-210-blob-control-status.md). Continue this
> plan only when the resume rule is met.

## Goal

Add optional remote Blob save progress to `asterctl blob publish`.

Keep the current Blob data stream, Event protocol, and publish success rules.
Use Blob contact control for progress.

Baseline:

- branch: `issue-210-blob-progress-minimal`
- worktree: `work/aster-issue-210-progress-minimal`

## Progress view

| Increment | Result | State |
|---|---|---|
| 1 | Canonical control types and capability | Complete |
| 2 | Bounded durable control state | In progress |
| 3 | Contact routing and Blob observations | Pending |
| 4 | Agent stream and configuration | Pending |
| 5 | CLI options and display | Pending |
| 6 | Short user documents | Pending |
| 7 | Real E2E and performance proof | Pending |

Each increment uses this loop:

1. Add a focused failing test.
2. Run it and confirm the expected failure.
3. Add the smallest code change.
4. Run focused checks.
5. Create a signed commit with `git commit -S`.
6. Run architecture, UX, security, performance, goal, and no-slop reviews on
   that exact commit.
7. If a fix is needed, make another signed commit and review that exact commit.

Do not open a PR or merge until increment 7 passes. A signed parked backup
branch can be pushed when the parking status is current and all six reviewers
approve that exact documentation commit.

All generated text and saved proof must use STE and the OPI guardrail. Do not
save protected data in test output, review notes, commit text, or PR text.

## Fixed protocol values

The first implementation uses these closed values. Code must not add another
value without a design review.

Receiver states:

- `receiving`;
- `unavailable` with one reason below;
- `available`.

Unavailable reasons:

- `transport-interrupted`: the accepted transfer stopped before completion;
- `storage-unavailable`: the receiver could not save durable data;
- `verification-failed`: the receiver could not verify received data;
- `authority-unavailable`: current progress authority is not valid.

Terminal decline reasons:

- `origin-return`;
- `alternate-parent`;
- `invalid-request`;
- `unsupported`;
- `unauthorized`;
- `expired`;
- `retired`.

Transient decline reasons:

- `capacity`: a configured progress limit is full;
- `control-unavailable`: progress state or control work is temporarily
  unavailable.

## Fixed configuration

All values are configuration fields. Runtime code must not contain these
control values.

| Control | Default | Accepted bound |
|---|---:|---:|
| Requested report interval | 5 s | 1 s to 3,600 s |
| Receiver minimum interval | 1 s | 1 s to 3,600 s |
| Default remote wait timeout | 60 s | 1 s to 86,400 s |
| Maximum remote wait timeout | 86,400 s | 1 s to 86,400 s; not below the default |
| Origin request lease | 120 s | 10 s to 3,600 s |
| Receiver maximum lease | 3,600 s | 10 s to 86,400 s |
| Renewal interval | 40 s | 1 s to one third of the origin request lease |
| Terminal replay window | 900 s | 1 s to 86,400 s |
| Active requests per prior peer | 32 | 1 to 1,024 |
| Receivers per request | 64 | 1 to 1,024 |
| Total progress rows | 4,096 | 1 to 1,000,000 |
| Total progress bytes | 4 MiB | 16 KiB to 1 GiB |
| Progress rows per contact | 32 | 1 to 1,024 |
| Progress bytes per contact | 64 KiB | 16 KiB to 1 MiB |

The requested interval is also clamped to the receiver minimum. The effective
lease is the smallest of the signed origin request lease, receiver maximum
lease, and remaining finite Blob life. A durable Blob has no finite-life clamp.

One encoded progress record has a fixed 8 KiB protocol maximum. One active
request can hold at most 32 outbound peer outcomes. These are protocol bounds,
not configuration fields. Configuration validation must reject a contact byte
limit that cannot hold one maximum record and its frame overhead. It must also
check all minimum, maximum, and cross-field rules in this table.

### Task 1: Control types and capability

Files:

- Add `crates/aster-core/src/blob_progress.rs`.
- Update `crates/aster-core/src/lib.rs`.
- Update `crates/aster-core/src/transfer_profile.rs`.
- Update the semantic-v9 offer digest test vector in
  `crates/aster-ble-android/src/receipt.rs`.

Work:

- Add bounded canonical types for request, renewal, report, and exact report
  acknowledgement.
- Bind the approved fields to each signed request.
- Store the canonical request or renewal body and its origin signature. Verify
  that signature with the credential from the matching authenticated Blob
  source. Do not copy the credential into each progress object.
- Use separate signature and digest domains.
- Add stable receiver states and stable unavailable reasons.
- Reject zero IDs, invalid bounds, noncanonical data, and cross-type replay.
- Add one noncritical raw Blob-lane extension ID.
- Keep `BlobStreamV1` as the selected profile.
- Report support only when both authenticated raw offers contain the extension.
- Keep current offer and plan bytes when progress is not in use, except for the
  fixed extension ID in the profile offer.

Tests:

- Canonical encode and decode round trips.
- Unknown values, trailing data, and truncated data fail.
- Field tampering and wrong signature fail.
- Request and renewal cannot replay as each other.
- Report and acknowledgement digests cannot replay as each other.
- Unknown peers still select `BlobStreamV1` and transfer without progress.
- Capability is false when either raw offer omits the extension.

Focused command:

```sh
cargo test -p aster-core blob_progress
```

### Task 2: Bounded durable control state

Files:

- Add `crates/aster-redb-store/src/blob_progress.rs`.
- Add `crates/aster-redb-store/src/tests/blob_progress.rs`.
- Update `crates/aster-redb-store/src/lib.rs`.

Work:

- Add one replace-in-place active request record.
- Add one replace-in-place latest report record per request and receiver.
- Store the fixed prior peer, lease age, generation, and at most 32 outbound
  peer outcomes in the active row. Store the latest sequence, durable bytes,
  and pending exact acknowledgement in its report row.
- Use existing Blob publication and retirement evidence. Do not add another Blob
  identity or custody format.
- Use the existing persisted monotonic custody-age model for request age.
- Convert an ended request to one terminal marker. Remove it after the configured
  replay window.
- Enforce all configured durable row, byte, peer, and receiver limits before a
  write.
- Enforce the fixed 32-outcome bound before allocation or write. Do not evict
  another outcome.
- Reject new progress state when full. Do not evict another request.
- Save a report before an acknowledgement can clear it.
- Write only a changed report that is eligible for its effective interval.
- Let final 100% bypass the interval.
- Clamp each signed origin lease to the receiver maximum and remaining finite
  Blob life.
- Keep no history and no append-only journal.
- Create no row when progress is not requested.
- Use direct key and bounded prefix operations. Do not scan the full progress
  table on a checkpoint or contact path.
- Keep every stored value within the fixed 8 KiB record bound.

Tests:

- First parent is fixed across restart.
- Alternate parent and origin return get terminal declines.
- Renewal generation increases and cannot change the binding.
- Lower sequence and durable bytes are stale.
- Same sequence with different data is invalid.
- Exact acknowledgement clears only its report.
- A crash before acknowledgement replays the saved report.
- Lease expiry, authority loss, Blob retirement, and clock loss stop progress.
- Renewal extends the same binding with a higher generation.
- A finite Blob clamps the lease to its remaining publication life.
- A durable Blob clamps the lease only to the configured lease limit.
- An unchanged value does not write.
- A changed value does not write before its interval is eligible.
- Final 100% writes without waiting for the interval.
- Limits reject before allocation and do not change Blob state.
- An active request with 32 maximum-size peer outcomes fits in 8 KiB. A thirty-
  third outcome is rejected before allocation or write.
- Terminal replay is bounded and later removed.
- Replay after cleanup creates only bounded advisory state.
- Feature-off inspection finds zero progress rows.

Focused command:

```sh
cargo test -p aster-redb-store blob_progress
```

### Task 3: Contact routing and Blob observations

Files:

- Add `crates/aster-node/src/application/blob_progress.rs`.
- Add `crates/aster-node/src/runtime/blob_progress.rs`.
- Update `crates/aster-node/src/runtime.rs` with small call sites only.
- Update `crates/aster-node/src/frame.rs`.
- Update `crates/aster-node/src/runtime/blob_stream.rs`.
- Add focused routing tests in
  `crates/aster-node/src/runtime/blob_progress_control_tests.rs`.

Work:

- Add an optional bounded progress section to the existing Blob plan and plan
  acknowledgement.
- Reject a section over the configured byte or row limit before row allocation.
  Check its encoded length before control decoding.
- Emit the new plan form only when both peers support it and control work exists.
- Carry requests away from the fixed parent. Carry reports back to that parent.
- Return explicit accept, terminal decline, transient decline, and exact report
  acknowledgement results.
- A first valid request gets a pending acknowledgement. Reserve its candidate
  prior peer, but do not activate the fixed parent yet. Activate it only after
  the matching authenticated Blob `ACCEPT`, or after verified local Blob state
  proves the same publisher, stream, source transfer, and publication binding.
  A binding mismatch returns `invalid-request`. It does not activate progress
  and does not stop Blob transfer.
- Keep bounded outbound delivery state in the active request row. Do not add a
  retry loop or a new contact scheduler.
- Reuse the normal contact schedule. Enforce the configured progress row and
  byte limits before contact work.
- Charge all progress rows and bytes to the existing contact work and byte
  budgets. Give Blob work priority. Defer progress when no contact budget is
  left.
- After a child accepts the parent, observe authenticated `ACCEPT`, `CHECKPOINT`,
  and successful `RESULT` values in the current Blob sender.
- Use the current canonical wire-offset conversion to record durable plaintext
  bytes. Record 100% only for `Promoted` or `AlreadyPresent`.
- Map transfer failures to stable progress reasons. Keep raw errors in current
  observability output.
- Treat relayed receiver identity as relay-attested, not end-to-end proof.
- Mark a report `direct` only when its receiver ID equals the authenticated peer
  ID. Once a report is relayed, keep `relay-attested` set at every later hop.
- Recheck current Blob, route, content, topic, scope, epoch, and policy authority
  for each request, renewal, report, and acknowledgement.
- Send only a changed value, no more often than the receiver minimum interval.
  Let final 100% bypass the interval.
- Coalesce latest observations in memory. Open a store transaction only for an
  interval-eligible change or final 100%.
- Permit request, renewal, report, and acknowledgement sections in a
  control-only Blob plan after the Blob cursor advances. Do not require another
  source offer or Blob send.
- Keep progress unable to change transfer, routing, scheduling, custody,
  retention, cleanup, or success.
- Keep `application/blob.rs`, `runtime.rs`, and `frame.rs` to small wiring or
  codec changes.
- Keep `runtime/blob_stream.rs` to small observation hooks. Put offset
  conversion, coalescing, and progress control in `runtime/blob_progress.rs`.

Tests:

- Direct transfer records resumed durable bytes and final 100%.
- Store failure stops progress only. Blob transfer still completes.
- No request creates no observer, record, plan section, report, or acknowledgement.
- One broken progress section cannot alter the Blob data stream.
- Excess section bytes, excess rows, unknown values, trailing data, and
  truncated data reject progress only. Blob transfer continues.
- Old-peer fallback transfers the Blob and omits progress.
- A three-node cycle keeps one parent and bounded state.
- Multi-hop output marks the receiver as relay-attested.
- A receiver ID that differs from the authenticated peer cannot be `direct`.
- A relay-attested report stays relay-attested across multiple hops.
- Restart restores a pending report and its exact acknowledgement.
- A plan acknowledgement stays pending until matching authenticated Blob
  acceptance or matching verified local Blob state. A stream or source binding
  mismatch returns `invalid-request` and never activates it.
- A signed origin that differs from the Blob publisher is rejected.
- An acknowledgement from the wrong parent cannot clear a report.
- A false relay report can change bounded progress data only. It cannot change
  Blob state.
- An unchanged value is not sent.
- A changed value waits for the receiver minimum interval.
- Final 100% does not wait for the interval.
- Many checkpoints cause at most one durable write per receiver and interval,
  plus final 100%.
- A saturated contact sends Blob work first and defers bounded progress work.
- After restart, renewal and report control can continue without another Blob
  source offer or Blob send.
- If the Blob completed before a deferred control-only request arrives, matching
  verified local state accepts the request and reports `available` without
  another Blob send.

Focused commands:

```sh
cargo test -p aster-node blob_progress
cargo test -p aster-node committed_inbox_result_is_reused_after_interrupted_acknowledgment
```

### Task 4: Agent stream and configuration

Files:

- Update `proto/aster/application/v1alpha1/aster.proto`.
- Update `crates/aster-agent/src/blob_service.rs`.
- Update `crates/aster-agent/src/config.rs`.
- Update `crates/aster-agent/src/runtime.rs` only where configuration is passed.
- Update the selected Blob application API in
  `crates/aster-node/src/application/blob.rs` and
  `crates/aster-node/src/application/blob_stream.rs`.

Work:

- Keep `PublishBlob` as the only public operation.
- Add remote progress options to the first metadata frame.
- Add a progress renewal request frame.
- Add effective settings to the acceptance response.
- Add bounded latest-value snapshot responses.
- Keep old clients on the current request and response sequence.
- Generate the request ID in the node when remote progress is first prepared.
- Use the existing operating-system CSPRNG for the request ID.
- Sign and activate it only after the authenticated stream and source transfer
  bindings exist.
- Resume the exact active request on an RPC reconnect.
- Send the local publication receipt before remote snapshots.
- Release the one upload permit when the local receipt is sent. Remote wait must
  not hold that permit.
- After upload finish, accept only valid renewal frames.
- Stop renewal when the stream closes. Do not cancel Blob transfer.
- Use one optional configuration block for all approved controls. Keep defaults
  in that validated object. Do not place control literals in runtime code.
- Validate all control bounds and cross-field rules before the agent starts.
- Clamp the requested interval and local timeout. Return all effective values.
- Do not send the local remote-wait timeout through the mesh.

Tests:

- Option absence keeps the current stream grammar and cost.
- Invalid or misplaced renewal frames fail.
- Timeout and interval values clamp to configuration.
- The timeout stays local.
- Reconnect resumes the same request.
- Stream close stops renewal and leaves Blob transfer unchanged.
- Snapshot access uses current agent access control.
- Old generated clients can still publish without remote progress.
- Entropy, signing, or progress-authority failure stops progress only. Local
  Blob publish still succeeds.
- A second publish can start while the first command waits for remote progress.

Focused commands:

```sh
cargo test -p aster-agent blob_service
cargo test -p aster-agent config
```

### Task 5: CLI options and display

Files:

- Update `crates/asterctl/src/blob_publish.rs`.
- Update `crates/asterctl/src/args.rs`.
- Update `crates/asterctl/src/client.rs`.
- Update `crates/asterctl/src/main.rs`.
- Add `crates/asterctl/src/remote_progress.rs`.
- Extend current CLI integration tests.

Work:

- Add `--remote-progress`.
- Add `--remote-progress-interval SECONDS`.
- Add `--remote-progress-timeout SECONDS`.
- Add `--wait`, valid only with remote progress.
- Enforce all approved option rules before network work.
- Start the remote timeout after the local durable save.
- Without `--wait`, stop after all reported receivers reach 100%, or at timeout.
  Require one report before the first rule can stop the command.
- With `--wait`, renew and reconnect until the user stops the command.
- Keep local publish success as the exit result.
- Print the single local Blob result on `stdout` as soon as the local receipt
  arrives. Continue remote progress on `stderr` after that result.
- Never print the Blob result again after an RPC reconnect.
- Use one live table on a terminal and changed lines off a terminal.
- Always show receiver ID. Show an existing trusted name only when available.
- Show `direct` or `relay-attested`, stable state, durable bytes, total bytes,
  percent, and the simple average.
- Keep the last durable value when a receiver becomes unavailable.
- Keep `--progress never` limited to local upload progress.

Tests:

- Test this short option matrix: no remote option; remote defaults; each remote
  value alone; both remote values; wait; wait with timeout; each remote value
  without remote progress.
- No report timeout returns local success.
- All reported 100% exits early.
- `--wait` stops only on user cancellation.
- Remote failure does not change local success.
- TTY redraw and non-TTY changed lines.
- `--wait` prints one complete text or JSON Blob result before it waits.
- JSON stdout remains one valid Blob result.
- Reconnect does not print the Blob result again.
- Reconnect does not upload durable local bytes again.
- The combined row is absent before the first report.
- The output shows per-receiver percent and the simple average.
- An unavailable row keeps its last percent in the average.
- The output shows `direct` or `relay-attested` and the receiver ID.
- A trusted name is shown when present. Otherwise, the receiver ID is the
  fallback name.

Focused command:

```sh
cargo test -p asterctl
```

### Task 6: Short user documents

Files:

- Update `crates/asterctl/README.md`.
- Update `crates/asterctl/man/asterctl-blob.1`.
- Update `crates/aster-agent/README.md`.
- Update the current agent configuration examples.
- Update `CHANGELOG.md` under `Unreleased`.

Work:

- Add one short command example.
- Explain local progress, remote progress, timeout, and wait behavior.
- State that reports are last known values and can be relay-attested.
- Define `receiving`, `unavailable: REASON`, and `available`.
- List the four stable unavailable reason categories.
- List the configuration fields once.
- Do not add a design history or a new long runbook.

Checks:

```sh
cargo test -p asterctl --test cli
cargo test -p aster-agent config
```

### Task 7: Proof before an implementation push

This gate does not block the reviewed parked backup push allowed above. It
blocks all implementation pushes, PRs, and merges.

Files:

- Update `crates/aster-node/examples/blob_benchmark.rs` with one small optional
  progress-on mode. Keep its current default as progress-off.
- Update `tools/blob_benchmark.py` only for the named progress comparison,
  alternating run order, CPU timing, and sanitized summary.

First check host memory, swap, disk, load, and thermal state. Use bounded build
jobs. Stop before a build or run when available memory is below 8 GiB, used swap
is over 25%, free scratch disk is below 30 GiB, one-minute load is over half the
logical CPU count, or a readable CPU temperature is 80 C or higher.

Run focused checks, then the repository check required by `CONTRIBUTING.md`.
Run only one build, test, or benchmark process at a time.

Real E2E:

- Build local release binaries.
- Use this PC and Orin with the documented commands only.
- Run a two-node transfer with changed progress and final 100%.
- Stop and restart transport during transfer. Prove recovery.
- Run a real three-node path. Prove relay-attested output.
- Prove no-report timeout and `--wait` cancellation.
- Verify the receiver can read the complete Blob after restart.
- Keep sanitized command results for the PR description. Do not commit raw logs,
  generated binaries, credentials, or failed resource evidence.

Performance:

- Extend the existing release Blob benchmark only. Do not add another harness.
- Add one `blob-progress` campaign with a fixed 256 MiB Blob and three modes:
  `main`, `feature-off`, and `feature-on`.
- Build current `main` and the feature revision from clean worktrees.
- Compare `main` with `feature-off`. Compare the same feature binary with
  progress off and on.
- Use the same fixed Blob, topology, clean state, and host load.
- For each comparison, run one excluded warm-up for each mode. Then run five
  pairs. Reverse the pair order on each run.
- Wrap each run with `/usr/bin/time`. Record elapsed time and user plus system
  CPU time. Calculate throughput and CPU time per GiB.
- In every progress-on run, require at least one changed non-final report and
  final 100%.
- Update the benchmark tool so this named campaign accepts the main and feature
  benchmark sources, checks their output schema, and uses the one feature
  binary for off and on modes.
- Pass only if median throughput is no more than 5% lower and CPU time per GiB
  is no more than 5% higher.
- Inspect feature-off state. It must contain no progress rows, tasks, timers,
  plan data, reports, or acknowledgements.
- After each valid run, remove its large scratch state. Retain only sanitized
  mode, timing, byte-count, and ratio data. Do not retain host details, paths,
  addresses, IDs, hashes, raw logs, or failed resource evidence.

Final gate:

- All focused tests pass.
- The issue 210 Event crash test passes.
- Real two-node and multi-hop E2E pass.
- Restart recovery passes.
- Performance limits pass.
- Architecture, UX, security, performance, goal, and no-slop reviews pass on
  every signed commit and on the final diff.
- The worktree contains no binary or raw evidence file.
- Only then ask the user whether to replace draft PR 332 or open a new PR.

## Scope guard

Do not add:

- Event-based Blob progress;
- a progress command or RPC;
- a general event journal;
- Blob data-frame changes;
- per-chunk progress messages;
- receiver discovery;
- new name exchange;
- debug history;
- a new retry scheduler;
- unrelated contact retry changes;
- committed benchmark binaries or raw logs.

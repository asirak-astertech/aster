# Blob transfer progress design

> **PARKED — DO NOT IMPLEMENT OR MERGE.** Read the
> [parking status](../plans/2026-12-16-issue-210-blob-control-status.md).
> Continue the Event design unless its proof fails.

## Outcome

`asterctl blob publish` always reports the local durable save. When the user
adds `--remote-progress`, it also shows the latest known durable save at each
reporting receiver.

This feature uses Blob transfer control. It does not use Events.

## Command behavior

- Existing `--progress` shows local upload progress.
- `--remote-progress` requests remote durable progress.
- `--remote-progress-interval SECONDS` sets a positive whole-second requested
  report interval. If omitted, the agent uses its configured default.
- `--remote-progress-timeout SECONDS` sets a positive whole-second remote wait
  limit. If omitted, the agent uses its configured default.
- The two remote settings require `--remote-progress`.
- Without `--wait`, the command stops when all receivers that have reported are
  at 100%, or when the timeout ends. At least one receiver must report before
  the first rule can stop the command.
- If no receiver reports, the command stops at the timeout with success after
  the local durable save succeeds.
- `--wait` requires `--remote-progress`. It renews the request and stops only
  when the user stops the command. An explicit remote timeout is invalid with
  `--wait`.
- Remote failure does not change local publish success.
- Each row always contains the receiver node ID. It also contains a trusted
  configured name when one is already available. This increment does not add
  name exchange or name storage.
- The combined value is the simple average of the latest reported values. It is
  absent before the first report.
- There is no new progress command.

The remote timeout starts after the local durable save. The agent returns the
effective interval, timeout, lease, and renewal time before the wait starts.

## Display

- Remote progress goes to `stderr`. The final Blob result stays on `stdout`.
- JSON output on `stdout` remains one valid final result.
- A terminal shows one live table. Nonterminal output writes one line for each
  changed value.
- `--progress never` hides local upload progress only. An explicit
  `--remote-progress` still shows remote progress.
- A receiver row shows ID, configured name when present, `direct` or
  `relay-attested`, state, durable verified bytes, total bytes, and percent.
- Stable states are `receiving`, `unavailable: REASON`, and `available`.
- `unavailable` keeps the last durable value. That value remains in the average.
- The combined row is the simple average of the latest receiver percentages.
  It appears only after the first receiver report.

## Agent API

The current `PublishBlob` RPC remains the only public operation for this flow.

- Progress options are added to its first metadata message.
- The agent sends the local publication receipt when the local save completes.
- When remote progress is requested, the response stream stays open and sends
  bounded latest-value snapshots.
- After upload finish, the request stream accepts only valid progress renewal
  messages. Every open remote-progress session renews until it exits.
- If the agent stream reaches its lifetime limit, the CLI reconnects with the
  same operation and progress request. It resumes the existing request. This
  keeps `--wait` active until the user stops it.
- Closing the stream does not cancel Blob transfer. It stops renewals. The
  finite request then expires.
- Snapshot access uses the current agent access control. It does not invent a
  mission grant for the local caller.

## Node control path

The origin is the node that accepts the local `PublishBlob` request. It creates
one random progress request ID early. It sends and signs the request only after
both the authenticated `BlobStreamOpen.stream_id` and source transfer ID are
fixed. A missing or changed binding is invalid.

A direct receiver gets durable byte progress from the current Blob `ACCEPT` and
`CHECKPOINT` transitions. Their values are authenticated pack wire offsets. The
sender uses the current canonical segment-boundary conversion, the known Blob
size, and the fixed segment size to calculate durable plaintext bytes. It uses
the authenticated `RESULT` to report 100% only after `Promoted` or
`AlreadyPresent`. The feature does not change the current checkpoint size or
add a message for each Blob chunk.

For a multi-hop transfer, each node keeps the first authenticated prior peer for
the request. It does not replace that peer and does not send the request back to
it. Reports use only this reverse path.

- The origin rejects its own returned request.
- A node accepts one parent for a request. It explicitly declines an alternate
  parent.
- A sender records progress only after the receiver accepts it as parent.
- Origin return, alternate parent, invalid request, and unsupported capability
  are terminal declines for that peer and generation. The node retries only no
  response or a defined transient decline through normal contacts.
- After a peer accepts one generation, the node does not send that generation
  to it again.
- The active request record keeps bounded outbound delivery state.

```mermaid
sequenceDiagram
    participant C as asterctl
    participant S as Origin node
    participant M as Relay node
    participant R as Receiver node
    C->>S: Publish Blob and request progress
    S->>M: Blob plan and progress request
    M->>R: Blob plan and progress request
    R-->>M: Latest durable report
    M-->>S: Latest relay-attested report
    S-->>C: Latest-value snapshot
```

## Trust rules

- The origin signs the request and each renewal with its current provisioned
  mission identity. Each hop verifies the canonical bytes.
- The signed origin must equal the authenticated Blob publisher.
- The signed request binds the request ID, origin node, stream ID, source
  transfer ID, topic, scope, epoch, interval, lease duration, renewal
  generation, and capability version.
- Request and renewal signatures use separate domains. Report and
  acknowledgement digests also use separate domains. Noncanonical encodings
  and cross-type replays are invalid.
- Each contact authenticates its direct peer.
- For this small increment, a mission relay attests to the receiver ID in a
  downstream report. The origin does not have end-to-end proof of a receiver
  behind a relay. The UI and API must call it a relay-attested receiver.
- A report binds the request, origin, stream, source transfer, receiver,
  durable bytes, stable state or reason, monotonic sequence, and capability
  version.
- Each hop acknowledges an exact report sequence and digest. A stale
  acknowledgement cannot clear a newer report.
- A lower sequence or durable byte value is stale. The same sequence with
  different data is invalid.
- A report cannot exceed the authenticated Blob size.
- Node-to-node request, renewal, and report work rechecks the current Blob,
  topic, scope, epoch, policy, route authority, and content authority.
- Expiry, retirement, or authority loss stops live progress. The active record
  follows the terminal-marker rule below.
- Control data contains no Blob data, path, address, token, node name, or
  internal error text.

An unavailable report has one stable reason category. A later higher sequence
can replace it after transfer restarts. Runtime error details stay in normal
observability output.

Progress is advisory. It cannot change Blob success, authorization, custody,
retention, routing, scheduling, or cleanup. A false relay report can change
only bounded UI data.

## Stored control state

Progress uses two bounded, replace-in-place records:

1. Active request, fixed prior peer, lease, renewal generation, and bounded
   outbound delivery state.
2. Latest report for one request and receiver, including its pending exact
   acknowledgement state.

These records are Blob control state. They are not an append-only journal and
do not keep report history.

- Direct observations are coalesced in memory. A node writes at most one
  changed interval-eligible value for each receiver, plus final 100%.
- Final 100% bypasses the interval.
- A node saves a report before it acknowledges the next node.
- A store failure can stop progress reporting, but it cannot stop Blob
  transfer.
- Restart restores active requests and pending reports.
- Request lifetime uses the current persisted monotonic custody-age mechanism.
  Restart cannot decrease its age. Loss of clock continuity fails progress
  closed but does not stop Blob transfer.
- When a request ends, its active record becomes a bounded terminal marker. It
  remains for the configured replay window and then is removed. Existing Blob
  transfer retirement state rejects a request for a retired publication. A
  later replay for a live publication can create only bounded advisory state;
  it cannot change Blob state.

## Limits

Configuration sets these limits:

- default requested report interval;
- receiver minimum interval;
- default remote wait timeout;
- maximum remote wait timeout;
- request lease and renewal interval;
- requests per prior peer;
- receivers per request;
- total progress rows and bytes;
- report rows and bytes per contact;
- terminal replay window.

The local agent uses its default interval when the option is absent. Each
receiver clamps the requested interval to its configured safe minimum. The
local agent uses its default remote wait timeout when the option is absent and
clamps a user value to its configured maximum. It returns the effective local
values and each reported receiver interval. The remote wait timeout is local
CLI control and is not sent through the mesh.

A renewal uses a higher generation and can come only from the signed origin.
The effective lease cannot exceed the configured maximum or the remaining Blob
life. Each use also requires current authority.

The pending latest report remains until its exact acknowledgement or request
expiry. Normal contacts send it within their existing work and byte limits.

When a limit is full, the node rejects the new progress request or report before
allocation or durable write. It does not evict or rotate progress rows. Blob
transfer continues.

With no progress request, a node creates no progress record, task, timer, or
control message.

## Compatibility

Progress uses a noncritical Blob-lane extension ID. Semantic v9 still selects
`BlobStreamV1`. The contact result keeps a progress-capability value. It is true
only when both authenticated raw offers contain the ID.

The progress-capable plan form is used only when a progress request, report, or
acknowledgement is present. With no progress control, the node sends the exact
current plan bytes. The current Blob data stream and frames remain unchanged.

An old node transfers the Blob as before. Progress stops at that node. Lack of
progress support does not fail Blob transfer.

This change does not modify Events, Event stores, Blob custody format, or Blob
data frames.

## Non-goals

- Debug history.
- Event-based progress.
- A separate progress command or RPC.
- End-to-end proof for a receiver behind a relay.
- A list of receivers that have not reported.
- Reports from old or unreachable nodes.

## Proof before merge

- Focused tests cover option rules, capability fallback, signed request
  binding, fixed-parent routing, monotonic reports, exact acknowledgements,
  final availability, restart, expiry, revocation, limits, timeout, and wait
  renewal.
- Security tests cover noncanonical data, field tampering, cross-type replay,
  restart, the bounded effect of replay after cleanup, wrong-parent
  acknowledgement, and a false relay report that cannot change Blob state.
- A cyclic three-node test proves that duplicate paths do not cause loops,
  report fan-out, or retained-state growth.
- A real two-node run shows local save, changed remote progress, final 100%, no
  report timeout, and recovery after transport restart.
- A real multi-hop run shows a relay-attested receiver report at the origin.
- The existing crash-before-ack Event test remains the proof for the second
  issue 210 item. Run
  `committed_inbox_result_is_reused_after_interrupted_acknowledgment`.
- Performance compares current `main` with the new code when progress is off,
  and compares the new code with progress off and on. Each pair uses the same
  fixed Blob, topology, state reset, and host load. Each comparison uses a
  warm-up and at least five paired release runs in alternating order.
- Median throughput is not more than 5% lower. Total node CPU time per GiB is
  not more than 5% higher. The proof keeps raw results and paired ratios.
- Feature-off inspection proves zero progress records, tasks, timers, plan
  data, reports, and acknowledgements. The only fixed cost is the noncritical
  extension ID in the authenticated capability offer. The performance proof
  includes that cost.
- Complete the real two-node run, multi-hop run, crash test, and performance
  proof before an implementation push. A reviewed parked backup push is the
  only exception.
- Architecture, UX, security, performance, and AI-slop reviews pass before
  implementation and for every signed commit.

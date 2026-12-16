# Blob progress control parking status

## State

This branch is parked. It is not ready to merge.

The Event version has shown remote progress in a real two-node transfer. Issue
210 needs last-known advisory progress. The Event transport is the smaller
match for that need.

Resume this branch only if Event E2E, isolation, restart, or performance tests
show that the Event transport is not usable.

## Completed work

- Canonical Blob progress control types and capability checks.
- Bounded durable request and report state.
- Focused store tests.
- Full store tests, formatting, and lint checks at the time of each commit.

## Remaining work

- Correct request age projection before reservation, activation, and renewal.
- Prevent an expired request from starting again.
- Convert a delayed finite Blob lifetime into the correct request deadline.
- Let terminal cleanup work after configured limits decrease.
- Revalidate stored authenticated control during startup audit.
- Keep replay protection after clock continuity is lost.
- Keep the monotonic report baseline after acknowledgement.
- Require the available state before a report can show full durable bytes.
- Complete performance, goal, and no-slop review of the store increment.
- Implement contact routing, agent support, CLI support, documents, E2E, and
  performance proof.

## Review state

The control contract increment passed architecture, UX, security, performance,
goal, and no-slop review.

The durable store increment passed its focused and full checks. Architecture,
UX, and security review found the gaps listed above. The branch was parked
before fixes or the other three reviews.

## Resume rule

Read the design, plan, and this status before code changes. Use a failing test
for each fix. Sign every commit. Run architecture, UX, security, performance,
goal, and no-slop review on each exact commit.

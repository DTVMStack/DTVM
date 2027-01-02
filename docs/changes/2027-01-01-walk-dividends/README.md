# Account for avoided lookup work

Status: Implemented

## Motivation

Bank expiration captures failure but cannot tell whether the last window
had paid for its replays. Flat history renewal also gives a short interior
search the same lifetime as a long one. Measure both in avoided guest
loads, without relaxing a proof or persisting a guest memory result.

## Design

For eligible promoted link scans, keep a signed balance in an unused
caller-saved register. During replay shift the balance into the upper
half and count actual nodes in the lower half. Charge at most 65535 nodes
per replay. On a certified shortcut credit the shortest measured suffix,
kept in the unused fourth age lane. A successful epoch can keep its bank
under the existing write invalidation rules. Reset accounting at each
2048-request boundary. Preserve a one-loss credit across calls and use a
decaying preference for discovering shared suffixes sooner after a busy
profitable epoch. No new feedback allocation, stack slots or RX pages.

For grouped array and ring searches, price the proven interior interval by
the aligned wrapped byte difference divided by four. Only reuse intervals
saving at least eight advances and cap renewal at the normal 32 requests.
This path uses local history and does not read or write cross-call hints.

## Validation

Exercise loss, growth, pressure decay, newly reachable keys, exact and
wrapped suffixes, exhaustion, aliasing edits and independent instances.
Compare full ordered trace windows with repeated suffixes separately.
Use both bounds modes, dMIR checks, code images and unrelated workloads
as controls. The two tiers are profitability policies only.

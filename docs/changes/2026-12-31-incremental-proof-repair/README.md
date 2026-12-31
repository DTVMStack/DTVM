# Repair negative lookup evidence across whole-key replacements

## Motivation

A key replacement can introduce a previously absent value without
changing any successor. Discarding all negative evidence on every
replacement wastes earlier work on other values and roots.

## Implementation

Fixed roots reuse four exact negatives in one vector. On conflict the
existing stride check still applies and only an unaffected witness can
survive. Independent roots use a separate bounded AVX2 path. A shared
membership summary overapproximates the keys reachable from registered
roots. A replacement adds its bits to that union, which remains valid
even for overlapping chains. Clearing a bit would require proving that
no other key uses it. Only a full reset clears bits and root tags.

Renew the trial only on a rejected search. Repeated full scans without
savings cause a return to the guest loop before its next prefix. The
countdown bounds accumulation from stale keys. All state belongs to one
invocation. This does not alter MIR, dWasm or the public interface.

## Verification

Test live inputs, changed values, link and partial writes, zero and
colliding keys, aliasing indices, countdown boundaries, and fixed-root
conflicts in every lane. Replay ordered requests with mutable keys and
separately with reversible node splices. Compare returned values and
the final table digest with an independent model. Node splices must
retain the original lowering.

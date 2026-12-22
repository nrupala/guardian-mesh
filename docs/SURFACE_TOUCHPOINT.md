<!-- Copyright (c) 2026 Nrupal Akolkar -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# GM's Own Surfaces Touchpoint (WO-37 / T8) - Operator Protocol

Guardian Mesh v0.35.0 wires T8, the touchpoint for Guardian Mesh's own surfaces,
through `gm surface`. This document is the protocol an operator follows before an
action on the guardian.aimlds.org panel or the public site (including its release
log). The CLI surface is in [CLI](CLI.md) and the touchpoint register in
[TOUCHPOINTS](../specs/TOUCHPOINTS.md).

## Purpose

Record a guardian verdict for a specific surface action - an action an operator
is about to perform on the panel or the public site - before it happens, and keep
a verifiable receipt that pairs the sealed proof to the exact action hash,
surface and action id. This does not perform the action on the surface itself:
that step stays the operator's own and is gated on exit 0.

## Steps

1. **Handshake for a session.** Open a session with `gm handshake` (or reuse a
   fresh, unexpired session). `gm surface check` requires a session.
2. **Check the surface action before it happens.** Run `gm surface check` on the
   exact action file, naming the surface and, when available, the action id:

   ```bash
   gm surface check --surface <surface> --action-file ./surface-action.json --action-id <action-id>
   ```

   The CLI computes the action SHA-256 itself and calls a real `Evaluate` for
   action_type `SURFACE_ACTION` with context `surface:<surface>` and the surface
   name as target. On a verdict response it saves the sealed proof and a receipt
   pairing the proof with the action hash, surface and action id.
3. **One check per surface action.** Repeat the check for each surface action
   the operator is about to perform. One check covers one surface action, not
   every internal step inside it.
4. **Proceed ONLY on exit 0.** Exit 0 means the verdict is `ALLOW` and the
   receipt is written - the operator may perform the surface action. Exit 1
   means the daemon refused or escalated the action (the receipt is still
   written, naming the verdict); exit 2 means no verdict was obtained (transport,
   session, usage, or a pre-proof block - no proof and no receipt are written).
   **Both exit 1 and exit 2 mean do not proceed.** Exit 0 is the only outcome
   under which the operator may proceed.
5. **After the action, verify.** Run `gm surface verify` with `--action-file`
   pointing at the retained action file, so the hash is recomputed over the
   action presented:

   ```bash
   gm surface verify --action-file ./surface-action.json
   ```

   This re-checks the daemon proof and recomputes the action hash against the
   receipt.
6. **Cite the receipt and proof in the surface record.** Record the receipt file
   and proof file alongside the action record so the check is auditable.

## Fail closed

Exit 0 means the verdict was `ALLOW` and the receipt and proof were written. Exit
1 means a verdict response arrived but the verdict was not `ALLOW`: the receipt
names that verdict, and the action must not proceed. Exit 2 means usage, session,
transport or RPC error (including a pre-proof block delivered as
`permission_denied`): nothing is written and the action must not proceed.
Absence of a verdict or a receipt is never treated as approval. Verification
exits 0 only when the proof is valid and `action_hash_matches` is not false;
exit 1 means invalid proof or action hash mismatch, and exit 2 means usage,
transport, missing or malformed receipt or proof.

## Honesty limits

- The verdict before the action is a real `Evaluate` of a `SURFACE_ACTION`
  action whose metadata carries the CLI-computed SHA-256 of the exact action
  file, the surface, the action bytes and the action id when given; the daemon
  seals the verdict into its hash-chained audit trail and returns a sealed proof.
- The receipt pairs that proof with the action hash, surface and action id. The
  daemon's proof binds the action type, verdict, timestamp and policy version;
  the pairing of the proof to the surface, action id and action hash is
  receipt-asserted (presenter-declaration class, GMSI-182) and checked by
  recomputation. `gm surface verify --action-file` recomputes the hash of the
  presented action file and compares it to the receipt, so a swapped action
  fails verification.
- Simulation is never a surface check. An action blocked before proof sealing
  returns no proof and the CLI writes no receipt: exit 2, nothing performed.
- This wires the GM-side check + protocol; it does NOT mechanically wire the
  panel or the public site to call `gm surface check`. The operator runs the
  check per protocol, and mechanically wiring each surface's own deploy path to
  call `gm surface check` is follow-on work in those surfaces' own deploys.
  Existing daemon-side dual-control admin paths (WO-11/WO-12) are unchanged.
  One check covers one surface action, not each internal step inside it.

## Licence

Apache License 2.0 + Payment Rider.

# Postfiatd signer-list and multi-signature governance evidence pack

Date: 2026-12-20. Pinned postfiatd commit
`0085a1ff885d6a446369cf73a4430f75af22be55`.
Labels: **verified** (pinned source text + runnable model case),
**documented-only** (pinned text read, no model case),
**modelled** (stand-in mechanism, not the wire/ledger implementation),
**unproven** (not established by this pack).

Citations are `src/xrpld/app/tx/detail/SetSignerList.cpp` at the pinned
commit unless another path is given. Line numbers were read from a local
checkout of the pinned commit.

## Protocol map

### SignerListSet

| Area | Source | Rule | Label |
|---|---|---|---|
| operation selection | SetSignerList.cpp:47-78 | quorum>0 + entries = set; quorum 0 + no entries = destroy; anything else is unknown | verified |
| malformed operation | SetSignerList.cpp:97-103 | unknown operation -> `temMALFORMED` (zero quorum with entries, or quorum without entries) | verified |
| flag mask | SetSignerList.cpp:81-85 | under `fixInvalidTxFlags` only universal flags allowed | verified |
| entry count bounds | SetSignerList.cpp:271-277; `include/xrpl/protocol/STTx.h:53-64` | 1..8 entries, 1..32 under `featureExpandedSignerList`; outside -> `temMALFORMED` | verified |
| duplicate signers | SetSignerList.cpp:285-289 | duplicate signer account -> `temBAD_SIGNER` | verified |
| signer weight | SetSignerList.cpp:300-304 | weight <= 0 -> `temBAD_WEIGHT`; weights accumulate in uint64 (296, 306) | verified |
| self as signer | SetSignerList.cpp:308-312 | signer == account -> `temBAD_SIGNER` | verified |
| wallet-locator tag gate | SetSignerList.cpp:314-320 | signer tag without `featureExpandedSignerList` -> `temMALFORMED` | verified |
| phantom signers | SetSignerList.cpp:322-323 | signer accounts need not exist in the ledger | verified |
| quorum reachable | SetSignerList.cpp:325-329 | quorum <= 0 or total weight < quorum -> `temBAD_QUORUM` | verified |
| replace semantics | SetSignerList.cpp:343-348 | old list removed (reserve released) before the new reserve check | verified |
| owner count, current regime | SetSignerList.cpp:362-363, 398 | under `featureMultiSignReserve` a signer list costs exactly 1 owner count (`lsfOneOwnerCount`) | verified |
| owner count, legacy regime | SetSignerList.cpp:169-193, 364-369 | without the amendment: 2 + entryCount owner-count units | verified |
| reserve check | SetSignerList.cpp:371-377; `include/xrpl/protocol/Fees.h:49-52` | prior balance < reserve(ownerCount+added) -> `tecINSUFFICIENT_RESERVE` | verified (amounts modelled) |
| destroy guard | SetSignerList.cpp:410-414 | destroy forbidden when master key disabled and no regular key -> `tecNO_ALTERNATIVE_KEY` | verified |
| removal accounting | SetSignerList.cpp:196-245 | removal releases 1 owner count if `lsfOneOwnerCount`, else 2+entries; removing a nonexistent list succeeds | verified |
| ledger entry | SetSignerList.cpp:423-458 | quorum, SignerListID 0, entries sorted; wallet locator written only under expanded amendment | documented-only |

### Multi-signature authorization

| Area | Source | Rule | Label |
|---|---|---|---|
| no signer list | `src/xrpld/app/tx/detail/Transactor.cpp:905-910` | multi-sign attempt without a signer list -> `tefNOT_MULTI_SIGNING` | verified |
| single+multi both | `src/libxrpl/protocol/STTx.cpp:488-491` | Signers and TxnSignature both present -> rejected | verified |
| signers array bounds | STTx.cpp:495-497 | signer count outside 1..max -> rejected | documented-only |
| self multisigner | STTx.cpp:506-508 | account owner in Signers -> rejected | verified |
| duplicate / unsorted | STTx.cpp:511-516 | duplicate signer or non-ascending AccountID order -> rejected | verified |
| signature check | STTx.cpp:524-541 | each signer signature verified over the multi-signing message; invalid -> rejected | verified mechanism; primitive modelled |
| unknown signer | Transactor.cpp:945-958 | signer not in the signer list -> `tefBAD_SIGNATURE`; **all** signers must be valid, one bad signer fails the transaction | verified |
| phantom signer | Transactor.cpp:1007-1015 | signer account absent from ledger passes with its own key | verified |
| master key disabled | Transactor.cpp:1016-1024 | signer signing with a disabled master key -> `tefMASTER_DISABLED` | verified |
| regular key | Transactor.cpp:1026-1049 | signing key must hash to the signer account's RegularKey, else `tefBAD_SIGNATURE` | verified |
| quorum arithmetic | Transactor.cpp:935, 1051, 1055-1059 | weightSum over matched signers; weightSum < quorum -> `tefBAD_QUORUM` | verified |

## Findings

- **F1 (verified): the destroy guard is the only lockout protection, and
  it is narrow.** Destroying the signer list is blocked only when the
  master key is disabled *and* no regular key exists
  (SetSignerList.cpp:410-414). With a regular key present, destroy
  succeeds even if that regular key is itself lost — the code checks
  presence, not possession. Cases:
  `destroy_blocked_no_alternative_key`, `destroy_allowed_with_regular_key`.
- **F2 (verified): phantom signers are first-class.** Neither list
  creation (322-323) nor multi-sign authorization (Transactor.cpp:
  1007-1015) requires the signer account to exist. Quorum weight can
  therefore be assigned to accounts that have never been funded, and
  their signatures count. Cases: `phantom_signer_allowed`,
  `multisign_phantom_signer`.
- **F3 (verified): one invalid signer poisons the whole multi-sign.**
  Authorization does not skip bad signers: an unknown signer
  (Transactor.cpp:945-958), a disabled-master signer, or a wrong
  regular key each fail the transaction even if the remaining signers
  already meet quorum. Cases: `multisign_unknown_signer`,
  `multisign_master_disabled_signer`, `multisign_wrong_regular_key`.
- **F4 (verified): reserve cost collapsed under
  `featureMultiSignReserve`.** Legacy cost is 2+entries owner-count
  units (169-193); current cost is exactly 1 regardless of entry count
  (362-363), and removal accounting branches on the stored
  `lsfOneOwnerCount` flag so mixed-era lists release what they charged
  (213-220). Cases: `legacy_owner_count_two_plus_entries`,
  `legacy_destroy_releases_owner_count`, `set_valid`,
  `replace_list_no_owner_count_growth`.
- **F5 (verified): quorum validation is purely arithmetic.**
  `validateQuorumAndSignerEntries` (262-331) checks count, duplicates,
  positive weights, self-reference, tag gating, and total weight >=
  quorum. It does not check that any signer is reachable, funded, or
  distinct from the regular key. Case: `quorum_above_total_weight`
  plus the F2 phantom cases.

## Negative cases covered by the harness

Quorum above total weight, zero quorum with entries, quorum without
entries, duplicate signer, self as signer, zero weight, too many
entries (both amendment regimes), wallet-locator tag amendment-blocked,
insufficient reserve, invalid flag, destroy with no alternative key,
multi-sign below quorum, unknown signer, duplicate signer, unsorted
signers, self multisigner, invalid signature, single+multi both
present, no signer list, master-disabled signer, wrong regular key.
Full expected/actual list in `logs/harness.json`.

## What this does not prove

- Live ledger execution: no node was run, no transaction submitted, no
  funds moved. **Unproven.**
- Real signature verification and AccountID ordering: the harness takes
  signature validity as a boolean input and sorts short string IDs
  lexicographically as a stand-in for AccountID byte order. **Modelled.**
- Exact reserve amounts: base/increment are modelled drops; only the
  formula (Fees.h:49-52) and owner-count deltas are pinned. **Modelled.**
- Batch multi-sign (`STTx::checkBatchMultiSign`) and delegate-account
  authorization paths were read but have no model case.
  **Documented-only.**
- Amendment activation state on any live network. **Unproven.**

## Reproduction

```sh
python3 harness/model.py            # JSON on stdout, PASS line on stderr
bash scripts/verify-upstream-pin.sh # fetch postfiatd at the pinned commit,
                                    # print git rev-parse HEAD, grep cited lines
sha256sum -c MANIFEST.sha256        # from this evidence directory
```

The upstream pin check fetches
`https://github.com/postfiatorg/postfiatd.git` at depth 1 for commit
`0085a1ff885d6a446369cf73a4430f75af22be55`, checks out `FETCH_HEAD`,
prints `git rev-parse HEAD`, asserts it equals the pin, and greps the
cited error-code lines. CI runs it as the step
"Verify upstream postfiatd pin (fetch + rev-parse HEAD)".

CI (`.github/workflows/ci.yml`) runs the harness, verifies the manifest,
checks one-byte tamper detection, and repeats both from a clean clone at
the exact commit. `.github/workflows/tamper-abort.yml` is the separate
expected-failure run: it tampers one byte and then runs manifest
verification, which must fail.

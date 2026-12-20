# Index — 2026-12-20 signer-list

Pinned postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`.
Every claim in REPORT.md maps to a pinned citation or a harness case
(`harness/model.py`, output in `logs/harness.json` / `logs/harness.log`).
SetSignerList.cpp = `src/xrpld/app/tx/detail/SetSignerList.cpp`;
Transactor.cpp = `src/xrpld/app/tx/detail/Transactor.cpp`;
STTx.cpp = `src/libxrpl/protocol/STTx.cpp`.

| Claim | Source / case | Label |
|---|---|---|
| operation selection / malformed op | SetSignerList.cpp:47-78, 97-103; zero_quorum_with_entries, nonzero_quorum_without_entries | verified |
| flag mask | SetSignerList.cpp:81-85; invalid_flag_amendment_blocked | verified |
| entry count bounds 1..8 / 1..32 | SetSignerList.cpp:271-277; STTx.h:53-64; too_many_entries_without_expanded, nine_entries_with_expanded_ok | verified |
| duplicate signer | SetSignerList.cpp:285-289; duplicate_signer | verified |
| zero weight | SetSignerList.cpp:300-304; zero_weight | verified |
| self as signer | SetSignerList.cpp:308-312; self_as_signer | verified |
| wallet-locator tag gate | SetSignerList.cpp:314-320; wallet_locator_tag_amendment_blocked, wallet_locator_tag_with_expanded_ok | verified |
| phantom signers (F2) | SetSignerList.cpp:322-323; Transactor.cpp:1007-1015; phantom_signer_allowed, multisign_phantom_signer | verified |
| quorum reachable (F5) | SetSignerList.cpp:325-329; quorum_above_total_weight | verified |
| owner count current vs legacy (F4) | SetSignerList.cpp:169-193, 362-369, 398; set_valid, legacy_owner_count_two_plus_entries | verified |
| reserve check | SetSignerList.cpp:371-377; Fees.h:49-52; insufficient_reserve | verified (amounts modelled) |
| replace / removal accounting | SetSignerList.cpp:196-245, 343-348; replace_list_no_owner_count_growth, legacy_destroy_releases_owner_count, destroy_nonexistent_list_ok | verified |
| destroy guard (F1) | SetSignerList.cpp:410-414; destroy_blocked_no_alternative_key, destroy_allowed_with_regular_key, destroy_list | verified |
| ledger entry writing | SetSignerList.cpp:423-458 | documented-only |
| no signer list | Transactor.cpp:905-910; multisign_no_signer_list | verified |
| single+multi both | STTx.cpp:488-491; multisign_both_single_and_multi | verified |
| signers array bounds | STTx.cpp:495-497 | documented-only |
| self / duplicate / unsorted multisigner | STTx.cpp:506-516; multisign_self_signer, multisign_duplicate_signer, multisign_unsorted_signers | verified |
| signature check | STTx.cpp:524-541; multisign_invalid_signature | verified mechanism, modelled primitive |
| unknown signer poisons tx (F3) | Transactor.cpp:945-958; multisign_unknown_signer | verified |
| master disabled signer | Transactor.cpp:1016-1024; multisign_master_disabled_signer | verified |
| regular-key signer | Transactor.cpp:1026-1049; multisign_regular_key_signer, multisign_wrong_regular_key | verified |
| quorum arithmetic | Transactor.cpp:935, 1051, 1055-1059; multisign_quorum_met, multisign_below_quorum | verified |
| canonical list digest | signer_list_canonical_sha256_full (full SHA-256 in logs/harness.json) | verified |
| batch multi-sign / delegate paths | STTx.cpp checkBatchMultiSign | documented-only |
| upstream pin fetch + rev-parse | scripts/verify-upstream-pin.sh; CI step 'Verify upstream postfiatd pin (fetch + rev-parse HEAD)'; clean-clone-transcript.txt | verified |
| live execution, amendment state | — | unproven |

Files: REPORT.md, INDEX.md, harness/model.py, scripts/verify-upstream-pin.sh, logs/harness.json,
logs/harness.log, clean-clone-transcript.txt, MANIFEST.sha256.
CI: ../../.github/workflows/ci.yml and tamper-abort.yml.

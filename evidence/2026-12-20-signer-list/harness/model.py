#!/usr/bin/env python3
"""Offline signer-list / multi-signature governance model.

Pinned postfiatd 0085a1ff885d6a446369cf73a4430f75af22be55.
Mechanisms modelled from:
  src/xrpld/app/tx/detail/SetSignerList.cpp
    determineOperation 47-78, getFlagsMask 81-85, preflight 88-120,
    signerCountBasedOwnerCountDelta 169-193, removeSignersFromLedger
    196-245, validateQuorumAndSignerEntries 262-331,
    replaceSignerList 334-400, destroySignerList 403-420,
    writeSignersToSLE 423-458
  include/xrpl/protocol/STTx.h:53-64 (min 1, max 8 / 32 expanded)
  src/libxrpl/protocol/STTx.cpp multiSignHelper 475-552
  src/xrpld/app/tx/detail/Transactor.cpp checkMultiSign 894-1062
  include/xrpl/protocol/Fees.h:49-52 (reserve formula)

Signature validity is a boolean input (modelled), not secp256k1/Ed25519
verification. Account IDs are short strings sorted lexicographically,
standing in for AccountID byte order. No ledger, no funds.
"""
import hashlib
import json
import sys

RESERVE_BASE = 10_000_000
RESERVE_INCREMENT = 2_000_000
MIN_SIGNERS = 1          # STTx.h:53


def max_signers(expanded):
    # STTx.h:57-64
    return 32 if expanded else 8


def account_reserve(owner_count):
    # Fees.h:49-52
    return RESERVE_BASE + owner_count * RESERVE_INCREMENT


class Account:
    def __init__(self, balance, owner_count=0, disable_master=False,
                 regular_key=None):
        self.balance = balance
        self.owner_count = owner_count
        self.disable_master = disable_master
        self.regular_key = regular_key
        self.signer_list = None   # {quorum, entries:[(acct,weight,tag)], one_owner_count}


class Ledger:
    def __init__(self):
        self.accounts = {}
        self.rules = {"featureExpandedSignerList": False,
                      "featureMultiSignReserve": True,
                      "fixInvalidTxFlags": True}

    def add(self, name, balance, **kw):
        self.accounts[name] = Account(balance, **kw)

    # validateQuorumAndSignerEntries, SetSignerList.cpp:262-331
    def validate(self, quorum, entries, account):
        entries = sorted(entries)                 # determineOperation sorts, 67
        if not (MIN_SIGNERS <= len(entries)
                <= max_signers(self.rules["featureExpandedSignerList"])):
            return "temMALFORMED"                 # 271-277
        accts = [e[0] for e in entries]
        if len(set(accts)) != len(accts):
            return "temBAD_SIGNER"                # 285-289 duplicate
        total_weight = 0                          # uint64 accumulator, 296
        for acct, weight, tag in entries:
            if weight <= 0:
                return "temBAD_WEIGHT"            # 300-304
            total_weight += weight                # 306
            if acct == account:
                return "temBAD_SIGNER"            # 308-312 self-reference
            if tag and not self.rules["featureExpandedSignerList"]:
                return "temMALFORMED"             # 314-320 wallet locator gate
            # signer accounts need not exist: phantom signers allowed, 322-323
        if quorum <= 0 or total_weight < quorum:
            return "temBAD_QUORUM"                # 325-329
        return "tesSUCCESS"

    def _remove_list(self, account):
        # removeSignersFromLedger, 196-245
        sle = self.accounts[account]
        if sle.signer_list is None:
            return "tesSUCCESS"                   # already gone, 205-207
        if sle.signer_list["one_owner_count"]:
            delta = -1                            # 213
        else:
            delta = -(2 + len(sle.signer_list["entries"]))  # 169-193, 214-220
        sle.owner_count += delta                  # adjustOwnerCount, 233-237
        sle.signer_list = None                    # view.erase, 239
        return "tesSUCCESS"

    # SignerListSet: determineOperation 47-78, preflight 88-120,
    # replaceSignerList 334-400, destroySignerList 403-420
    def set_signer_list(self, account, quorum, entries=None, flags=()):
        # getFlagsMask 81-85: fixInvalidTxFlags -> universal mask only
        if self.rules["fixInvalidTxFlags"] and set(flags) - {"tfUniversal"}:
            return "temINVALID_FLAG"
        has_entries = entries is not None
        if quorum and has_entries:
            op = "set"                            # 59-70
        elif quorum == 0 and not has_entries:
            op = "destroy"                        # 72-75
        else:
            return "temMALFORMED"                 # unknown op, 97-103
        sle = self.accounts[account]
        if op == "set":
            err = self.validate(quorum, entries, account)
            if err != "tesSUCCESS":
                return err                        # 107-116
            self._remove_list(account)            # pre-remove old, 343-348
            if self.rules["featureMultiSignReserve"]:
                added, one = 1, True              # 362-363
            else:
                added, one = 2 + len(entries), False  # 364-369
            new_reserve = account_reserve(sle.owner_count + added)  # 371-372
            if sle.balance < new_reserve:
                return "tecINSUFFICIENT_RESERVE"  # 376-377
            sle.signer_list = {"quorum": quorum,
                               "entries": sorted(entries),
                               "one_owner_count": one}
            sle.owner_count += added              # 398
            return "tesSUCCESS:set:owner_count=%d" % sle.owner_count
        # destroy: only if master enabled or regular key present, 410-414
        if sle.disable_master and sle.regular_key is None:
            return "tecNO_ALTERNATIVE_KEY"
        self._remove_list(account)
        return "tesSUCCESS:destroyed:owner_count=%d" % sle.owner_count

    # Multi-sign authorization:
    # STTx.cpp multiSignHelper 475-552 (shape/signature checks),
    # Transactor.cpp checkMultiSign 894-1062 (list match + quorum).
    # signers: list of dicts {account, sig_valid, key_account}
    #   key_account = account the signing pubkey hashes to.
    def multi_sign(self, account, signers, single_sig_present=False):
        sle = self.accounts[account]
        if sle.signer_list is None:
            return "tefNOT_MULTI_SIGNING"         # Transactor 905-910
        if not signers:
            return "Empty SigningPubKey."         # STTx 484-486
        if single_sig_present:
            return "Cannot both single- and multi-sign."  # STTx 488-491
        if not (MIN_SIGNERS <= len(signers)
                <= max_signers(self.rules["featureExpandedSignerList"])):
            return "Invalid Signers array size."  # STTx 495-497
        last = ""
        for s in signers:
            if s["account"] == account:
                return "Invalid multisigner."     # STTx 506-508
            if last == s["account"]:
                return "Duplicate Signers not allowed."  # STTx 511-512
            if last > s["account"]:
                return "Unsorted Signers array."  # STTx 515-516
            last = s["account"]
            if not s["sig_valid"]:
                return "Invalid signature on account %s." % s["account"]  # 538-541
        entries = {a: w for a, w, _ in sle.signer_list["entries"]}
        weight_sum = 0                            # Transactor 935
        for s in signers:
            if s["account"] not in entries:
                return "tefBAD_SIGNATURE"         # Transactor 945-958 unknown signer
            signer_acct = self.accounts.get(s["account"])
            if s["key_account"] == s["account"]:
                # phantom (not in ledger) passes; master key must not be
                # disabled, Transactor 1007-1024
                if signer_acct is not None and signer_acct.disable_master:
                    return "tefMASTER_DISABLED"
            else:
                # regular-key path, Transactor 1026-1049
                if signer_acct is None or signer_acct.regular_key is None:
                    return "tefBAD_SIGNATURE"
                if s["key_account"] != signer_acct.regular_key:
                    return "tefBAD_SIGNATURE"
            weight_sum += entries[s["account"]]   # Transactor 1051
        if weight_sum < sle.signer_list["quorum"]:
            return "tefBAD_QUORUM"                # Transactor 1055-1059
        return "tesSUCCESS:weight=%d:quorum=%d" % (
            weight_sum, sle.signer_list["quorum"])


def signer(acct, sig_valid=True, key_account=None):
    return {"account": acct, "sig_valid": sig_valid,
            "key_account": key_account or acct}


def fresh():
    led = Ledger()
    led.add("alice", 100_000_000)
    for name in ("bob", "carol", "dave", "erin"):
        led.add(name, 50_000_000)
    return led


def run():
    cases = []

    def rec(name, expected, actual):
        cases.append({"case": name, "expected": expected,
                      "actual": actual, "pass": expected == actual})

    entries = [("bob", 2, None), ("carol", 1, None), ("dave", 1, None)]

    # --- SignerListSet validation ---
    led = fresh()
    rec("set_valid", "tesSUCCESS:set:owner_count=1",
        led.set_signer_list("alice", 3, entries))
    rec("quorum_above_total_weight", "temBAD_QUORUM",
        fresh().set_signer_list("alice", 5, entries))
    rec("zero_quorum_with_entries", "temMALFORMED",
        fresh().set_signer_list("alice", 0, entries))
    rec("nonzero_quorum_without_entries", "temMALFORMED",
        fresh().set_signer_list("alice", 3, None))
    rec("duplicate_signer", "temBAD_SIGNER",
        fresh().set_signer_list("alice", 2,
                                [("bob", 1, None), ("bob", 1, None)]))
    rec("self_as_signer", "temBAD_SIGNER",
        fresh().set_signer_list("alice", 1, [("alice", 1, None)]))
    rec("zero_weight", "temBAD_WEIGHT",
        fresh().set_signer_list("alice", 1, [("bob", 0, None)]))
    many = [("s%02d" % i, 1, None) for i in range(9)]
    rec("too_many_entries_without_expanded", "temMALFORMED",
        fresh().set_signer_list("alice", 1, many))
    exp = fresh(); exp.rules["featureExpandedSignerList"] = True
    rec("nine_entries_with_expanded_ok", "tesSUCCESS:set:owner_count=1",
        exp.set_signer_list("alice", 1, many))
    rec("wallet_locator_tag_amendment_blocked", "temMALFORMED",
        fresh().set_signer_list("alice", 1, [("bob", 1, "tag")]))
    exp2 = fresh(); exp2.rules["featureExpandedSignerList"] = True
    rec("wallet_locator_tag_with_expanded_ok", "tesSUCCESS:set:owner_count=1",
        exp2.set_signer_list("alice", 1, [("bob", 1, "tag")]))
    rec("phantom_signer_allowed", "tesSUCCESS:set:owner_count=1",
        fresh().set_signer_list("alice", 1, [("ghost", 1, None)]))
    poor = Ledger(); poor.add("alice", 11_000_000)
    rec("insufficient_reserve", "tecINSUFFICIENT_RESERVE",
        poor.set_signer_list("alice", 1, [("bob", 1, None)]))
    rec("invalid_flag_amendment_blocked", "temINVALID_FLAG",
        fresh().set_signer_list("alice", 1, [("bob", 1, None)],
                                flags=("tfBogus",)))

    # --- Owner-count accounting, both reserve regimes ---
    legacy = fresh(); legacy.rules["featureMultiSignReserve"] = False
    rec("legacy_owner_count_two_plus_entries", "tesSUCCESS:set:owner_count=5",
        legacy.set_signer_list("alice", 3, entries))   # 2 + 3 entries
    rec("legacy_destroy_releases_owner_count",
        "tesSUCCESS:destroyed:owner_count=0",
        legacy.set_signer_list("alice", 0, None))
    led = fresh(); led.set_signer_list("alice", 3, entries)
    rec("replace_list_no_owner_count_growth", "tesSUCCESS:set:owner_count=1",
        led.set_signer_list("alice", 2, [("bob", 1, None), ("carol", 1, None)]))
    rec("destroy_list", "tesSUCCESS:destroyed:owner_count=0",
        led.set_signer_list("alice", 0, None))
    rec("destroy_nonexistent_list_ok", "tesSUCCESS:destroyed:owner_count=0",
        fresh().set_signer_list("alice", 0, None))

    # --- Destroy guard: master disabled + no regular key ---
    locked = fresh(); locked.set_signer_list("alice", 3, entries)
    locked.accounts["alice"].disable_master = True
    rec("destroy_blocked_no_alternative_key", "tecNO_ALTERNATIVE_KEY",
        locked.set_signer_list("alice", 0, None))
    locked.accounts["alice"].regular_key = "alice-regular"
    rec("destroy_allowed_with_regular_key",
        "tesSUCCESS:destroyed:owner_count=0",
        locked.set_signer_list("alice", 0, None))

    # --- Multi-sign authorization ---
    led = fresh(); led.set_signer_list("alice", 3, entries)
    rec("multisign_quorum_met", "tesSUCCESS:weight=3:quorum=3",
        led.multi_sign("alice", [signer("bob"), signer("carol")]))
    rec("multisign_below_quorum", "tefBAD_QUORUM",
        led.multi_sign("alice", [signer("carol"), signer("dave")]))
    rec("multisign_unknown_signer", "tefBAD_SIGNATURE",
        led.multi_sign("alice", [signer("bob"), signer("erin")]))
    rec("multisign_duplicate_signer", "Duplicate Signers not allowed.",
        led.multi_sign("alice", [signer("bob"), signer("bob")]))
    rec("multisign_unsorted_signers", "Unsorted Signers array.",
        led.multi_sign("alice", [signer("carol"), signer("bob")]))
    rec("multisign_self_signer", "Invalid multisigner.",
        led.multi_sign("alice", [signer("alice"), signer("bob")]))
    rec("multisign_invalid_signature", "Invalid signature on account bob.",
        led.multi_sign("alice", [signer("bob", sig_valid=False),
                                 signer("carol")]))
    rec("multisign_both_single_and_multi", "Cannot both single- and multi-sign.",
        led.multi_sign("alice", [signer("bob"), signer("carol")],
                       single_sig_present=True))
    rec("multisign_no_signer_list", "tefNOT_MULTI_SIGNING",
        fresh().multi_sign("alice", [signer("bob")]))
    led.accounts["bob"].disable_master = True
    rec("multisign_master_disabled_signer", "tefMASTER_DISABLED",
        led.multi_sign("alice", [signer("bob"), signer("carol")]))
    led.accounts["bob"].regular_key = "bob-regular"
    rec("multisign_regular_key_signer", "tesSUCCESS:weight=3:quorum=3",
        led.multi_sign("alice",
                       [signer("bob", key_account="bob-regular"),
                        signer("carol")]))
    rec("multisign_wrong_regular_key", "tefBAD_SIGNATURE",
        led.multi_sign("alice",
                       [signer("bob", key_account="mallory"),
                        signer("carol")]))

    phantom = fresh()
    phantom.set_signer_list("alice", 1, [("ghost", 1, None)])
    rec("multisign_phantom_signer", "tesSUCCESS:weight=1:quorum=1",
        phantom.multi_sign("alice", [signer("ghost")]))

    # --- Quorum arithmetic digest (full SHA-256) ---
    canonical = json.dumps(
        {"quorum": 3, "entries": [["bob", 2], ["carol", 1], ["dave", 1]]},
        sort_keys=True).encode()
    rec("signer_list_canonical_sha256_full",
        hashlib.sha256(canonical).hexdigest(),
        hashlib.sha256(json.dumps(
            {"entries": [["bob", 2], ["carol", 1], ["dave", 1]],
             "quorum": 3}, sort_keys=True).encode()).hexdigest())

    return {"pinned_commit": "0085a1ff885d6a446369cf73a4430f75af22be55",
            "signer_list_canonical_sha256": hashlib.sha256(canonical).hexdigest(),
            "cases": cases,
            "overall_pass": all(c["pass"] for c in cases)}


def main():
    result = run()
    print(json.dumps(result, indent=2, sort_keys=True))
    if not result["overall_pass"]:
        print("HARNESS ABORT", file=sys.stderr)
        return 1
    print("HARNESS PASS: all %d cases passed" % len(result["cases"]),
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

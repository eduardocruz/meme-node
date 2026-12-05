#!/usr/bin/env python3
"""Read the embedded RuleSchedule file(s) of a 6529 validator release, read-only (static: nothing is run, nothing is copied).

    python3 -I tools/rule_schedule_scan.py <validator binary> [--entry-hex N]

The binary is mapped read-only and searched for the schedule file header `41 11 00 01 <count u32>` (u16 0x4111, u16 file version 1, u32 count), then each entry is
decoded: { u32 rule_version | u32 nparams | nparams x { u16 id | u32 len | len bytes BE } | u64 a | u64 b | 32-byte word }. Works on a thin or universal Mach-O (the file is
scanned as bytes, so the arm64 slice is read the same way). A release that holds rule 11 shows an entry with rule_version 11 and `a` = 61920 (day 20792).

Prints, per copy: offset, entry count, and one line per entry (version, a, b, word, params with names). `--entry-hex N` prints the hex of the entry of version N of the
LAST copy, exactly the string `fork_table::RULE11_ENTRY_HEX` / env `MEME_RULE11_ENTRY_HEX` takes (the 0.31.1 binary has versions 1..10 only: `--entry-hex 10` gives
`fork_table::RULE10_ENTRY_HEX`).
"""
import mmap
import struct
import sys

# param id -> name, from the 0x18-byte parameter table of the 0.31.1 / 0.31.2 binary (0.31.2 adds 0x61e, 0x651, 0x652, 0x653, 0x655, 0x656, 0x65c) (x86_64 slice, `__DATA_CONST`); kind 0 u8, 1 u16, 2 u32, 3 u64, 4 u128
NAMES = {
    0x601: "minTxRuleVersion", 0x602: "maxValidityMs", 0x603: "maxTxWork", 0x604: "nonceWindow", 0x605: "maxSessionLifetimeMs", 0x606: "maxSessionKeys",
    0x607: "maxGrants", 0x608: "maxRatingsPerRater", 0x609: "maxVoteAbs", 0x60A: "handleCooldownMs", 0x60B: "handleAdoptionWindowMs", 0x60C: "pendingExpiryMs",
    0x60D: "maxPendingPerSender", 0x60E: "maxPendingPerRecipient", 0x60F: "maxPayoutRecipients", 0x610: "maxPayoutCredits", 0x611: "recoveryDelayMs",
    0x612: "minPendingAmount", 0x613: "maxWalletsPerIdentity", 0x614: "maxSharedMembers", 0x615: "policyDelayMs", 0x616: "maxProposalMs",
    0x617: "maxOpenProposals", 0x618: "seniorDays", 0x619: "keepWaitMs", 0x61A: "maxMergedAliases", 0x61C: "rejoinWaitMs", 0x61D: "importRecordsPerBlock",
    0x640: "maxRepReads", 0x650: "policyFeePerDay", 0x651: "maxSponsorMs", 0x652: "sponsorFailStrikes", 0x653: "maxEscrowMs", 0x655: "escrowSettleMarginMs", 0x656: "escrowEndRetries", 0x65C: "heldFromRuleVersion", 0x65D: "handleMinTdh", 0x65E: "handleClaimWaitMs", 0x65F: "handleSeasonDays",
    0x661: "maxDecisionsPerWave", 0x662: "maxEntriesPerAuthor", 0x663: "minGapMs", 0x664: "maxGapMs", 0x665: "maxTimeLockMs", 0x666: "maxLivePauses",
    0x667: "maxActiveEntries", 0x668: "maxVotesPerVoter", 0x680: "maxGranteesPerTx", 0x681: "maxGrantsPerGrantor", 0x682: "maxScopeItems",
    0x683: "maxNarrowScopes", 0x684: "maxRevokesPerTx", 0x685: "minGrantAmount", 0x686: "grantScanWaitMs", 0x690: "everydayReserve",
    0x701: "byteRu", 0x702: "stateRuPerByte", 0x801: "systemWorkBps", 0x802: "systemChunkItems", 0x901: "issuanceRule", 0x902: "issuanceStartDay",
    0x903: "proposerShareBps", 0x904: "vestDivisor", 0x905: "vestDust", 0x907: "payoutCreditFee", 0x908: "maxSettleCredits", 0x90A: "offRosterSettleDays",
    0x90B: "offRosterWorkBps", 0x90C: "vestRule", 0x90D: "awardWalkDaysMax", 0xA01: "tdhApplyFromMs", 0xA02: "randaoKeepMs", 0xA03: "bodyRetentionFloorDays",
    0xA04: "tdhAgreeMode", 0xA05: "tdhPendingDays", 0xA06: "tdhAttestItemsMax", 0xA07: "tdhAttestKeysMax", 0xA08: "tdhFloorNum", 0xA09: "tdhFloorDen",
}


def parse_file(m, o):
    """-> (entries, end offset) or None when the bytes at o are not a well-formed schedule file."""
    if m[o:o + 4] != b"\x41\x11\x00\x01":
        return None
    n = struct.unpack_from(">I", m, o + 4)[0]
    if not 1 <= n <= 64:
        return None
    p = o + 8
    ents = []
    for _ in range(n):
        if p + 8 > len(m):
            return None
        ver, np = struct.unpack_from(">II", m, p)
        if not 1 <= ver <= 1000 or np > 512:
            return None
        q = p + 8
        params = []
        for _ in range(np):
            if q + 6 > len(m):
                return None
            pid, ln = struct.unpack_from(">HI", m, q)
            if ln > 256 or q + 6 + ln > len(m):
                return None
            params.append((pid, bytes(m[q + 6:q + 6 + ln])))
            q += 6 + ln
        if q + 48 > len(m):
            return None
        a, b = struct.unpack_from(">QQ", m, q)
        word = bytes(m[q + 16:q + 48])
        ents.append({"version": ver, "params": params, "a": a, "b": b, "word": word, "raw": bytes(m[p:q + 48])})
        p = q + 48
    return ents, p


def main():
    args = sys.argv[1:]
    want = None
    if "--entry-hex" in args:
        i = args.index("--entry-hex")
        want = int(args[i + 1])
        del args[i:i + 2]
    if len(args) != 1:
        sys.exit(__doc__)
    with open(args[0], "rb") as f:
        m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        last = None
        hits = []
        i = -1
        while True:
            i = m.find(b"\x41\x11\x00\x01", i + 1)
            if i < 0:
                break
            r = parse_file(m, i)
            if r:
                hits.append((i, r[0], r[1]))
        if want is None:
            for off, ents, end in hits:
                print(f"schedule file at offset {off}: {len(ents)} entries, {end - off} bytes")
                for e in ents:
                    ps = " ".join(f"{NAMES.get(pid, hex(pid))}={v.hex()}" for pid, v in e["params"])
                    print(f"  v{e['version']} a={e['a']} b={e['b']} word={'0' if not any(e['word']) else e['word'].hex()} params[{len(e['params'])}]: {ps}")
            if not hits:
                print("no schedule file found")
            top = max((e["version"] for _, es, _ in hits for e in es), default=0)
            print(f"highest rule version in any copy: {top}")
        else:
            for off, ents, end in hits:
                for e in ents:
                    if e["version"] == want:
                        last = e["raw"]
            if last is None:
                sys.exit(f"no entry of rule version {want} in this binary")
            print(last.hex())


if __name__ == "__main__":
    main()

# Meme Watcher: operator notes

Meme Watcher is the read-only product built on this spec: a verifier plus a follower. It reads the 6529 chain and checks it. It never signs, never proposes, never votes, and never touches keys, signer or secrets files. If a step would need a key, Meme Watcher does not do that step.

## What's new in 0.3.83

- **A creator refusing a draft with several classes is now recomputed.** It was reported as not handled under the current rules. Checked against the official validator code on a simulated switch; not yet against a real block.

## What's new in 0.3.82

- **The new transaction forms of Rule Set 20 are named as not handled.** Some operations the Watcher runs (adding a wave entry, adding an NFT class, minting and listing) get a second form on 30 December. A block with one now says it is not handled, instead of being recomputed as the old form. The same for a block that carries a stored attachment.

## What's new in 0.3.81

- **Unclaimed NFTs sent to a wallet that has never signed are returned after 30 days, as the chain does.** Before, the Watcher would have stopped on the day the first one expired. No such item was waiting in the last saved state.
- **A refused transfer from a plain wallet no longer stops the ledger check.** A transfer for more than the balance left after the fee, or to the sender itself, is recorded as a failed transaction.
- **A missed block slot at the end of a day is now counted for that day.** Before, the first block of the next day could get a different result from the chain.
- Checked against the official validator code on a simulated 30 days from a real saved state (every scheduled clean-up waiting in it came due: all state roots equal). This is a simulation, not the real chain.

## What's new in 0.3.80

- **A handle claim the chain would refuse is now reported as not handled.** The Watcher did not apply the chain's limits (at least 1,000 TDH, one claim per 30 days, no 3 or 4 letter names yet) and could accept such a claim, which gives a wrong ledger. It now stops with a named reason instead. One case is still not caught: 1,000 TDH held only for a short time.

## What's new in 0.3.79

- **Two kinds of scheduled clean-up no longer stop the ledger check.** A transfer to a new address that nobody claims goes back to the sender when it expires (the first ones waiting in a saved state expire on 4 January 2027), and a fee allowance that reaches its end date pays its balance back to the sponsor (first on 10 January 2027). Before this version the Watcher stopped when one came due. The first was compared with the official validator code on the 51 real waiting transfers of a saved state (same resulting state); neither has happened on the real chain since, so this is not yet checked against a real block.

## What's new in 0.3.78

- **NFT transactions are recomputed again under the current rules (19) and under Rule Set 20.** Creating a collection or a work, adding a class, a creator accepting or refusing, minting, transferring, burning, accepting a receipt and listing an order were only handled for rule sets up to 18. They now run for the plain kinds of class (fixed supply, no seed, no identity binding). The other kinds, and values the newer rules added, are still reported as not handled. Checked against the official validator code on made-up cases and on a simulated switch; not yet checked against a real block of these rule sets.

## What's new in 0.3.77

- **A transfer that fails is now recorded the way the chain records it.** A transfer for more than the balance, to the sender itself, or to an inactive identity is included in a block as a failed transaction. The Watcher gave it the right code and cost but a different detail number, so the block's results did not match. Fixed for all rule sets.
- **More checks for Rule Set 20.** On a simulated switch from a real saved state, blocks with signed transactions of test wallets (transfers, including failed ones, identity creation, a refused delegation, a nonce skip) run by the official validator code before and after the switch give the same state and results in the Watcher. This is a simulation, not the real chain.

## What's new in 0.3.76

- **The Watcher now recomputes the ledger under Rule Set 20 (from 30 December 2026, 00:00 UTC) for blocks without transactions and the daily work.** It has the new schedule entry, writes the new daily "roster handover" record, and was checked block by block against the official validator code on a simulated switch (made-up empty blocks from a real saved state: all state roots equal). No real Rule Set 20 block exists yet, so this is not yet checked on the real chain. Many of the new kinds of transaction are not handled yet: a block that holds one can still show as partly verified or as a mismatch, and a later version runs it again.
- **Expiring permissions no longer stop the ledger check.** When a permission given to a device or app reaches its end date, the Watcher now removes it as the chain does. Before this version it stopped there (the first one in a saved state of this month ends on 31 December 2026).

## What's new in 0.3.75

- **Ready for Rule Set 20 (30 December 2026, 00:00 UTC): the Watcher keeps following.** This version does not yet recompute the ledger of the new rules. From the first Rule Set 20 block it checks signatures, block makers, votes and finality, marks the blocks partly verified, and says a newer version is needed. Before that first block it saves the ledger state, and the next version that knows the rules picks up from there by itself. A version that stops at a block it cannot run no longer stays stopped after an update.

## What's new in 0.3.12

- **Two state-root fixes found by reading the public validator source, for blocks 49,210 and 54,114 (not yet checked against chain data).** The Watcher recomputes the chain's state fingerprint for each block; two blocks that it reported as "state root mismatch" (purple days) have a concrete cause in the code. Block 49,210 (end of the day-20788 settlement walk): the real chain updates the list of removed accounts' walk marker (`OffRosterWalk`, family 0x091F) in the block where the walk ends, and the Watcher left it out. Block 54,114 (a wallet's first rules): the real chain also records the second signer's key as "proven" (a Receivable marker), and the Watcher recorded only the first signer's. Both fixes only add the missing row; the fee and the result codes do not change. Whether the two blocks now go green must be checked on the Mac: see `docs/EXECUTOR.md` update 15d. Block 52,068 is still open (no cause found by reading; the candidates are listed in 15d).

## What's new in 0.3.9

- **The internet fallback now starts after the first refused onion, not after all seven.** Before, the Watcher tried every onion address with a growing wait (about 15 minutes in all) before it tried any normal internet address, so it looked as if the fallback did nothing. Now, for each peer, a refused onion is followed at once by that peer's own internet address. It only helps if `~/.meme-watcher/peers.txt` has one row per peer with the internet addresses as well (PeerId, onion and `/ip4/...`, the layout of the spec repository's `spec/data/bootstrap.txt`); with only onion lines the log says there is nothing to dial. How to make the file: `docs/FOLLOWER.md` section 6b.

## What's new in 0.3.8

- **"Check for update" now always tells you what happened.** The Watcher page has a "Check for update" button. While it works the button is greyed out and the line next to it says "Checking for a newer version...". It then shows one plain sentence and when the check was made: "You're up to date (version X).", "A newer version is available (Y)" with what to do (choose "Install update" in the menu bar app, then restart), or "Couldn't check: ..." with the reason in plain words (no internet, the update server is busy, the update is not signed by a trusted key, or "the place where updates are published could not be found (it does not exist or is not public), so no update has been published for this version yet"). A network error or an unreadable answer shows a plain message too, never silence.
- **Why it seemed to do nothing before:** the check ran but its answer (the error "release repo not found or private, HTTP 404") was only written to a status file and thrown away by the menu's "Check for updates" action, and the page had no button. Today the real cause is on the publishing side: the release repository is private, so the public check cannot see it. What is needed to make updates work, and what Eduardo has to approve, is in `docs/WATCHER-RELEASES.md` section 7b.

## What's new in 0.3.7

- **Connects over the normal internet when Tor cannot reach the peers.** If every onion dial of a round fails, the Watcher now tries each peer's own internet address (tcp first), with the same waiting between tries. The page tells you when this happens ("Connected over the normal internet, so the other computers can see your IP address."), and `/api/status` has a `transport` field (`onion` or `direct internet`). Still read-only: it publishes and relays nothing. Turn it off with `MEME_WATCHER_CLEARNET=0` or `"clearnet": false` in `~/.meme-watcher/config.json`. Details: `docs/FOLLOWER.md` section 6b.

## What's new in 0.2.0

- **Now understands the new network rules 8 and 9.** From block 49,159 (2 December 2026) the chain runs rule 8, and from 3 December 2026 (slot 56,160, day 20,790) rule 9. Version 0.1.0 reported "rule 8 is newer than this build" and could not check the rule field of those blocks; 0.2.0 knows rules 8 and 9 and checks them. What this means exactly: for rule-8 and rule-9 blocks it does the same checks as for rules 6 and 7 (block format and parent link, proposer signature, random-number reveal, votes, finality and fork choice, and that the block's rule matches the rule schedule). It does **not** recompute the chain state fingerprint for rules 6 to 9, so those blocks are still counted as "partially verified" and the status can still read "needs update" until the state rules are modelled. A block that claims rule 10 or later is still reported as newer than this build.
- **Remembers its settings.** The SOCKS address, the peers file and the update-check hours are stored in `~/.meme-watcher/config.json` the first time they are given, and read on every start. Restarting the menu-bar app without `MEME_WATCHER_ARGS` no longer ends in "no follower configured". `MEME_WATCHER_ARGS` still overrides the file.

## What it checks today

Measured on the archived chain (details in `VERIFIER.md`). Overall, 84.4% of the checklist is reproduced on real data, and 92.2% counting what is read from the program but never seen on chain.

- **Blocks are well formed and linked.** Every archived block (39,347, side branches included) has its header, contents and results recomputed, and each block points at the right parent.
- **Every block was signed by its proposer**, and the proposer's random-number reveal is valid (39,346 of 39,346). The two proposers whose keys are not in the plain key list (125 blocks, from heights 18 and 3158) have their keys in the roster files, and those 125 verify too.
- **Every vote is genuine** (76,275 of 76,275), including the 73 cast on side branches or older heads, using the voter lists the chain itself would draw.
- **The right proposer was chosen.** All 39,199 blocks of the last 16 days were made by the drawn proposer or the first backup.
- **Finality.** The record of what is justified and final is replayed from the start and matches (396 of 396 stored versions).
- **Account balances and everything else in the chain state**, from height 37,415 up to 39,199: the state fingerprint of each block matches the one in its header, 1,785 of 1,785. For heights up to 38,240 this is recomputed here from the real changes; for the rest it is checked against the recorded output of a second, independent program (the Rust executor), which is not re-run here.
- **The daily token-weight (TDH) results**, recomputed from Ethereum, match what the validators signed (16 of 16 days), and so do the signed attestations (414 of 414).
- **Plain transfers** (496 of 496): format, signature and fee.

## What it cannot check

- **State below height 37,415.** There is no stored state before that point. Those blocks are trusted because the signed chain links to them, not because their state was recomputed.
- **The very first state (genesis root).** Not reproduced, so the chain start is taken as given.
- **Anything other than plain transfers.** No other kind of operation has ever appeared on chain, so the rules for them are read from the program but untested. A block that contained one would be refused, not guessed.
- **Fault and penalty items.** None has appeared; their layout is read, not seen.
- **Behaviour that only shows at run time**: race outcomes in close forks, exact timing of backup proposers, network limits and bans, fee rises under heavy load. The archive does not contain a case.
- **The real signed update list.** None is archived, so update checking is untested against a real one.
- **Backup timing.** How long a backup waits before stepping in is a node-side matter and is not on chain.
- Some of the 1,785 state checks rest on three rules found by trial against their own blocks; they are exact on the archive but are the least proven part.

## What needs your own Ethereum access

Checking the daily token weights means reading Ethereum. The public data for the days in the archive is already bundled, so those checks run offline. For any newer day, Meme Watcher needs an Ethereum RPC endpoint that you provide and that serves old logs and proofs (an archive-capable one). It uses it read-only. Without it, newer days stay marked "not checked" rather than being trusted. One thing is not independent even with an endpoint: Meme Watcher checks Ethereum data against the roots the validators signed, rather than proving it from Ethereum alone (receipts, light-client data and bloom proofs are not archived; this does not change any weight, see `ETH-INGEST.md` 16). Also, the validator software this follows stops reading Ethereum on 15 January 2027, so plan for an update by then.

## What it never does

It does not sign, hold keys, join the validator set, send transactions, or change anything on chain or in a validator's data folder. Use a separate, empty data folder for it.

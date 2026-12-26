# FOLLOWER: a read-only, non-voting peer for the 6529 chain

Status: **live client written, never run against a real network.** Eduardo approved a read-only, non-voting
follower over Tor (decision card, 2026-11-28). It is `meme-node follow`, behind the cargo feature `live` (off by
default, so a plain `cargo build` and `cargo test` stay socket-free). Its only test so far is the loopback test
`tests/follow_loopback.rs` (mock peer and mock SOCKS proxy on 127.0.0.1). Section 6 is the run book. Source of every wire fact below: the spec repository
(`spec/NETWORK*.md`, `SYNC.md`, `TDH-LISTS.md`, `spec/data/network`), static analysis of the 0.27.1
binary and the probe captures. Evidence tags as in the spec: **[verified]** reproduced on captured or
chain data, **[BIN]** read from the binary, **[INF]** inferred, **[UNKNOWN]** not resolved.

## 1. Scope

The follower is its own process with its own data directory, its own Tor client and its own throwaway
libp2p identity. It follows the chain and listens; it holds no validator key and speaks no duty.

In scope (phase 1, passive follower):
- Connect over Tor to the built-in bootstrap peers (7 entries, public release data, each with an onion3
  address on virtual port 6529) and to peers learned from them. Since 0.3.7, and only when every onion dial of a round failed,
  fall back to the bootstrap peers' own tcp addresses over the normal internet (section 6b; Eduardo's decision card, 2026-12-23).
- `chain-status` polling and `chain-blocks` catch-up to learn the head and fetch missing blocks.
- Passive receive of the three chain gossip topics (`chain-block`, `chain-tx`, `chain-tdh-attest`).
- Local verification with the existing `meme-node` code: framing, block root, body root, results root, proposer
  and aggregate BLS signatures where the roster is known.

Out of scope: voting or signing of any kind, proposing, submitting or relaying transactions, running an onion
service, serving blocks or any request to other peers, the legacy TDH "cycle" layer (the seven general topics
and `/sync/*`), `chain-keep`, `chain-home-block`, executing state (a later phase, separate approval), and
anything on the operator's own validator.

Phases: **P0** offline codecs and docs (this change). **P1** live read-only follow (needs approval, section 6).
**P2** optional: `chain-tdh-lists` and state execution to check state roots. **P3** never: any role that signs.

## 2. Rules addendum

These extend the repository rules (CLAUDE.md in the spec repo and HANDOFF section 1), which always apply.

The follower **may**:
1. Dial peers over Tor (onion3 addresses) and accept nothing inbound.
2. Run identify, ping and the gossipsub subscription handshake for the three chain topics.
3. Send `chain-status` and `chain-blocks` requests, at the rates in section 5.
4. Store public chain data (blocks, roots) in its own data directory.
5. Write public chain data, scripts and notes to git.

The follower **must never**:
1. Publish to any gossip topic, relay or forward a message as an Accept verdict it did not verify, or answer any request.
2. Open, accept or write `chain-votes`, `chain-keep` or `chain-home-block`, or send any `/sync/*` request.
3. Hold, load or sign with a BLS key; send a `PeerKeyStatement`; claim to be a validator or a roster member.
4. Listen on clearnet, or dial it except as the section 6b fallback (a bootstrap row's own `/ip4/<ip>/tcp/<port>` and `/tcp/<port>/tls/ws` addresses from the peers file, switch on, after a whole round of onion dials failed). Never QUIC, never an address learned from the wire, never a hostname.
5. Start an onion service. Phase 1 has no inbound at all.
6. Run, attach to or reconfigure `validator`, `validator-app` or `lyrebird`, or use their data folders.
7. Read, list or create anything named `keys`, `signer`, `secrets` or `tor` under the operator's validator
   data folder. (The follower's own `tor/` directory is a different directory and is its own.)
8. Call the operator's local API except the public GET routes of HANDOFF section 1.
9. Write an IP address, onion address or PeerId into a log, note, issue, commit or report.
10. Connect in any way other than the approved one: `meme-node follow`, built with `--features live`, through the
    follower's own Tor, with the follower's own data directory. The live code stays behind that cargo feature.

Enforcement in code: `src/follower/policy.rs` (`check(Action)`: every network action must pass through it,
tests assert nothing that publishes, votes, signs or dials clearnet is allowed; `forbidden_path`; `redact`).
In `src/follower/live/net.rs` the only functions that touch the send side of the swarm (`dial`, `send_status`,
`send_blocks`, `subscribe`) call `policy::check` first; the request-response protocols are registered outbound-only
(the follower answers nothing), no listener is ever opened (`SocksTransport::listen_on` refuses), and the only gossip
verdict the code can report is Ignore. `store::guard_path` refuses any path with a `keys`, `signer` or `secrets`
component or inside a `6529-validator` folder (which covers the validator's `tor` dir), for the data dir, the peers file
and the key list; data dir and peers file must also sit outside any git work tree. `--socks` must be loopback and not
9050 or 9150.

Redaction: IPv4 addresses, onion3 hosts and `12D3KooW...` PeerIds are replaced by `<ip>`, `<onion>`, `<peer>`
(`policy::redact`) before any text leaves the process (the session log redacts every line it writes). The dial list
is a local file given with `--peers` (one `/onion3/<host>:6529` multiaddr per line, optional trailing `/p2p/<id>`; or the `spec/data/bootstrap.txt` row layout, see section 6b),
built by hand from the spec repository's `spec/data/bootstrap.txt`; it is never read from or written to this repository.
The file is re-read before each round over its addresses (a file that cannot be read keeps the last good list), so new
onion addresses can be put in it while the follower runs. onion3 addresses a connected peer announces in its identify
record are also kept in memory (at most 32, never written) and dialed after the file's addresses. The peer-exchange
protocol (`/peers`) stays off. In light mode dialing never stops (backoff 10 s up to 300 s).

## 3. Data directory and Tor

Default `--data-dir` is a new directory (suggested `~/.meme-follower`), never the validator folder:

```
<data-dir>/
  chain/blocks/    verified blocks, `<height:012>-<root8>.bin`, raw gossip-form block messages
  chain/unsigned/  blocks whose body root checks out but whose proposer key is not in the key list (signature unchecked)
  chain/raw/       raw status and chain-blocks response frames (captures, public chain data)
  chain/gossip/    raw gossip payloads (only with --gossip, first 2000)
  p2p/             identity.key only with --keep-identity; otherwise a fresh Ed25519 key per start, never written
  tor/             the follower's own Tor: torrc and its DataDirectory (written by you, see section 6)
  log/             redacted session logs, `<unix_ms> <text>` per line
```

- The libp2p identity is random and not tied to any account. Real home validators also use a fresh PeerId at
  each start (`p2p.identity = "fresh"`) [BIN], so a fresh id is not conspicuous.
- Startup must refuse a `--data-dir` that has a `keys`, `signer` or `secrets` path component
  (`policy::forbidden_path`) or that equals or sits inside the validator's folder.
- Tor: the validator embeds `arti-client` 0.48 and bundles `lyrebird` for bridges [BIN]. The follower does not
  embed Tor: it talks SOCKS5 to a separate `tor` process (Homebrew `tor`) that you start with its own torrc, its own
  `DataDirectory` under `<data-dir>/tor` and a non-default `SocksPort` bound to 127.0.0.1, no bridges. It must not run
  the bundled `lyrebird` or use the validator's Tor state. A direct Tor connection to onion3 addresses needs
  no exit node. The onion host is passed to Tor as a domain name; nothing is resolved locally.

## 4. Protocol map

All integers are big-endian. Tags: `{ChainTag}` = `4b67ba7b8c3e6971` (mainnet) and `{topic_tag}` = `25e6b17a`.

### 4.1 Request class to libp2p protocol id [verified ids, BIN class bytes]

| Class (`ChainNet::request` byte, [BIN]) | Protocol id | Framing | Request | Response | Follower |
|---|---|---|---|---|---|
| 0 blocks | `/6529/validator/1/{ChainTag}/chain-blocks` | SyncCodec `u32 len` frame | BlocksRequest, frame cap 4096 | list of blocks, cap 0x100104 | use |
| 1 status | `/6529/validator/1/{ChainTag}/chain-status` | SyncCodec | empty (`00000000`) | Status, 98 bytes | use |
| 2 tdh-lists | `/6529/validator/1/{ChainTag}/chain-tdh-lists` | SyncCodec | 41 bytes | up to 22371 bytes | P2, used since 0.3.33 (read-only) |
| votes stream | `/6529/validator/1/{ChainTag}/chain-votes` | one-way `u16 len` frames | none | none | never |
| keep | `/6529/validator/1/{ChainTag}/chain-keep` | `KeepCodec`, read to EOF | byte list {0,1,2} | byte list {1,2} | never |
| home block | `/6529/validator/1/{ChainTag}/chain-home-block` | `u16 len` | serialized block | accept/reject [UNKNOWN] | never |
| gossip (chain) | `/6529/validator/1/{ChainTag}/chain-gossip/1.2` | gossipsub | n/a | n/a | subscribe |
| gossip (general) | `/meshsub/1.0.0` to `1.3.0` | gossipsub | n/a | n/a | not subscribed |
| sync | `/6529/validator/1/sync/{votes,grants,objects,proofs,history}` | SyncCodec | see 4.8 | see 4.8 | never |
| peers | `/6529/validator/1/peers` | SyncCodec | `53 21 00 01` | 0x5322 list of records | off in P1 |
| other | `/6529/validator/1/kad`, `/ipfs/id/1.0.0`, `/ipfs/id/push/1.0.0`, `/ipfs/ping/1.0.0`, `/libp2p/autonat/1.0.0`, `/libp2p/circuit/relay/0.2.0/stop` | libp2p | | | identify and ping only |

The set of 12 chain and sync protocol ids was compared with the `protocols` list of real peers' identify records:
all 12 match (test `ids::protocol_ids_match_captured_identify`). Class bytes 0 and 1 are from `ChainNet::request`
callers (`blocks_by_range`, `status`); class 2 follows the `ChainProtocol` enum order (0 blocks, 1 status, 2 tdh-lists).

SyncCodec timing [BIN]: 60 s request timeout, 16 concurrent streams per connection, a half-close after the
request is written, an inbound length prefix must arrive within 20 s. Frame caps are in the table above and in
`src/follower/blocks.rs`, `status.rs`, `tdh_lists.rs`, `sync.rs`.

### 4.2 Identify and agent string

- `protocol_version` = `/6529/validator/1/25e6b17a` (the 4-byte TDH-layer topic tag, **not** the 8-byte ChainTag)
  [verified on 19 identify records; mainnet peers all show it, another network shows a different tag].
  `25e6b17a` = first 4 bytes of `K(T("6529.Network.v1") || K("6529-validator-2") || GENESIS)` [verified, recomputed
  in `ids::tdh_network_id`].
- `agent_version` = `6529-validator/<version>`, at most 32 characters [BIN]. Real peers show `6529-validator/0.27.1`
  and `6529-validator/0.1.0-rc.21` [verified]. The follower sends `6529-validator/0.0.1-follower` (30 chars),
  honest and valid by the format rule. Whether a peer rejects an unknown version string is [UNKNOWN].
- A peer on another network is disconnected; a connection that never identifies within 1 minute is closed [BIN].
- Peers with a gossipsub score below -80 are blocked for 3600 s [BIN], so the follower must not misbehave (5.3).
- ChainTag derivation [verified]: `K(T("6529.ChainActivation.v1") || NETWORK_ID || block_root(height 0))[0..8]`
  (`ids::chain_tag`, test `chain_tag_from_anchor`).

### 4.3 chain-status and the Status layout (98 bytes) [verified size and field positions]

Request frame `00000000` (11 of 11 captured requests). Response `00000062` + 98 bytes (102 on the wire):

| off | size | field | evidence |
|---|---|---|---|
| 0 | 2 | version = 1 | [BIN] decode requires `0001` |
| 2 | 8 | A (u32 in the binary struct) | 0 in all 11 captures; meaning [UNKNOWN] |
| 10 | 32 | B root | constant in all captures; probably the finalized-side root [INF] |
| 42 | 8 | C | 0 in all captures; [UNKNOWN] |
| 50 | 32 | D = head root | [verified]: a real peer's vote quotes `(E, D)` of our status |
| 82 | 8 | E = head slot (equal to height on the 1-block-per-slot devnet) | [verified] on devnet, mainnet split slot/height [UNKNOWN] |
| 90 | 8 | F | 0 in all captures; [UNKNOWN] |

Caveat: the 11 captured answers are the probe's own (a listen-only node), not a validator's, so what a validator
puts in A, C, F is not observed. Codec and tests: `src/follower/status.rs`. Poll cadence: a real devnet peer polled
about once per devnet slot; a validator's scheduler constant is [UNKNOWN]. The follower polls at most once per
mainnet slot (30 s) per peer.

### 4.4 chain-blocks: BlocksRequest and BlocksResponse [BIN, no capture exists]

```
request  by range : 01 | u64 start_height | u16 count        count 1..=64          11 bytes
request  by root  : 02 | u32 n | n x 32-byte block root      n 1..=64               5 + 32n bytes
response          : u32 count | count x (u32 len | block)     count <= 64, item <= 16384, total <= 1 MiB
```
Both inside the SyncCodec `u32 len` frame (request cap 4096, response cap 4 + 64*4 + 1 MiB).
`block` is the gossip block form `41 03 00 01 | 41 01 00 01 | signed header | 41 02 | body` [verified on 17 captured
gossip messages and on all 26 dumped mainnet blocks, `blocks::block_message_roundtrip_on_real_blocks`]; its length
is exactly header + `body_len`, and `body_len` counts the 2-byte `41 02` tag.
Server behaviour [BIN]: by-range does a binary search of the canonical index (40-byte entries: u64 height and 32-byte root);
by-root walks parents down to the server's finalized root; a block it cannot serve gives a shorter list [INF].
Requests are served at most 16 at once, 4 per peer [BIN]; the caller side uses class byte 0.
[UNKNOWN]: whether the server answers a range above its head with an empty list or a refusal, and whether
`total <= 1 MiB` counts the length prefixes. The follower treats both as valid short answers.

### 4.5 Gossip: topics, message id, validation

Chain instance (protocol `chain-gossip/1.2`, anonymous validation mode, `validate_messages` on, whitelist subscription filter) [BIN]:

| Topic (full name) | Payload cap | max_transmit | Payload |
|---|---|---|---|
| `/6529/validator/1/4b67ba7b8c3e6971/chain-block` | 16384 | 16436 | one Block as in 4.4 [verified] |
| `/6529/validator/1/4b67ba7b8c3e6971/chain-tx` | 16644 | 16693 | `u32 count (1..=64) | count x (u32 len | tx)`, each tx <= 16384 [verified, 1 capture] |
| `/6529/validator/1/4b67ba7b8c3e6971/chain-tdh-attest` | 512 | 568 | 211 or 495 bytes, byte 0 = 1, byte 0xd2 = hasItem [BIN] |

- Topic names [verified]: mainnet and two devnets show exactly these three suffixes on `peer_subscribed` events. The seven general topics
  `/6529/validator/1/25e6b17a/{votes,grants,certs,reports,evidence,proofs,releases}` belong to the legacy TDH layer; the
  follower does not subscribe to them.
- Message id [BIN]: `keccak256(topic_string || data)[0..20]` (`behaviour::message_id` 0x101cc41c0, installed as the `message_id_fn` of both
  gossipsub instances). **Not confirmed on data**: the probe's own ids are not usable and no captured IHAVE/IWANT exists, so it stays
  [BIN], not [verified]. Needed for IHAVE, IWANT and IDONTWANT. Code: `ids::message_id`.
- Mesh and scoring facts that matter to a quiet subscriber [BIN]: chain instance mesh `(D_lo, D, D_hi, out_min)` is `(2, 3, 4, 1)` or derived
  from a budget, between 4 and 12 for `D_hi`; thresholds gossip -10, publish -50, graylist -80 (the node blocks the peer at -80); invalid
  message penalty weight -10 on 0.999 decay; per-peer admission rates 2, 1, 1, 7 messages per second for the four limited kinds.
- Follower verdict policy (this repository's choice, [INF] that it is safe): validate locally, report **Ignore** for every message so nothing is forwarded.
  Ignore costs no score in gossipsub; Accept would forward and make the follower answer for what it forwards.
  A non-forwarding peer may be pruned from a mesh over time; the follower then relies on `chain-blocks` catch-up.
- Bootstrap racks subscribe to all three chain topics [verified on `peer_subscribed`].

### 4.6 chain-votes [BIN structure, verified on one capture]

It is not request/response. A validator pushes votes on a one-way stream: `u16 outer_len | u16 inner_len | CommitteeAggregate | optional zero padding`
(writer refuses 0x10000 bytes or more; the captured message is unpadded). `CommitteeAggregate` = the 152-byte vote core of a block-body section 3
item | participation | 96-byte BLS signature. Captured 259-byte message: slot 11, target epoch 1 = slot / 8, participation bytes `0000 00000001 01`,
read as version 0, n = 1, one bitmap byte [INF]. Block items use version 1 (`u16 1 | u32 n | n x u16`). There is no response [INF].
A non-roster sender is dropped at the content stage (`ChainVotes::speaks`). Whether validators push to non-validator peers is [UNKNOWN].
The follower never opens the stream; codec only for documentation and tests (`src/follower/votes.rs`).

### 4.7 chain-tdh-lists [BIN, entry hashes verified against real roots, wire bodies never captured]

Request, 41 bytes in a `u32` frame (45 on the wire): `u32 day | u8 kind (1..=4) | root[32] | u32 chunk_index`. Kinds: 1 wallet leaves
(entry 69 B, chunk 256), 2 changes (20 B, 256), 3 pairs (40 B, 256), 4 actors (variable, chunk 32). The token list is not served.
Response (cap 22371 = 32 x 672 + 2 + 1 + 27 x 32): `u16 count | entries | u8 proof_len | proof_len x 32-byte siblings`, or the single byte `00` (NotServed).
Entries: wallet `wallet[20] | cid[32] | u64 identity_final | u64 wallet_final | u8 n_wallets`; change `wallet[20]`; pair `a[20] | b[20]`; actor
`wallet[20] | u32 n | u32 k1 | k1 x addr[20] | u32 k2 | k2 x addr[20]`, k1 and k2 <= 16. Server keeps the latest 2 TDH days; at most 4 requests of this kind in flight, 4 per peer.
Codec: `src/follower/tdh_lists.rs`. Since 0.3.33 the follower USES this protocol (read-only, passive, one request at a time, at most one every 5 s, only when the peer lists it in identify): `check_chunk` is the requester's check of the official source (entries hashed under the list's leaf tag, the Merkle walk from index `chunk` with `last = (count - 1) >> log2(size)`, every sibling used, `ROOT(class, count, top)` equal to the root of the on-chain `TdhDailyApply` item; verified against the real day-20788 list). The client is `src/light/tdh_fetch.rs` (docs/EXECUTOR.md update 15w). Only the wallet list (kind 1) is fetched.

#### What the Mac must check for the TDH day lists

1. After installing 0.3.33 and letting the Watcher connect: `curl -s http://127.0.0.1:<port>/api/status | python3 -m json.tool | grep -A12 tdh_tables` (or the page footer). `tdh_tables.wanted` should list the days with a `TdhDailyApply` item in the stored blocks that have no verified list (20788, then 20792 and up); `fetching` the day in progress with `chunks_done` / `chunks_total` (day 20788: 44 chunks, about 4 minutes at one request every 5 s); `have` fills as days finish; `failed` shows `{day, reason}` (for example "the peer does not hold the lists of this day": the peer no longer keeps that day; it is tried again every 15 minutes, and another peer may hold it).
2. Files: `~/.meme-watcher/follower/light/tdh/index.json` (item index and the height scanned up to; `scanned_to` should rise to the tip), and per verified day `~/.meme-watcher/follower/light/tdh/day-<N>/tdh-wallet-leaves-own-<N>.json` and `meta.json`. In `meta.json`: `verified: true`, `wallet_count` (day 20788 must be 11195 and `wallet_root` 0x294b344a...afaa52, the same as the bundled own list), `totals_agree_with_item` (true expected; false is worth reporting but does not decide: the root check does). `parts/` exists only while a day is unfinished.
3. Days to look at: **20788** (the first ledger divergence, block 46,363: after the day appears in `have`, the replay runs again from 37,414; in the log: "a verified TDH day list arrived after the background replay finished; the replay runs again with it"), **20792** (block 57,813: a replay stopped at "The checker is missing the weights table of day 20792" goes on by itself: log line "the executor was waiting for a TDH day table; it is there now, the block is run again", and the failure entry in `exec-failures.json` keeps its place with `resolved_at` set), then one more day every UTC day.
4. If a day stays in `failed` for every peer, nothing is wrong with the Watcher: the verified file simply cannot be had from the network now. The older tables keep working as before (nothing is deleted). Report the `reason` text.
5. Not changed: nothing is published, no other request kind is sent, no key, signer, secrets or tor folder is read or written.

### 4.8 sync/* (legacy layer) and the history format [BIN]

Bodies start `u16 tag | u16 version = 1`. Request/answer pairs: votes 0x5310/0x5311, grants 0x5312/0x5313, objects 0x5314/0x5315,
proofs 0x5316/0x5317, history 0x5318/0x5319, refused 0x531f (`u8 reason` 1 Busy, 2 NotHeld, 3 Invalid).
- votes request: `u32 cycle | u8 present | 32-byte after_key_id`. **Correction**: the captured cycle `0000510a` is 20746, not 21770 as the spec text says [verified]. Answer: `u32 cycle_day | list(votes, <= 0x1000 items, each a 201-byte 0x5301 Vote) | bool more | fixed32 next_after`.
- **history = 0x5318**: `root[32] | u64 history_count | u64 from_leaf | u32 max_leaves` (1..=0x2000, `from_leaf < history_count`), 56 bytes; answer 0x5319:
  `fixed32 history_root | u64 from_leaf | bytes history_entries (<= 0x3fffcf) | bool more`. **proofs = 0x5316**: `u32 from | u32 to` (`to - from < 64`); answer 0x5317 list of
  <= 0x80 TProof items. This resolves the tag swap between NETWORK-SYNC.md and NETWORK-SYNC-ANSWERS.md in favour of the latter [INF, strong]: the history answer
  echoes `root` and `from_leaf`, and `0x2000 leaves x 512 bytes` equals the 4 MiB answer cap. The link from protocol string to tag is [INF] (no selector found).
- The wire encoding of one history entry inside `history_entries` is [UNKNOWN]; its content is the TdhHistoryLog leaf of `HISTORY-ROOT.md` (block number and hash, timestamp, tx index and hash, log index, address, topics, data).
- objects sub-kinds 1..6: three lookups by `n` (1, 3, 4), one by hash (2), a latest item (5), a no-argument query (6); names and payloads [UNKNOWN].
Codec for requests: `src/follower/sync.rs`. Not used by the follower.

## 5. Resolution ledger

Resolved by this pass (all from existing captures and spec text; the tests in `src/follower/` replay the real bytes):

| Gap | Result | Tag |
|---|---|---|
| request class to protocol id map | table 4.1; all 12 ids match real identify records | [verified] ids, [BIN] class bytes |
| identify string | `/6529/validator/1/25e6b17a`, agent `6529-validator/<ver>` <= 32 chars | [verified] |
| Status (98 bytes) | 2+8+32+8+32+8+8 layout, head root at 50, head slot at 82 | [verified] layout; names A, B, C, F [UNKNOWN] |
| BlocksRequest framing and limits | two request kinds, count 1..=64, caps 4096 / 0x100104 / 16384 per block / 1 MiB | [BIN] |
| BlocksResponse framing | `u32 count | (u32 len | block)`, blocks parse and link on real data | [BIN] framing, [verified] block form |
| gossip topic names | three chain topics with ChainTag, seven general with topic tag | [verified] |
| gossip message id | `keccak256(topic || data)[0..20]` | [BIN], not confirmed on data |
| chain-votes | not a request; `u16 | u16 | CommitteeAggregate`; participation form for one voter | [verified] on 1 capture, form of participation [INF] |
| tdh-lists wire format | request and response layouts, caps, entry sizes | [BIN] |
| sync/history wire format | request 56 bytes, answer fields; tag swap settled | [BIN], [INF] for the swap |
| sync/votes captured cycle | 20746, not 21770 | [verified] |

Still [UNKNOWN] (cannot be closed from static analysis plus the existing captures):
1. Any real `chain-blocks` response body (needs one live capture), including the empty and above-head cases.
2. A real validator's Status A, C, F and whether mainnet E is slot or height.
3. The gossip message-id formula on a real IHAVE/IWANT/IDONTWANT (needs a live control message).
4. Whether a non-validator may open `chain-status` and `chain-blocks` toward validators, and what a peer without a `PeerKeyStatement`
   is allowed (the `SyncCodec::admit` path refuses an "unknown peer" [BIN]; the probe was served *by* a real peer, the opposite direction).
   `PeerKeyStatement` operand `a` is [INF] the TDH network id.
5. Whether validators push `chain-votes` to non-validators.
6. `chain-keep` byte semantics, `chain-home-block` answer bytes, `chain-tdh-attest` middle fields.
7. Exact body of `sync/history` entries, objects sub-kinds, grants answer layout.
8. Gossipsub mesh parameters of the bootstrap racks and the app-score constants (rate headroom).
9. Request limiter budgets on a rack as seen from outside: per-peer 64 in flight, 1 MiB/s token bucket, 2 MiB pending per peer [BIN], values from the binary's own constructor.

Rate budget for P1 (conservative against item 9): at most 2 peers connected, 1 `chain-status` per peer per 30 s, 1 `chain-blocks` request in flight per peer
with `count <= 16`, at most 3 consecutive failed requests per peer before dropping the connection (the validator does the same, 3 [BIN]), exponential backoff after that.

## 6. Live run book (approved 2026-11-28, built, not yet run on a real network)

1. Done: cargo feature `live` (libp2p 0.57.1 with a custom SOCKS5 transport, Noise, yamux, identify, ping,
   request-response, gossipsub; tokio 1.54.1), off by default. `cargo test` without the feature is socket-free;
   `cargo test --features live` adds the loopback test.
2. `--stage identify`: dial one onion3 address through the follower's own Tor, log the redacted agent and protocol list, stop.
3. The identify list is compared with `NetworkTags::expected_identify_protocols` (the 12 ids). A different `protocol_version`
   stops the run; missing ids are logged (`missing=[...]`), and a peer without `chain-status` or `chain-blocks` ends the session. Stop and report on any difference.
4. `--stage status`: one `chain-status`; logs head slot and the first 8 bytes of the head root; the raw 102-byte frame goes to `chain/raw/`. Compare with the public explorer or the local read-only API on the Mac.
5. `--stage blocks --count 2`: one `chain-blocks` by-range request near the head; the raw response frame is saved in `chain/raw/` (copy it to `spec/data/network/` by hand: public chain data) so item 1 of section 5 closes. Every block is verified (header, body root, empty-block results root, proposal signature and RANDAO reveal with the key list) before it is stored; a failing block and the rest of its answer are dropped.
6. `--stage follow --gossip`: adds the three chain topics (Ignore for every message, id, length, check and timestamp logged, raw payloads kept) for item 3.
7. `--stage follow` without `--gossip`: the longer follow with the rates above (one status per 30 s, one blocks request in flight, `--count` 16, three consecutive failures drop the peer, exponential backoff, at most `max_dials` dials).

Not checked on received blocks (needs execution, P2): the results root of a block with transactions, the state root, vote and attestation aggregates.
A proposer whose key is not in the `--pubkeys` list gives a block in `chain/unsigned/` instead of `chain/blocks/`.

Mac commands, in order (the follower's Tor on SOCKS port 9250; nothing of the official validator, its Tor or its folders is used):

```sh
brew install tor                       # once; do not start the brew service, run it by hand below
D=$HOME/.meme-follower                 # the follower's own data dir; any path is refused if it holds keys, signer, secrets or 6529-validator
mkdir -p -m 700 "$D/tor/data"
cat > "$D/tor/torrc" <<EOF
DataDirectory $D/tor/data
SocksPort 127.0.0.1:9250
ClientOnly 1
AvoidDiskWrites 1
Log notice file $D/tor/tor.log
EOF
tor -f "$D/tor/torrc" &                # wait for "Bootstrapped 100%" in $D/tor/tor.log
# peers: one /onion3/<host>:6529 per line, from spec/data/bootstrap.txt, saved as $D/peers.txt (never inside a git repo)
cargo build --release --features live
./target/release/meme-node follow --socks 127.0.0.1:9250 --peers "$D/peers.txt" --data-dir "$D" --pubkeys testdata/validator-pubkeys.txt --stage identify
```
then repeat with `--stage status`, `--stage blocks --count 2`, `--stage follow --gossip --max-polls 10`, and last `--stage follow`. Stop with Ctrl-C, then `kill %1` for Tor.

What would help from the Mac without touching the validator (all optional, public routes or static analysis only): none of the open items needs it. They need a live
capture from the follower itself, which is step 5 and 6 above.

What would help from the Mac without touching the validator (all optional, public routes or static analysis only): none of the open items needs it. They need a live
capture from the follower itself, which is step 5 and 6 above.

## 6b. Direct-internet fallback (0.3.7, approved 2026-12-23, never run on a real network)

Why: from 2026-12-05 the seven onion addresses refused every dial straight away (`Connection refused`), so the Watcher sat at "Waiting for
peers". The official client dials onion addresses only when it has Tor and the clearnet addresses otherwise (`dials_release_addr`,
`crates/node-net/src/hosts.rs` in the 6529-validator repository; untrusted data, read only). Eduardo approved letting the Watcher dial the
peers' normal addresses as a fallback.

Peers file: either the older bare `/onion3/<host>:6529` lines, or one row per machine as in `spec/data/bootstrap.txt`: a PeerId, an onion3
address and clearnet multiaddrs, separated by whitespace (the QUIC ones are read and skipped). The row's PeerId is pinned on every dial.
Only `/ip4/<ip>/tcp/<port>` and `/ip4/<ip>/tcp/<port>/tls/ws` are dialed (IPv4 only because the log redaction knows IPv4 only; no hostnames, so
no DNS lookups). Clearnet addresses learned from an identify record are ignored, as before.

Order (`src/follower/live/dialplan.rs`), changed in 0.3.9: one round goes machine by machine. For each machine the onion address first and, when
that dial failed and the switch is on, at once that machine's direct addresses, `tcp/4001` first, then `tcp/443/tls/ws`; then the next machine;
the learned onions last. The first session that connects ends the walk, so a machine whose onion works is never dialed directly. Backoff is
10 s doubling to 300 s, the same wait added after a sleeping computer, but a machine's own addresses (onion, tcp, websocket) are tried back
to back (a refused port answers at once) and the whole machine counts as one failure; the wait comes after its last address. (0.3.7 and 0.3.8
dialed every onion of the round first. With one backoff per dial, 7 onion dials took about 15 minutes, so the fallback had not started 10
minutes in. A peers file with bare onion lines has no direct address at all, so the fallback never had anything to dial; the log now says so.)

Making the peers file (the Watcher ships no peer addresses and the repository holds none): copy the rows of the spec repository's
`spec/data/bootstrap.txt` into `~/.meme-watcher/peers.txt` (or the file named by `--peers` / `MEME_WATCHER_PEERS`), one machine per line,
dropping only blank lines you do not want. A row is whitespace-separated: the PeerId (`12D3KooW...`), the `/onion3/<host>:6529` address and the
machine's multiaddrs (`/ip4/<ip>/tcp/4001`, `/ip4/<ip>/tcp/443/tls/ws`; the `udp/.../quic-v1` ones may stay, they are read and skipped).
`#` starts a comment. The file is re-read before every round, so an edit needs no restart, and the log line `peers file changed: now N peers`
confirms it. Bare `/onion3/...` lines still work but give the fallback nothing to dial. The peers file is re-read before every round. Direct dials go from the Watcher's own process, not through Tor, and use the throwaway
identity, so the peers see the computer's IP address; the page says so (below).

Switch: `MEME_WATCHER_CLEARNET=0` (or `off`, `false`, `no`) turns it off, `1` turns it on; otherwise the `"clearnet": false` key of
`~/.meme-watcher/config.json`; the default is on. `meme-node follow` (the research command) stays Tor only. With the switch off the swarm is
built without the tcp and websocket transports at all, and `policy::check_with(DialClearnet, false)` refuses. Still true with it on: no
listener, nothing published or relayed, only `chain-status` and `chain-blocks` requests, inbound refused.

Logs and status: a session log line reads `dial attempt 9 (machine 3, direct internet (tcp))` and, once connected, `transport that worked:
machine 3, direct internet (tcp)`. Only the machine index (0-6) and the transport kind are written; the existing redaction still replaces any
IP, onion or PeerId inside an error text. `/api/status` has `transport` (`"onion"`, `"direct internet"` or `null` while no peer is connected)
and `transport_note`, which for a direct connection is: "Connected over the normal internet, so the other computers can see your IP address."
The page shows that sentence under the version line while the connection is direct.

Checked: unit tests for parsing, ordering (onion first, tcp before websocket, learned onions never get direct addresses, switch off means no direct
attempt) and the fallback walk with fake dialers, the policy switch, the status words. Not checked: a real dial (no network from the build host).
The `tls/ws` address is dialed with the platform's normal certificate roots; whether the validators present a certificate that passes is unknown,
so it may fail even when reachable, and then only `tcp/4001` can work.

## 7. Code map (`src/follower/`)

| File | Contents |
|---|---|
| `mod.rs` | module overview |
| `check.rs` | `check_block`: network id, body root, empty results root, proposal signature and RANDAO reveal (Verified / NoKey / Bad) |
| `store.rs` | data dir, `guard_path` and `outside_git`, block store, redacted session log (no network code) |
| `live/` | feature `live`: `socks.rs` (SOCKS5 + onion3-only transport), `dialplan.rs` (peers file as machines, dial order, onion-first fallback walk), `codec.rs` (SyncCodec for request-response), `net.rs` (swarm, gated sends), `run.rs` (the `follow` session) |
| `frame.rs` | `u32` SyncCodec frame, list framing, `u16` stream framing |
| `ids.rs` | protocol ids, topics, identify string, agent rule, ChainTag and TDH network id derivations, message id |
| `status.rs` | Status codec and chain-status request/response frames |
| `blocks.rs` | BlocksRequest, BlocksResponse, BlockMessage parse and body-root check |
| `votes.rs` | chain-votes stream parse, CommitteeAggregate |
| `tdh_lists.rs` | tdh-lists request and chunk response |
| `sync.rs` | `/sync/*` request bodies, refused answer |
| `policy.rs` | allow/deny table for network actions, forbidden paths, redaction |

**The ledger replay (0.3.21).** `follower/live/run.rs` drives the light node's executor from its idle loops (`pump_chunk`, `sleep_pumping`, `idle`): the live check's catch-up from blocks on disk first, and when that has nothing to run, one paced step of the background ledger replay (`LightNode::replay_tick`, at most 8 stored blocks, then it waits as long as the step took; the sleep loop looks again every 250 ms while a replay is active). The replay reads blocks only from this computer (`light/recent`, `light/bodies`), never asks the peer for anything, and does not delay following the tip: a step is under about half a second. It starts from the oldest kept snapshot that has stored blocks after it and runs up to the state the live check started from; see docs/EXECUTOR.md update 15k. **Pinned start (0.3.29, update 15s):** when the Identities v1 file is at `~/.meme-watcher/genesis/identities` (and hashes to the schedule's `importFileHash`) and the blocks from 37,415 are stored (`keep_bodies_from_height` now defaults to 37,415; `chain/raw` first, then peers, as for 43,511 before), the replay starts instead from the state after block 37,414 that ships with the program (`testdata/state-full/state-snapshot-37414.snap.gz`, 9,281 public records, plus `data/replay-seed-37414-resume.json.gz`), written to `light/replay-seed/37414/`, with the TDH inputs it needs (weights of days 20785 and 20786, the validator's own wallet lists of days 20787 and 20788) written to `light/replay-inputs/`; a file of the same name in `light/` wins. It runs 37,415 up to the live check's start (rules 1..5, the rule-6 identity import, the rule-7 waves import when `genesis/waves` is there) and marks matched blocks green in date order; a failure is recorded as before and re-anchors on the real kept snapshots. While the stored blocks are still arriving it waits (`exec_replay.state` `waiting_for_blocks`, `seed` `pinned 37414`) and does not start the kept-snapshot replay; without the file it runs from the kept snapshot as before and says so (`exec_replay.plain`: "Nov 30 and Dec 1 need the identity import data (a file inside the official app): put it at ~/.meme-watcher/genesis/identities"). `/api/status` `exec_replay.seed` is `pinned 37414`, `kept snapshot <height>` or `none` (state `not_started`). `/api/status` `exec_replay` and the last sentence of `verification_summary` show where it is ("Recomputing the ledger from block A, now at B of C").

Tests use bytes taken from the spec captures (Status answers, the 259-byte vote, sync request frames, protocol lists, the anchor) and `testdata/blocks-dump.txt`.

## The Watcher's two private or outside inputs for the ledger replay

### The public Ethereum node (`MEME_ETH_RPC`)

From day 20792 on, nobody on the network serves the TDH day lists, so the Watcher derives them itself (`src/light/tdh_derive_live.rs`): the chain's own wallet groups plus public Ethereum data, and it writes a day only after it equals the on-chain item (wallet root, token root, counts, total). The Ethereum side is read from a **public Ethereum JSON-RPC node**: by default `https://rpc.mevblocker.io`, override with the environment variable `MEME_ETH_RPC` (any archive-capable node; `MEME_ETH_RPC` unset or empty means the default).

* What is asked: only `eth_getLogs` (the logs of the four TDH contracts and the Manifold `totalMax` events), `eth_getBlockByNumber` (the day's boundary blocks) and `eth_call` (`getClaimForToken` of the low token ids), all public chain data that every Ethereum node serves to everybody. Nothing else is called.
* What is never sent: no wallet address of yours, no key, no signature, no account, no file of the genesis folder. The request bodies hold contract addresses, block numbers and token ids only.
* When: only while the replay needs a day list that no file holds; after that the logs come from the cache `light/eth/` (the logs of Ethereum are the same for everybody). Without a reachable node the replay waits at that day and says so; nothing else in the Watcher uses it.
* On screen: while a day is being derived, the status line under the replay says in plain words which node is asked and that no wallet or key data is sent (`/api/status` `tdh_tables.plain`, `tdh_tables_line`).

### The handle fixes file (block 66,391 onwards)

Rule 13 opens at block 66,391 with one more import (kind 3): the "Handle fixes v1" file, 52 bytes with one entry, whose keccak256 the schedule names: `9c1ab6f08df09b9337fefe5f5df421f533caac703e9261d2b1059c47bf196d4e`. Like the identities and waves files it is private data (never committed, never printed) and lives in the genesis folder under the name `handleFixes-<keccak256>`:

`~/.meme-watcher/genesis/handleFixes-9c1ab6f08df09b9337fefe5f5df421f533caac703e9261d2b1059c47bf196d4e` (or any path in `MEME_HANDLE_FIXES_FILE`).

Without it the replay stops at 66,391 and says so in plain words ("Block 66,391 needs one small private file ..."); the failure is recorded as "no data" (not a mismatch) and the replay runs the block again after the next restart of the Watcher, once the file is in place.

Mac steps (read only; the official app is never started and its binary is never run, only read):

1. The official binary is inside the installed app: `/Applications/6529 Validator.app/Contents/Resources/validator` (any copy of 0.31.6 or later; 0.31.18 is current). If the app is elsewhere: `find "/Applications/6529 Validator.app" -type f -size +50M`.
2. Run the command of the installed Watcher (nothing to build; the file is found by its magic bytes `41 1e 00 01`, its length from the entries and its keccak256, and written with mode 600; a path inside a git repository, for either the binary or the output, and an existing output file are refused):
   ```
   "/Applications/Meme Watcher.app/Contents/MacOS/meme-watcher" handle-fixes-check \
     --extract-from "/Applications/6529 Validator.app/Contents/Resources/validator"
   ```
   The output goes to `~/.meme-watcher/genesis/handleFixes-9c1ab6f08df09b9337fefe5f5df421f533caac703e9261d2b1059c47bf196d4e` (give `--out <path>` for another place). It prints the offset, the length (52), the hash and the entry count (1), never the entry. From a source build the same command is `target/release/meme-node handle-fixes-check --extract-from <binary>`.
3. Check it any time: `"/Applications/Meme Watcher.app/Contents/MacOS/meme-watcher" handle-fixes-check` (exit 0 when the file at the default place has the schedule's hash and parses). Then restart the Watcher: the replay runs block 66,391 again with the file.

## Fork schedule

The 0.27.1 beacon (Ethereum) schedule stops at epoch 502988 (2027-01-15). Meme Node carries its own updatable fork schedule, a data file (`data/fork-schedule.json`, override `MEME_FORK_SCHEDULE`) with explicit end markers and loud errors past them; see docs/FORK-SCHEDULE.md.

### Gossip: nothing is re-broadcast (Eduardo, 2026-11-28)
The Mac also runs the official validator, so the follower must never emit anything it could duplicate. The gossipsub instance
therefore has no mesh (`mesh_n`, `mesh_n_low`, `mesh_n_high`, `mesh_outbound_min` = 0), emits no IHAVE (`gossip_lazy` = 0,
`gossip_factor` = 0), and reports every message as Ignore, which drops it from the cache so no IWANT can be served. It only
subscribes and receives. Test: `follower::live::net::nofwd_tests`. The loopback test
`gossip_is_logged_and_ignored_and_never_published` (`tests/follow_loopback.rs`) plays the official validator with an ordinary gossipsub
(default mesh, flood publish); it must not reuse `gossip_behaviour`, because with the follower's zero mesh the mock itself has nobody to
publish to and no message ever arrives. It asserts the follower receives and ignores the message and that the mock saw nothing from the follower.

# gateway.6529.io: what it serves, and why Meme Watcher does not use it as a block source

Status: research only, no code. Probed 2026-11-29 with read-only GET requests, generic client name
`meme-watcher/0.x`, no operator data in URLs or headers. No official public docs for the gateway
were found; everything below was observed from the live service and from public repos
(6529seize-frontend sets `NEXT_PUBLIC_CHAIN_GATEWAY_URL=https://gateway.6529.io`).

## Routes observed (all GET, JSON, CORS `*`, served behind CloudFront)

| Route | Result |
|---|---|
| `/health` | `{"ok":true,"checked_ago_s":N}` |
| `/v1/status` | `data`: `api`, `node` (0.28.0), `ruleVersion` (5), `ready`, `lagSlots`, `feed` (height ranges, e.g. `[[1,25609],[25611,43464]]`, note the hole at 25610), `finalized` and `head` (each: `height`, `slot`, `time` ms, `root`, `network` id), `pinnable {from,to}`, `import`, `requests`, `relayed`, `submitted`. `cache-control: no-store`. |
| `/v1/ops` | Op schema list. Only `BALANCE_TRANSFER` (opType 2305, opVersion 1) with body fields; `maxValidityMs` 86400000. |
| `/v1/feed?from=H[&limit=N]` | `from` is required (400 otherwise). Returns `data.blocks[]`, `data.ranges`, `data.through` (finalized height) and `next` (cursor, next height). |
| submit route | `/v1/submit` answers 405 to GET (a write route; never called). |

Every response also carries `read {at, finalizedHeight, headHeight, height, network, root, slot, time}`
and headers `X-Chain-Height`, `X-Chain-Finalized-Height`, `X-Chain-Head-Height`, `ETag`/`Retry-After`
are exposed. `cache-control` is `public, max-age=2` on reads. Errors are
`{"error":{"code","message"},"read":{...}}` (404 `not_found` "no such route", 400 `bad_request`).
No auth was needed; no rate-limit headers were seen (limits unknown; `Retry-After` is exposed, so
expect 429/503 with it). Unknown routes tried and absent: `/v1/block(s)[/H]`, `/v1/head`,
`/v1/chain`, `/v1/rosters`, `/v1/validators`, `/v1/tx`, `/v1/accounts`, `/v1/balances`, openapi.

## What `/v1/feed` returns: state records, not blocks

Each entry is a per-height state-change record set:
`{height, slot, time, root, complete, import, recordsFrom, records[]}`, where a record is
`{family, key, keyFields, name, value, valueFields, writer, byImport}` (for example
`name: "BindingScan"` with decoded `valueFields`). `root` is the state root after the block.
Observations: it is a decoded state-diff feed meant for apps (explorers, the web frontend);
many heights return no entry (blocks with no records are absent), and recent heights near the
finalized head came back empty in testing. Only finalized data is served (`through` = finalized height).

There is no proposer signature, no randao reveal, no vote/committee signatures, no block header
bytes, no transaction bodies and no roster list. Only the state `root` per height is a
verifiable-looking value, and it is a claim by the gateway.

## Consequence for Meme Watcher

The light verifier (`src/light/verifier.rs`) checks signed blocks: proposer signature, randao,
fork choice and body roots. The gateway does not provide any of those inputs, so its data cannot be
fed into the verifier and cannot be verified by it. Feeding it "as another untrusted peer" is not
possible; trusting `records` or `root` would add an unverified source, which breaks the design rule.
For that reason no `--gateway` block source was implemented. Do not guess endpoints for blocks:
none exist as of 2026-11-29.

## What is missing to enable a gateway source

1. A gateway route returning the raw signed block (header, signatures, randao reveal, body) by height
   or range, in the same wire format peers send over Tor. Ask punk6529 / the 6529 team whether one is planned.
2. Documented rate limits and a stability promise for `/v1/*`.

## Design, for when (1) exists

- Off by default: `--gateway URL` / `MEME_WATCHER_GATEWAY`; https only; host allow-list (default
  `gateway.6529.io`) configurable; GET only; no redirects to other hosts; response-size cap; timeouts;
  exponential backoff honoring `Retry-After`; generic `User-Agent: meme-watcher/<version>`.
- The fetched blocks enter the same path as peer blocks (`light::node` -> verifier). A bad block
  marks the gateway as a misbehaving source, never as truth.
- Status API: `source = peers|gateway` plus fetched/accepted/rejected counts.
- Tests with a loopback mock server (redirect refusal, oversize body, 429 backoff, bad block rejected).

## Possible low-risk use today (not implemented)

`/v1/status` could serve as an advisory cross-check of the chain head height and finalized root
("a public gateway reports head N"), shown in the status API as informational only, never used to
accept blocks. It is one unauthenticated GET per interval. Open question for the owner whether that
is worth the extra dependency.

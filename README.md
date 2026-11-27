# meme-node

An independent validator for the 6529 network, built from scratch. It's an alternative to the official 6529 Validator, whose source isn't public.

**Status:** just started; there's no code yet.

## Where the knowledge lives

| Repo | What it holds |
|---|---|
| [`6529-validator-binary`](https://github.com/eduardocruz/6529-validator-binary) | The official validator 0.27.1 binaries we work from. `spec/HANDOFF.md` describes what's already verified about the block format, and `spec/MISSING.md` lists everything still needed to run a validator. `spec/spec6529.py` is the reference implementation of the verified parts, checked by `verify_all.py` (98/98 passing). |
| [`6529-tdh-node`](https://github.com/eduardocruz/6529-tdh-node) | An independent implementation of the TDH calculation, with its own `SPEC.md`. |
| [`6529-client`](https://github.com/eduardocruz/6529-client) | A Rust library and CLI that build and sign chain transfers locally. |

The spec work continues in `6529-validator-binary/spec/`. This repo is where the validator itself gets built.

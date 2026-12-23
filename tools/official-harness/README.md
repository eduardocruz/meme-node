# official-harness

Runs the OFFICIAL 6529 Validator block executor offline as an "answer key" for `meme-node execute`. See
`docs/OFFICIAL-ANSWER-KEY.md` for what it is, how to build and run it, what it has validated and what blocks it.

    git clone --depth 1 https://github.com/6529-Collections/6529-validator tools/official-harness/official
    CARGO_TARGET_DIR=/tmp/official-target cargo build --release --manifest-path tools/official-harness/Cargo.toml

# Contributing

Bug reports and pull requests are welcome. For a new check or a larger change, open an issue first so we can agree on the approach.

## Before you open a pull request

You need Rust 1.89 or newer. These four commands must pass. CI runs them on Linux, macOS and Windows, and also checks that the code compiles with Rust 1.89 and that no dependency has a known advisory (`cargo audit --deny warnings`):

```bash
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
cargo test --no-default-features --locked
```

- A new check or behavior comes with a test that fails without your change.
- The LLM only labels findings. Severity always comes from `catalog.toml`.
- Nothing from the target may reach a report unmasked. If you touch reports or evidence, run the redaction tests.
- `scripts/demo_target.py` is the site of `sentihelx demo` as a server that stays up, for a workflow or an agent that needs one. If you change either, change both: a test compares them.
- `src/types.rs` is the shared contract between modules. Change it only when there's no other way.

## Report format and exit codes

Treat the JSON schema `sentihelx.report/1`, the exit codes and the MCP tool names as a public API. You can add fields. Removing or renaming one means a new schema version.

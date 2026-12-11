## Summary

<!-- Describe what this PR changes and why. Reference any related issue(s). -->

Closes #

## Change Classification

- [ ] Bug fix (non-breaking)
- [ ] New feature / enhancement (non-breaking)
- [ ] **Protocol / JSON-RPC change** *(requires `PROTOCOL.md` update)*
- [ ] Security / DoS / rate-limit hardening
- [ ] Storage / sync / performance improvement
- [ ] Deployment / documentation / CI

## Checklist

- [ ] `cargo fmt --all -- --check` passes with zero diffs.
- [ ] `cargo clippy --all-targets -- -D warnings` passes with zero warnings.
- [ ] `cargo test --locked` passes (unit tests + live devnet integration tests), with new tests covering the change.
- [ ] [`PROTOCOL.md`](PROTOCOL.md) is updated if any JSON-RPC method, parameter, response shape, error code, or subscription notification changed.
- [ ] [`CHANGELOG.md`](CHANGELOG.md) is updated for user-facing, operational, or protocol changes.
- [ ] No panics (`unwrap`/`expect`), unchecked arithmetic, or unbounded allocations on untrusted HTTP/WebSocket/RPC inputs, and no `.cookie` tokens or secrets logged.

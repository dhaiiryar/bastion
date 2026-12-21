## Summary

<!-- Briefly describe what this PR does and why. -->

## Changes

- 

## How tested

<!-- Describe how you verified these changes. -->

## Checklist

- [ ] `cargo fmt --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] Extension checks (if `extension/` changed): `pnpm run typecheck && pnpm run build && pnpm test`
- [ ] Packaging tests (if `packaging/` changed): `./packaging/tests/test-packaging.sh`
- [ ] Docs updated if user-facing behavior changed

## Summary

<!-- What does this PR do and why? -->

Closes #

## Changes

<!-- Bullet the notable changes. -->

## Verification

<!-- How did you test this? -->

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --workspace --all-targets` (clean)
- [ ] `cargo test --workspace`
- [ ] `cargo test -p firmware-analysis-toolkit --test test_kernel_profile_consistency`
- [ ] `python3 scripts/build-runtime-data-bundle.py --check`
- [ ] `mdbook build` and `python3 scripts/check-doc-links.py` (if documentation changed)

## Notes

<!-- Anything reviewers should know: trade-offs, follow-ups, decisions needed. -->

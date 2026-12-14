# Development

```bash
cargo build
cargo test --workspace --locked
cargo test -p fat-toolkit-core
cargo test -p firmware-analysis-toolkit --test test_cli_bootstrap
```

Integration tests live in `tests/integration/` and use temporary directories for filesystem isolation.

Toolchain requirements, the PR checklist, and the acceptance-gate commands are in [Contributing](CONTRIBUTING.md). See [Architecture](architecture.md) for the crate layout and extension points, and the [Code of Conduct](https://github.com/attify/firmware-analysis-toolkit/blob/master/CODE_OF_CONDUCT.md) before submitting a change.

## Documentation

The documentation site is an mdBook built from `docs/`:

```bash
mdbook serve
```

Open <http://localhost:3000>. `docs/SUMMARY.md` defines the navigation; add new pages there. Run `mdbook build` and `python3 scripts/check-doc-links.py` before opening a documentation PR.
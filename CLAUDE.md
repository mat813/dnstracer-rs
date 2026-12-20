# CLAUDE.md

This file gives guidance to Claude Code (claude.ai/code) for work in this repository.

`dnstracer` is one binary crate that traces the DNS delegation chain of a domain. For the system overview, read [ARCHITECTURE.md](ARCHITECTURE.md).

## Commands

```bash
cargo build --release
cargo run -- <domain> [OPTIONS]                     # sends real DNS queries
RUST_LOG=dnstracer=debug cargo run -- <domain>      # tracing output goes to stdout

cargo test
cargo test <test_name>                              # one test
cargo test --no-default-features                    # build without `tracing`
cargo insta review                                  # accept or reject changed snapshots
INSTA_UPDATE=always cargo test                      # accept all, then read the diff

cargo clippy --all-targets -- -Dwarnings
cargo +nightly fmt                                  # rustfmt.toml uses unstable options
cargo +nightly fmt --check --all
```

CI also runs these commands (see `.gitlab-ci.yml`, which pins the tool versions):

```bash
cargo hack --feature-powerset clippy --all-targets --release   # with RUSTFLAGS=-Dwarnings
cargo nextest run --workspace --profile ci --release
cargo sort --check                                             # order in Cargo.toml
cargo sort-derives --check                                     # order in #[derive(...)]
```

## Lints

`Cargo.toml` (`[lints]`) enables `pedantic`, `nursery`, and many restriction lints.

- Denied: `exit`, `panic`, `pub_without_shorthand`, `unused_trait_names` (write `use Trait as _`).
- `unwrap_used`, `expect_used`, and `indexing_slicing` only warn, but CI uses `-Dwarnings`.
- `missing_docs_in_private_items`: each item and field needs a `///` comment.
- `self_named_module_files`: a module with submodules is `foo/mod.rs`.
- `print_stdout`, `print_stderr`: only `main` suppresses them. Other code writes to the injected writer.
- Suppress with `#[expect(..., reason = "...")]`, on the smallest item.

## Conventions

- **Errors:** each of `main.rs`, `args.rs`, and `resolver.rs` has one error enum (`<Name>Error`). It derives `Debug` and `derive_more::Display`, with `#[display("...")]` on each variant, and implements `std::error::Error`.
- Add context with `exn`: `.or_raise(|| XError::Variant { .. })` or `bail!`. `exn` stacks the causes, so a variant does not repeat them.
- **Tracing:** most functions have `#[cfg_attr(feature = "tracing", tracing::instrument(level = "trace", skip(...)))]` and a `tracing::debug!(?arg)` under `#[cfg(feature = "tracing")]`. Keep this pattern. All `tracing` code must be behind the feature.
- **Comments and messages:** use Simplified Technical English. Comments explain why.
- **Commits:** Conventional Commits with an optional scope, for example `fix(resolver): ...`. The body says why.

## Tests

- Tests are inline, in the `mod tests` of `args.rs`, `opt_name.rs`, and `resolver.rs`.
- Parameterized tests use `rstest`. Mocks are `MockNameResolver` and `MockDnsQuerier` (`mockall`).
- `resolver.rs` tests build the resolver with `mock_resolver()` and read the output with `get_output()`.
- Use `.expect("reason")`, not `.unwrap()`.
- `args.rs` snapshots are files in `src/snapshots/`. `resolver.rs` snapshots are inline.
- One inline snapshot (`init_with_no_results_returns_error`) contains `src/resolver.rs:LINE:COL`. It changes when lines move.
- A change of `Args` changes the `Args` snapshots. Review them.

## Changes to options

A new or changed CLI option needs these edits:

1. The field and doc comment in `src/args.rs`. The doc comment is the `--help` text.
2. The option list in `README.md`. `main.rs` includes `README.md` as the crate documentation.
3. The `default_args()` helper in the `resolver.rs` tests, for a new field.

## Do not

- Do not edit `CHANGELOG.md`. `cargo release` (`smart-release`, see `.cargo/config.toml`) generates it from the commit messages.
- Do not run `cargo release` or `cargo publish`. CI publishes from tags.
- Do not change pinned versions by hand without a reason. Renovate maintains `Cargo.toml` (`=x.y.z`) and `.gitlab-ci.yml`. Pin a new dependency to an exact version.
- Do not commit `*.pending-snap` files.
- Do not send real DNS queries in tests.
- Do not hold a `RefCell` borrow across an `.await`.

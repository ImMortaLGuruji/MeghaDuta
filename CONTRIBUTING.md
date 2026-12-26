# Contributing to MeghaDūta

Thank you for your interest in contributing to **MeghaDūta**! MeghaDūta is an educational, standards-oriented email platform built in Rust.

Before authoring code or documentation, please review our core guidelines and principles.

---

## The Dual Mandate

Every line of code and documentation in MeghaDūta must satisfy two foundational requirements:

1. **Standards-Compliant & Functional:** Implementation must be strictly faithful to applicable Internet RFCs (RFC 5321, RFC 5322, RFC 2045-2049, RFC 9051, RFC 1939, RFC 7208, RFC 6376, RFC 7489) and pass automated integration test suites.
2. **Pedagogically Clear & Maintainable:** The codebase serves as an educational reference implementation. Code must be idiomatic, thoroughly documented with rustdoc, defensively bounded against parser exploits, and cleanly structured across the 5-layer dependency architecture inspired by Clean Architecture.

---

## Canonical Reading Order for Contributors

Before contributing, read the core documentation suite in order:

1. [`docs/01_understanding_email.md`](docs/01_understanding_email.md)
2. [`docs/02_history.md`](docs/02_history.md)
3. [`docs/03_architecture.md`](docs/03_architecture.md)
4. [`docs/04_crates.md`](docs/04_crates.md)
5. [`docs/05_implementation.md`](docs/05_implementation.md)
6. [`docs/adr/`](docs/adr/)

Consult [`GLOSSARY.md`](GLOSSARY.md) for normative Ubiquitous Language terms (`Mail`, `Mailbox`, `Metadata`, `Delivery`, `Queue`, `Scheduler`).

---

## Contributor Pre-Code Checklist

Before opening a pull request, ensure that:

- [ ] All library errors derive from `thiserror` and are strongly typed.
- [ ] No `unwrap()` or `expect()` calls exist in library crates (`mail/`, `kernel/`, `protocols/`, `infrastructure/`).
- [ ] Unsafe code is forbidden workspace-wide (`unsafe_code = "forbid"` in `Cargo.toml`).
- [ ] Memory allocations for message bodies use reference-counted buffers (`bytes::Bytes`).
- [ ] Passwords and cryptographic keys are wrapped in `secrecy::SecretString` / `secrecy::SecretBox<T>` (re-exported as `meghaduta_security::Secret<T>`) and zeroed upon drop via `zeroize`.
- [ ] All public structs, enums, traits, functions, and modules include complete rustdoc comments.

---

## Quality Gates

All pull requests must pass the 5 automated CI verification gates:

```bash
# 1. Format check
cargo fmt --all -- --check

# 2. Strict linter audit
cargo clippy --workspace --all-targets -- -D warnings

# 3. Complete test suite
cargo test --workspace

# 4. Documentation correctness
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

# 5. Dependency security & license audit
cargo audit
cargo deny check
```

---

## Pull Request Workflow

1. Fork the repository and create a feature branch (`feature/my-feature` or `fix/issue-description`).
2. Adhere to Conventional Commits format (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`).
3. Ensure your branch builds cleanly against the latest `main`.
4. Open a pull request with a descriptive summary of changes and verification evidence.

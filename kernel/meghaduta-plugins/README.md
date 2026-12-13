# meghaduta-plugins

**Architectural layer:** Platform Kernel
**Workspace path:** `kernel/meghaduta-plugins/`

Compile-time SPI plugin registry for statically compiled Rust extensions.

---

## Responsibility

Compile-time SPI plugin registry for statically compiled Rust extensions.

---

## Non-Responsibilities

This crate explicitly does NOT own responsibilities belonging to other architectural layers (see `docs/04_crates.md`).

**This crate MUST NOT depend on:** `mail/*, protocols/*, infrastructure/*, apps/*`.

---

## Public API

See `src/lib.rs` and `docs/04_crates.md` for the complete public API contract.

---

## Invariants

The following invariants MUST hold at all times:

- Plugins MUST interact exclusively through published Kernel SPIs and Mail Platform traits.
- Plugin execution MUST NOT leak unhandled panics.

---

## Testing

Run this crate's tests:

```sh
cargo test -p meghaduta-plugins
```

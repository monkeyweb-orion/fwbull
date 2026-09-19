## 1. Backend & CLI Definition

- [x] 1.1 Add `list_table` method to `FirewallBackend` trait and implement in `NftablesBackend`.
- [x] 1.2 Define `Commands::Ruleset` (with aliases `rules` and `show`) in `src/cli/mod.rs` supporting `--json`, `--chain`, and `--dry-run`.
- [x] 1.3 Implement `Commands::Ruleset` handling in `src/main.rs`.

## 2. Verification & Testing

- [x] 2.1 Run unit and integration tests (`cargo test`) to ensure everything compiles and passes.
- [x] 2.2 Verify CLI execution with `fwbull ruleset --help` and build release binaries.

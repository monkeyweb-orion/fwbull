## Context

See `proposal.md` for motivation. Currently, `fwbull.toml` at the root serves as a reference default, but operators deploying specific workloads (e.g. database-only, VoIP, VPN, K8s) need tuned configurations reflecting real-world best practices.

## Goals / Non-Goals

**Goals:**
- Provide 8 production-ready `.toml` profile templates in `examples/profiles/`.
- Ensure all profile files are thoroughly commented, explaining trade-offs, port choices, LFD rules, and rate limits.
- Implement an automated test in Rust ensuring every profile in `examples/profiles/` remains valid across all future schema changes.
- Document profile selection in `docs/03-configuration.md` and `README.md`.

**Non-Goals:**
- Replacing the default `fwbull.toml` reference file.
- Writing interactive configuration generators/wizards.

## Decisions

### Decision 1: Directory Structure (`examples/profiles/`)
- Store all profiles in `examples/profiles/` with numbered prefixes (`01-web-hosting-lamp-lemp.toml`, `02-database-cluster-hardened.toml`, etc.) for clean discovery.

### Decision 2: Schema Validation Test
- Add a unit test `test_all_example_profiles_parse_successfully` in `src/config/mod.rs` or `tests/fuzz_and_edge_cases.rs` scanning `examples/profiles/*.toml` dynamically to ensure zero drift between code and documentation.

## Risks / Trade-offs

- **[Risk: Stale Ports or Configuration Drift]** → Mitigation: Automated tests run on every `cargo test` verifying each profile against `FwConfig::from_file`.

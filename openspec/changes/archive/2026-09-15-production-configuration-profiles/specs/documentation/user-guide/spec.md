## ADDED Requirements

### Requirement: Production Configuration Profiles Catalog
The project SHALL provide a dedicated catalog of production-ready configuration profiles in `examples/profiles/` representing standard enterprise deployment scenarios, including Web Hosting/LEMP, Hardened Databases, Kubernetes/Container Nodes, VoIP/Asterisk, VPN Gateways, Bastion Jump Hosts, Game Servers, and Authoritative DNS Servers.

#### Scenario: User evaluates and applies a production profile
- **WHEN** an operator selects an example profile from `examples/profiles/` for their infrastructure role
- **THEN** the TOML file parses cleanly according to the `FwConfig` schema, provides commented tuning explanations for all relevant sections, and enforces security defaults appropriate for that specific workload.

#### Scenario: Automated validation of all profile configurations
- **WHEN** the test suite executes
- **THEN** every `.toml` profile located in `examples/profiles/` is parsed and validated against `FwConfig::from_file` without syntax or semantic errors.

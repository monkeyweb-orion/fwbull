## MODIFIED Requirements

### Requirement: Port Auditing and Docker Test Lab Guide
The project SHALL provide a comprehensive testing and validation guide (`docs/05-auditing-and-testing.md`) explaining the socket/process inspection mechanics of `fwbull audit`, instructions for running the automated Docker Test Lab (`tests/docker-lab/run_tests.sh`), the high-throughput stress suite (`stress_test.sh`), and the extended chaos engineering suite (`chaos_test.sh`).

#### Scenario: User runs port audits and automated lab tests
- **WHEN** an operator or contributor runs `fwbull audit` or executes the Docker test suite
- **THEN** the guide explains how live sockets in `/proc/net` are evaluated against firewall rules and how the Docker lab simulates real-world attack vectors.

#### Scenario: User executes chaos and extreme stress benchmarks
- **WHEN** an operator consults the testing documentation to benchmark resilience under attack
- **THEN** step-by-step instructions for running 1M IP saturation, ReDoS resistance, packet floods, and process crash recovery tests are provided with expected benchmark thresholds.

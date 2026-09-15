## Purpose

Provides comprehensive, structured, and modular documentation for administrators and developers operating the fwbull firewall, covering installation, CLI usage, configuration parameters, daemon security features, and testing workflows.

## Requirements

### Requirement: Installation and System Setup Documentation
The project SHALL provide a dedicated installation guide document (`docs/01-installation.md`) and project `README.md` specifying system prerequisites (Linux kernel with nftables support, Rust 1.75+ toolchain), manual compilation steps, automated installation via `scripts/install.sh`, systemd unit management, and automated uninstallation procedures via `scripts/uninstall.sh`.

#### Scenario: User follows installation guide
- **WHEN** an operator consults the installation documentation or README
- **THEN** clear, step-by-step instructions for installing dependencies, compiling the release binary, deploying configuration files, and managing the `fwbull.service` systemd daemon are available and accurate.

#### Scenario: User follows uninstallation guide
- **WHEN** an operator consults the uninstallation section in documentation or README
- **THEN** clear instructions for running `scripts/uninstall.sh`, along with explanations of the `--purge` and non-interactive flags, are provided.

### Requirement: CLI Commands and Flags Reference
The project SHALL provide a complete CLI reference document (`docs/02-cli-reference.md`) documenting all available subcommands (`start`, `stop`, `restart`, `status`, `list`, `audit`, `dry-run`, `daemon`), quick IP management flags (`-d`, `-a`, `-t`, `-r`, `-s`, `-c`), and the dedicated terminal monitor binary `fwbulltop`, including options, arguments, output examples, and error handling.

#### Scenario: User references CLI commands and quick flags
- **WHEN** an operator runs `fwbull` CLI commands or quick flags
- **THEN** the documentation accurately explains the syntax, expected behavior, underlying nftables set updates, and practical examples for each command.

#### Scenario: User consults interactive terminal dashboard guide
- **WHEN** an operator consults the documentation for `fwbulltop`
- **THEN** complete instructions for navigating the interactive TUI, keybindings (`q`, `r`), and interpreting real-time graphs and metrics are provided.

### Requirement: TOML Configuration Parameterization Reference
The project SHALL provide a comprehensive configuration guide (`docs/03-configuration.md`) documenting all sections and parameters of `fwbull.toml` (`[general]`, `[ports]`, `[network]`, `[lists]`, `[lfd]`, `[portscan]`, `[synflood]`, `[connlimit]`, `[portflood]`), including types, defaults, descriptions, testing mode mechanics, and production configuration examples.

#### Scenario: User configures fwbull.toml
- **WHEN** an operator edits `/etc/fwbull/fwbull.toml`
- **THEN** every configuration field has documented valid values, default behavior, validation rules, and operational trade-offs explained.

### Requirement: LFD and Daemon Security Mechanisms Documentation
The project SHALL provide an in-depth security reference document (`docs/04-lfd-and-security.md`) detailing the internal operation of the Login Failure Daemon (log tailing, regex matching for SSH and services, sliding failure windows, permanent ban escalation), Portscan detection, SYN flood mitigation, and connection limiting.

#### Scenario: User configures and troubleshoots security protections
- **WHEN** an operator configures brute-force or scan detection
- **THEN** the documentation details log formats, sliding window math, ignore list prioritization, and temporary-to-permanent escalation triggers.

### Requirement: Port Auditing and Docker Test Lab Guide
The project SHALL provide a comprehensive testing and validation guide (`docs/05-auditing-and-testing.md`) explaining the socket/process inspection mechanics of `fwbull audit`, instructions for running the automated Docker Test Lab (`tests/docker-lab/run_tests.sh`), the high-throughput stress suite (`stress_test.sh`), and the extended chaos engineering suite (`chaos_test.sh`).

#### Scenario: User runs port audits and automated lab tests
- **WHEN** an operator or contributor runs `fwbull audit` or executes the Docker test suite
- **THEN** the guide explains how live sockets in `/proc/net` are evaluated against firewall rules and how the Docker lab simulates real-world attack vectors.

#### Scenario: User executes chaos and extreme stress benchmarks
- **WHEN** an operator consults the testing documentation to benchmark resilience under attack
- **THEN** step-by-step instructions for running 1M IP saturation, ReDoS resistance, packet floods, and process crash recovery tests are provided with expected benchmark thresholds.

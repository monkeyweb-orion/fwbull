## Purpose

Provides comprehensive, structured, and modular documentation for administrators and developers operating the fwbull firewall, covering installation, CLI usage, configuration parameters, daemon security features, and testing workflows.

## ADDED Requirements

### Requirement: Installation and System Setup Documentation
The project SHALL provide a dedicated installation guide document (`docs/01-installation.md`) specifying system prerequisites (Linux kernel with nftables support, Rust 1.75+ toolchain), manual compilation steps, automated installation via `scripts/install.sh`, systemd unit management, and complete uninstallation procedures.

#### Scenario: User follows installation guide
- **WHEN** an operator consults the installation documentation
- **THEN** clear, step-by-step instructions for installing dependencies, compiling the release binary, deploying configuration files, and managing the `fwbull.service` systemd daemon are available and accurate.

### Requirement: CLI Commands and Flags Reference
The project SHALL provide a complete CLI reference document (`docs/02-cli-reference.md`) documenting all available subcommands (`start`, `stop`, `restart`, `status`, `list`, `audit`, `dry-run`, `daemon`) and quick IP management flags (`-d`, `-a`, `-t`, `-r`, `-s`, `-c`), including options, arguments, output examples, and error handling.

#### Scenario: User references CLI commands and quick flags
- **WHEN** an operator runs `fwbull` CLI commands or quick flags
- **THEN** the documentation accurately explains the syntax, expected behavior, underlying nftables set updates, and practical examples for each command.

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
The project SHALL provide a guide for testing and validation (`docs/05-auditing-and-testing.md`) explaining the socket/process inspection mechanics of `fwbull audit`, instructions for running the isolated Docker Test Lab (`tests/docker-lab`), and step-by-step reproduction of automated attack validation scenarios.

#### Scenario: User runs port audits and automated lab tests
- **WHEN** an operator or contributor runs `fwbull audit` or executes the Docker test suite
- **THEN** the guide explains how live sockets in `/proc/net` are evaluated against firewall rules and how the Docker lab simulates real-world attack vectors.

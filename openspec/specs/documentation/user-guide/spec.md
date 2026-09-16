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

### Requirement: Operating System & Platform Compatibility Matrix Guide
The project SHALL provide a dedicated, official compatibility reference document (`docs/compatibility.md`) specifying certified Linux distributions, minimum and recommended Linux kernel versions, required netfilter kernel config symbols/modules, supported virtualization hypervisors, cloud provider environments, container runtime considerations, and explicitly unsupported legacy platforms.

#### Scenario: User evaluates distribution and kernel compatibility
- **WHEN** an operator consults `docs/compatibility.md` prior to installing `fwbull`
- **THEN** a clear compatibility matrix listing supported distributions (Debian, Ubuntu, RHEL/Rocky/Alma/Oracle Linux, Fedora, Alpine, Amazon Linux, openSUSE, Arch) and kernel version thresholds (minimum Linux 4.18+, recommended 5.4+/6.x+) is provided.

#### Scenario: User checks cloud and virtualization support
- **WHEN** an operator deploys `fwbull` in virtualized (KVM, Proxmox, VMware) or cloud environments (AWS, GCP, Azure, Hetzner, DigitalOcean)
- **THEN** explicit guidance on networking capabilities (`CAP_NET_ADMIN`, `CAP_NET_RAW`), LXC nesting requirements, and cloud provider considerations is documented.

#### Scenario: User checks unsupported legacy systems
- **WHEN** an operator queries compatibility for legacy or non-standard environments (CentOS 7, Ubuntu <= 16.04, WSL1, rootless unprivileged containers)
- **THEN** the documentation clearly flags these platforms as unsupported and explains the underlying kernel/nftables technical limitations.

### Requirement: Production Configuration Profiles Catalog
The project SHALL provide a dedicated catalog of production-ready configuration profiles in `examples/profiles/` representing standard enterprise deployment scenarios, including Web Hosting/LEMP, Hardened Databases, Kubernetes/Container Nodes, VoIP/Asterisk, VPN Gateways, Bastion Jump Hosts, Game Servers, and Authoritative DNS Servers.

#### Scenario: User evaluates and applies a production profile
- **WHEN** an operator selects an example profile from `examples/profiles/` for their infrastructure role
- **THEN** the TOML file parses cleanly according to the `FwConfig` schema, provides commented tuning explanations for all relevant sections, and enforces security defaults appropriate for that specific workload.

#### Scenario: Automated validation of all profile configurations
- **WHEN** the test suite executes
- **THEN** every `.toml` profile located in `examples/profiles/` is parsed and validated against `FwConfig::from_file` without syntax or semantic errors.


## Why

`fwbull` provides powerful firewall capabilities, atomic nftables rule manipulation, LFD log monitoring, portscan detection, and process socket auditing. However, there is currently no standalone, in-depth documentation covering installation steps, complete CLI subcommands & quick flags, comprehensive TOML configuration parameterization, and operational best practices. 

Providing a structured, modular English documentation suite in `docs/` is essential for system administrators, DevOps engineers, and open-source contributors to adopt, configure, and operate `fwbull` securely and reliably.

## What Changes

- Create a modular English documentation structure under `docs/`:
  - `docs/01-installation.md`: Requirements, Rust toolchain build, automated installation script (`scripts/install.sh`), systemd service management, and uninstallation.
  - `docs/02-cli-reference.md`: Comprehensive CLI reference covering subcommands (`start`, `stop`, `restart`, `status`, `list`, `audit`, `dry-run`, `daemon`) and CSF-style quick management flags (`-d`, `-a`, `-t`, `-r`, `-s`, `-c`).
  - `docs/03-configuration.md`: Full parameterization reference for `fwbull.toml` with type definitions, defaults, descriptions, and sample production configs for all sections (`[general]`, `[ports]`, `[network]`, `[lists]`, `[lfd]`, `[portscan]`, `[synflood]`, `[connlimit]`, `[portflood]`).
  - `docs/04-lfd-and-security.md`: In-depth guide to Login Failure Daemon (log matching, regexes, sliding windows, permanent ban escalation), Portscan detection, SYN flood mitigation, and connection limits.
  - `docs/05-auditing-and-testing.md`: Detailed instructions for socket & port auditing (`fwbull audit`), manual verification, and running the automated Docker Test Lab (`tests/docker-lab`).
- Update `README.md` to link to the new documentation modules in `docs/`.

## Capabilities

### New Capabilities
- `documentation/user-guide`: Specification for comprehensive, modular documentation covering installation, CLI usage, configuration parameters, daemon security features, and audit/testing workflows.

### Modified Capabilities
<!-- None -->

## Impact

- Documentation files created in `docs/` (`docs/01-installation.md` through `docs/05-auditing-and-testing.md`).
- `README.md` updated with links and table of contents.
- Zero breaking changes to codebase or runtime APIs.

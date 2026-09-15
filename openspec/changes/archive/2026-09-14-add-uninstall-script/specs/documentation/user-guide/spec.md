## MODIFIED Requirements

### Requirement: Installation and System Setup Documentation
The project SHALL provide a dedicated installation guide document (`docs/01-installation.md`) and project `README.md` specifying system prerequisites (Linux kernel with nftables support, Rust 1.75+ toolchain), manual compilation steps, automated installation via `scripts/install.sh`, systemd unit management, and automated uninstallation procedures via `scripts/uninstall.sh`.

#### Scenario: User follows installation guide
- **WHEN** an operator consults the installation documentation or README
- **THEN** clear, step-by-step instructions for installing dependencies, compiling the release binary, deploying configuration files, and managing the `fwbull.service` systemd daemon are available and accurate.

#### Scenario: User follows uninstallation guide
- **WHEN** an operator consults the uninstallation section in documentation or README
- **THEN** clear instructions for running `scripts/uninstall.sh`, along with explanations of the `--purge` and non-interactive flags, are provided.

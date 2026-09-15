## Why

Currently, `fwbull` provides an automated installation script (`scripts/install.sh`), but lacks a symmetrical uninstallation script (`scripts/uninstall.sh`). Administrators removing or upgrading `fwbull` must manually stop the systemd service, flush lingering nftables rules, remove binaries, man pages, shell autocompletions, and service units. Providing an automated uninstallation script ensures a clean, safe, and reproducible removal lifecycle while preventing orphaned firewall rules or broken service units.

## What Changes

- Add `scripts/uninstall.sh` to safely orchestrate:
  - Root privilege check (`EUID -ne 0`).
  - Stopping and disabling `fwbull.service` via systemd if installed.
  - Stopping firewall rules / flushing `table inet fwbull` before binary removal.
  - Removing the binary (`/usr/local/sbin/fwbull`), shell autocompletions (bash, zsh, fish), man pages (`fwbull.8`, `fwbull.toml.5`), and systemd unit (`/etc/systemd/system/fwbull.service` followed by `systemctl daemon-reload`).
  - Running `mandb -q` to refresh man database cache if available.
  - Supporting `--purge` flag and interactive confirmation to optionally delete configuration (`/etc/fwbull/`) and runtime data (`/var/lib/fwbull/`), preserving them by default.
  - Supporting `-y` / `--yes` flag for non-interactive execution.
- Update `README.md` to document the uninstallation command alongside installation instructions.
- Update `docs/01-installation.md` to include detailed uninstallation instructions and flag options.

## Capabilities

### Modified Capabilities
- `service/systemd`: Add requirement and scenarios for safe, automated service teardown and system uninstallation via script.
- `documentation/user-guide`: Update installation guide documentation requirements to explicitly cover uninstallation workflows.

## Impact

- Affected files:
  - `scripts/uninstall.sh` (new script)
  - `README.md`
  - `docs/01-installation.md`
- System impact: Automates cleanup of systemd unit, binaries, man pages, completions, and optionally config/data without leaving firewall state.

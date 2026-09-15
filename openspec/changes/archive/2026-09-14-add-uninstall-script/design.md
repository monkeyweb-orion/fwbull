## Context

See `proposal.md` for motivation. `scripts/install.sh` handles copying the binary to `/usr/local/sbin/fwbull`, placing default config in `/etc/fwbull/fwbull.toml`, installing completions into `/usr/share/` and `/usr/local/share/`, placing man pages in `/usr/share/man/`, and registering `/etc/systemd/system/fwbull.service`. The uninstallation script must symmetrically undo these operations in the right order without locking out administrator access or corrupting system state.

## Goals / Non-Goals

**Goals:**
- Provide a POSIX/Bash script `scripts/uninstall.sh` executable by root.
- Safely stop and disable `fwbull.service` and flush nftables rules (`table inet fwbull`) before binary/files removal.
- Delete installed artifacts: binary, shell autocompletions, man pages, systemd service unit.
- Offer safe defaults: preserve `/etc/fwbull` and `/var/lib/fwbull` unless `--purge` or interactive affirmative response is given.
- Provide flag support (`--purge`, `-y`/`--yes`, `-h`/`--help`).
- Update documentation in `README.md` and `docs/01-installation.md`.

**Non-Goals:**
- Package-manager-specific uninstallation hooks (.deb/.rpm postrm scripts are out of scope for this script, though they may invoke similar logic).
- Automatic backup/archival of removed configurations to remote servers.

## Decisions

1. **Execution Order for Firewall and Daemon Teardown**:
   - *Decision*: Stop systemd service (`systemctl disable --now fwbull`) and flush nftables (`fwbull stop` or fallback direct `nft delete table inet fwbull`) before removing `/usr/local/sbin/fwbull`.
   - *Rationale*: If the binary is deleted first, `ExecStop` in the systemd service or system teardown commands might fail or leave dangling nftables DROP rules.
   - *Alternatives*: Relying only on `systemctl stop`. (Flushing nftables explicitly provides a safety net if systemd unit was not loaded or is uninstalled while daemon was standalone).

2. **Configuration and Data Retention Policy**:
   - *Decision*: Follow Linux package management conventions (`remove` preserves configs/data, `purge` deletes configs/data).
   - *Rationale*: Prevents accidental loss of complex firewall rules and custom rate limits when administrators reinstall or upgrade via script.
   - *Alternatives*: Always deleting everything (risks data loss), or never deleting configs (leaves garbage).

3. **Interactive Prompt with Non-Interactive Flag Override**:
   - *Decision*: If `--purge` is not passed on stdin, prompt interactively if a TTY is available, otherwise default to preserving configs. If `-y` or `--yes` is provided without `--purge`, proceed with standard removal without prompting.
   - *Rationale*: Ensures both friendly CLI experience for humans and predictable execution in CI/CD or automation scripts.

## Risks / Trade-offs

- **[Risk: SSH Lockout during removal if nftables table is partially left]** → Mitigation: Explicitly invoke firewall stop / `nft delete table inet fwbull 2>/dev/null || true` during uninstall.
- **[Risk: Stale man page database index]** → Mitigation: Invoke `mandb -q 2>/dev/null || true` after removing man page files.
- **[Risk: Systemd daemon remaining in memory with missing unit file]** → Mitigation: Run `systemctl daemon-reload` and `systemctl reset-failed` immediately after removing the unit file.

## 1. Uninstallation Script Implementation

- [x] 1.1 Create `scripts/uninstall.sh` with root check (`EUID -ne 0`) and CLI argument parsing (`--purge`, `-y`/`--yes`, `-h`/`--help`).
- [x] 1.2 Implement daemon shutdown and nftables table flushing before artifact removal.
- [x] 1.3 Implement removal of systemd service unit (`/etc/systemd/system/fwbull.service`) and `systemctl daemon-reload`.
- [x] 1.4 Implement removal of `/usr/local/sbin/fwbull` binary, completions (bash, zsh, fish), and man pages with `mandb` refresh.
- [x] 1.5 Implement configuration and data purge logic (`/etc/fwbull/`, `/var/lib/fwbull/`) controlled by `--purge` flag and interactive prompt.
- [x] 1.6 Ensure `scripts/uninstall.sh` has executable permissions (`chmod +x`).

## 2. Documentation Updates

- [x] 2.1 Update `README.md` to include uninstallation instructions alongside `install.sh`.
- [x] 2.2 Update `docs/01-installation.md` with complete uninstallation guide and flag options.

## 3. Validation & Verification

- [x] 3.1 Verify syntax of `scripts/uninstall.sh` with `bash -n` and shellcheck if available.
- [x] 3.2 Validate OpenSpec artifacts with `openspec validate add-uninstall-script --strict`.

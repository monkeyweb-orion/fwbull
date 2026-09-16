## 1. IPC & Binary Decoupling

- [x] 1.1 Extend IPC `ControlCommand` and `ControlResponse` in `src/events/ipc.rs` for `Status`, `ListBans`, `AddBan`, `RemoveBan`, and `Reload`
- [x] 1.2 Implement `src/bin/fwbull-api.rs` binary with CLI options (`--config`, `--bind`, `--token`, `--socket`) and IPC client integration
- [x] 1.3 Add `[[bin]] name = "fwbull-api"` to `Cargo.toml` and packaging assets

## 2. Systemd & Service Units

- [x] 2.1 Create `systemd/fwbull-api.service` with non-privileged user and security hardening directives
- [x] 2.2 Update packaging metadata in `Cargo.toml` for Debian (.deb) and RPM (.rpm)

## 3. Docker Lab & Automated Testing

- [x] 3.1 Update `tests/docker-lab/docker-compose.yml` to expose port `8080:8080` and mount binaries
- [x] 3.2 Update `tests/docker-lab/server-config.toml` to enable API with test credentials
- [x] 3.3 Create `tests/docker-lab/test_api.sh` to run automated end-to-end verification of all REST endpoints

## 4. Documentation & Verification

- [x] 4.1 Update `docs/04-admin-api.md` with standalone binary usage, systemd service, and Docker test instructions
- [x] 4.2 Run `openspec validate decouple-fwbull-api-and-docker-lab --strict`

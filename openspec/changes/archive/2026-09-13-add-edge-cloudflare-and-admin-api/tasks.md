## 1. Edge & API Configuration Schemas

- [x] 1.1 Add `CloudflareConfig` and `AdminApiConfig` structs to `src/config/mod.rs` with serde defaults and validation
- [x] 1.2 Update `fwbull.toml` with default `[cloudflare]` and `[api]` sections
- [x] 1.3 Add unit tests in `src/config/mod.rs` for `[cloudflare]` and `[api]` TOML parsing

## 2. Cloudflare API v4 Client & Event Synchronizer

- [x] 2.1 Implement `CloudflareClient` in `src/edge/cloudflare.rs` supporting create/delete IP Access Rules and Bearer token auth
- [x] 2.2 Implement `CloudflareReporter` in `src/edge/reporter.rs` subscribing to `EventBus` for automated edge blocking
- [x] 2.3 Export `src/edge/mod.rs` and update `src/lib.rs`
- [x] 2.4 Add unit tests in `src/edge/cloudflare.rs` for payload generation and API response handling

## 3. Admin Management REST API

- [x] 3.1 Implement lightweight HTTP/1.1 API server and router in `src/api/server.rs`
- [x] 3.2 Implement endpoints: `GET /api/v1/status`, `GET /api/v1/bans`, `POST /api/v1/bans`, `DELETE /api/v1/bans/{ip}`
- [x] 3.3 Implement Bearer token authentication middleware / validator in `src/api/auth.rs`
- [x] 3.4 Export `src/api/mod.rs` and update `src/lib.rs`
- [x] 3.5 Add unit/integration tests for Admin API HTTP endpoints and authentication in `src/api/tests.rs` or `src/api/server.rs`

## 4. Daemon Wiring & Integration

- [x] 4.1 Wire and spawn `CloudflareReporter` and `AdminServer` in `src/main.rs` daemon mode
- [x] 4.2 Expose IpSet handle or shared State in `AdminServer` to allow real-time bans and unbans

## 5. Documentation & Verification

- [x] 5.1 Document `[cloudflare]` and `[api]` in `docs/03-configuration.md` and `man/fwbull.toml.5`
- [x] 5.2 Document REST API endpoint reference in `docs/04-admin-api.md` (or update docs)
- [x] 5.3 Run `cargo test` to ensure 100% test pass rate with zero regressions

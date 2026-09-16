## 1. Configuration & Data Models

- [x] 1.1 Add `ContainerConfig` struct to `src/config/mod.rs` with fields for `enabled`, `docker_support`, `k8s_support`, `custom_interfaces`, and `filter_forward`.
- [x] 1.2 Add `ClusterProfileConfig` struct and preset enums (`docker-swarm`, `k3s`, `k8s-control-plane`, `k8s-worker`) with `nodes` IP list in `src/config/mod.rs`.
- [x] 1.3 Add default configuration and parsing unit tests in `src/config/mod.rs`.

## 2. Firewall Ruleset & Netfilter Generation

- [x] 2.1 Update `RulesetBuilder` in `src/firewall/ruleset.rs` to render container bridge interface sets and wildcard matching in the `forward` chain.
- [x] 2.2 Add ban sets (`deny_ipv4`, `temp_deny_ipv4`, `threat_feed_ipv4`, `port_ban_tcp_v4`) to `forward` chain at priority `-10`.
- [x] 2.3 Implement cluster profile port rendering in `RulesetBuilder` to restrict preset ports strictly to specified cluster node IPs.
- [x] 2.4 Add unit and integration tests for generated nftables ruleset with container and cluster profiles enabled.

## 3. LFD & Container Network Safety

- [x] 3.1 Implement local bridge subnet discovery in `src/lfd/` to safeguard internal container gateway IPs against false-positive bans.
- [x] 3.2 Update log watcher / parsers to support container log locations and proxy headers (`X-Forwarded-For`, `X-Real-IP`).

## 4. Container-Aware Audit & Inspection

- [x] 4.1 Add lightweight Docker socket (`/var/run/docker.sock`) inspector in `src/audit/` to correlate listening sockets (`docker-proxy`) with container metadata.
- [x] 4.2 Update `fwbull audit` CLI output to display container names and images when available.
- [x] 4.3 Add unit tests for container audit inspection and fallback behavior.

## 5. Verification & Documentation

- [x] 5.1 Run test suite (`cargo test`) to ensure zero regressions across ruleset generation, parsing, and CLI commands.
- [x] 5.2 Update example configuration `fwbull.toml` with `[containers]` and `[cluster_profile]` examples.

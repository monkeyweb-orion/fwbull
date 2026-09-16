## Why

Production administrators, DevOps engineers, and security teams managing Linux servers across different industries (hosting, databases, VoIP, Kubernetes, VPN, gaming, bastions) need pre-tuned, battle-tested `fwbull.toml` configuration profiles. Providing ready-to-deploy example profiles eliminates guesswork, reduces security misconfigurations, and accelerates adoption.

## What Changes

- Create a dedicated catalog of production-ready configuration profiles in `examples/profiles/`:
  - `01-web-hosting-lamp-lemp.toml`: Public web servers (Nginx/Apache, PHP, Mail, LFD watching SSH/Dovecot/Postfix, Threat Intel sync, Messenger).
  - `02-database-cluster-hardened.toml`: Private VPC / Zero-Trust database hosts (Postgres, MySQL, Redis, MongoDB with subnet whitelisting, strict DoS limits).
  - `03-kubernetes-docker-container.toml`: Container hosts & K8s nodes (CNI subnet rules, NodePorts, cluster mesh sync).
  - `04-voip-telephony-asterisk.toml`: PBX & VoIP servers (SIP 5060, RTP ranges 10000-20000, GeoIP anti-fraud blocking, Asterisk log tailing).
  - `05-vpn-gateway-wireguard.toml`: High-throughput VPN gateways (WireGuard 51820, OpenVPN 1194, stealth scan protection).
  - `06-bastion-jump-host-hardened.toml`: Ultra-secure bastion hosts (Port knocking for SSH 22, 2-strike permanent bans, strict GeoIP).
  - `07-game-server-ddos-shield.toml`: Dedicated gaming servers (UDP flood rate limits, connection tracking tuning).
  - `08-dns-authoritative-server.toml`: Authoritative DNS servers (Port 53 TCP/UDP rate limiting, DNS amplification mitigation).
- Document all profiles and their operational use cases in `docs/03-configuration.md` and `README.md`.
- Validate syntax and schema parsing of all example profiles in automated Rust unit tests.

## Capabilities

### New Capabilities
<!-- No new capability path needed -->

### Modified Capabilities
- `documentation/user-guide`: Add requirement for official production configuration profiles covering web hosting, databases, containers, VoIP, VPN, bastions, gaming, and DNS servers.

## Impact

- Files added: `examples/profiles/*.toml` (8 production profiles).
- Files modified: `docs/03-configuration.md`, `README.md`, `tests/fuzz_and_edge_cases.rs` (or unit test validating profile parsing).
- No breaking changes or runtime API modifications.

## Context

See `proposal.md` for motivation. Currently, `fwbull` defines a hardcoded `forward` chain with `policy drop;` in `RulesetBuilder` ([src/firewall/ruleset.rs](file:///home/fernando/Projects/fwbull/src/firewall/ruleset.rs#L361-L365)), which interferes with Docker/CNI packet forwarding while leaving container-exposed ports vulnerable to the "Docker bypass". Furthermore, cluster setups (Swarm/K3s/K8s) require specific network ports that should only be open between designated cluster member nodes.

## Goals / Non-Goals

**Goals:**
- Implement container network awareness in `RulesetBuilder` with priority `-10` in the `forward` chain.
- Apply ban sets (`deny_ipv4`, `temp_deny_ipv4`, `threat_feed_ipv4`, `port_ban_tcp_v4`) in `forward` before packet reaching container bridges.
- Permit container bridge interfaces (`docker0`, `br-*`, `cni0`, `flannel.*`, `cali*`, `tun*`, `tailscale*`) and `ct state established,related`.
- Provide `[cluster_profile]` configuration presets (`docker-swarm`, `k3s`, `k8s-control-plane`, `k8s-worker`) scoped to authorized node IPs.
- Add protection in LFD / ignore lists for local container bridge subnets.
- Enrich `fwbull audit` with Docker container metadata when `docker.sock` is available.

**Non-Goals:**
- Managing or altering Docker/CNI internal IPAM or routing tables directly.
- Replacing CNI plugins (e.g. Flannel, Calico, Cilium) network policies within Kubernetes pods.
- Heavyweight external dependencies for Docker interaction (use lightweight socket HTTP queries or procfs ns inspection).

## Decisions

### 1. Netfilter Priority `-10` on `forward` Chain
- **Decision**: Keep the `inet fwbull` `forward` chain at priority `-10` and insert ban set checks followed by container bridge interface allow rules.
- **Rationale**: Priority `-10` is evaluated before standard `iptables-nft` filter hooks (priority `0`). This ensures malicious IPs are dropped before Docker's DNAT or forward rules process them.
- **Alternatives Considered**: Modifying Docker's `DOCKER-USER` chain via `iptables`. Rejected because `fwbull` is a modern native `nftables` engine and managing dual iptables/nftables state introduces race conditions.

### 2. Declarative Interface Matching with Wildcards
- **Decision**: Render interface matching in nftables using wildcard/glob syntax supported by nftables (`iifname { "docker0", "br-*", "cni0", "flannel.*", "cali*", "tun*", "tailscale*" }`).
- **Rationale**: Dynamic container creation spawns transient `veth` and `br-*` interfaces. Wildcard matching covers standard bridge naming conventions out of the box without requiring real-time daemon reloads on every container start.

### 3. Cluster Profile Port Presets
- **Decision**: Model `[cluster_profile]` with static enum-based presets mapping to well-known ports and protocols (including IP protocol 50 ESP for Swarm overlay encryption):
  - `docker-swarm`: 2377/tcp (cluster management), 7946/tcp+udp (node gossip), 4789/udp (VXLAN overlay), protocol ESP (overlay encryption).
  - `k3s`: 6443/tcp (K3s API), 10250/tcp (Kubelet), 2379-2380/tcp (etcd), 8472/udp (Flannel VXLAN).
  - `k8s-control-plane`: 6443/tcp, 2379-2380/tcp, 10250/tcp, 10259/tcp, 10257/tcp.
  - `k8s-worker`: 10250/tcp, 30000-32767/tcp (NodePort services if specified).
- **Rationale**: Cluster administrators get zero-configuration hardened security with simple TOML keys without risking exposed etcd or API ports.

### 4. Docker Socket Audit Inspection
- **Decision**: In `fwbull audit`, detect `/var/run/docker.sock`. If present and readable, query `GET /containers/json` via Unix stream to resolve mapped ports and `docker-proxy` PIDs to container names and image tags.
- **Rationale**: Non-intrusive, fast (<10ms), and provides immediate clarity in audit CLI output. Falls back cleanly to regular proc inspection if Docker is not installed or socket is inaccessible.

## Risks / Trade-offs

- **[Risk]** Container bridges using non-standard custom interface names (e.g. custom bridge `mybridge0`) could have forwarded traffic blocked if policy is strict.
  → **Mitigation**: Provide `custom_interfaces = ["mybridge0"]` in `[containers]` configuration to allow users to declare custom bridge names.
- **[Risk]** Docker daemon restarts might flush or alter iptables/nftables state.
  → **Mitigation**: `fwbull` runs in independent `inet fwbull` table, which is isolated from Docker's `ip filter` table and unaffected by Docker reloads.

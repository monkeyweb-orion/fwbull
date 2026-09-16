## Why

Modern VPS environments heavily run containerized workloads using Docker, Docker Swarm, and Kubernetes (K3s/K8s). Traditional Linux firewalls collide with container runtimes because container port mappings bypass the `INPUT` filter chain via PREROUTING/DNAT to `FORWARD`, while overly restrictive `FORWARD` policies (like `policy drop`) break container egress, pod-to-pod networking, and internal DNS resolution.

`fwbull` needs native container network awareness and cluster profiles to protect containerized workloads without breaking container networking, while providing LFD protection and socket auditing for containerized environments.

## What Changes

- **Forward Chain Filtering & Container Bridge Awareness**:
  - Dynamically configure `inet fwbull` `forward` chain at netfilter priority `-10` to inspect routed container traffic before Docker/CNI chains.
  - Apply ban sets (`deny_ipv4`, `temp_deny_ipv4`, `threat_feed_ipv4`, `port_ban_tcp_v4`) to `forward` traffic, eliminating the "Docker bypass" vulnerability.
  - Allow container bridge interfaces (`docker0`, `br-*`, `cni0`, `flannel.*`, `cali*`, `tun*`, `tailscale*`) and established/related connections for seamless container egress and intra-cluster communication.
- **Cluster Network Presets**:
  - Add `[cluster_profile]` configuration supporting presets (`docker-swarm`, `k3s`, `k8s-control-plane`, `k8s-worker`).
  - Restrict sensitive overlay, gossip, and control plane ports (e.g., 2377, 7946, 4789, 6443, 10250, 2379-2380) strictly to authorized cluster member IP addresses.
- **LFD Container & Proxy Awareness**:
  - Add support for container log path discovery (`/var/lib/docker/containers/*/*.log`) and journald container streams.
  - Support proxy headers (`X-Forwarded-For`, `X-Real-IP`) in regexes and automatically protect internal container gateway/bridge subnets from false-positive bans.
- **Container-Aware Socket Inspection**:
  - Enrich `fwbull audit` / port inspection to map open sockets (e.g. `docker-proxy`) to container names, container IDs, and image tags.

## Capabilities

### New Capabilities
- `containers/networking`: Forward chain rules, container bridge allowlists, and forwarded threat filtering.
- `cluster/presets`: Presets and automated port profiles for Docker Swarm, K3s, and Kubernetes node-to-node trusted communication.

### Modified Capabilities
- `firewall/ruleset`: Incorporate forward chain container filtering, bridge awareness, and cluster preset rules into nftables generation.
- `audit/port-inspection`: Enrich listening port inspections with container metadata (Docker containers, images, ports) when docker daemon is available.

## Impact

- **Configuration**: New configuration blocks `[containers]` and `[cluster_profile]` in `fwbull.toml`.
- **Firewall Ruleset**: Updates to `RulesetBuilder` to render conditional `forward` chain rules, interface sets, and cluster profile rules.
- **Audit CLI**: Updates to `fwbull audit` to inspect Docker sockets or container network namespaces.
- **Dependencies**: No breaking changes to existing standalone host firewall functionality; defaults preserve backwards compatibility.

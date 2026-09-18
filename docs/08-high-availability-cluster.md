# 🛡️ High Availability (HA) & Gateway Cluster Guide

This guide describes how to deploy **fwbull** in high-availability active/passive gateway clusters with zero-downtime failover and real-time state synchronization.

---

## 🏛️ Architecture Overview

```
                  ┌─────────────────────────────────────┐
                  │          Inbound Traffic            │
                  │       (Virtual IP: 192.168.1.100)   │
                  └──────────────────┬──────────────────┘
                                     │
                 ┌───────────────────┴───────────────────┐
                 ▼                                       ▼
    ┌─────────────────────────┐             ┌─────────────────────────┐
    │     Node 1 (MASTER)     │             │     Node 2 (BACKUP)     │
    ├─────────────────────────┤             ├─────────────────────────┤
    │ [VIP Active]            │             │ [VIP Standby]           │
    │                         │             │                         │
    │ ┌─────────────────────┐ │             │ ┌─────────────────────┐ │
    │ │     keepalived      │◄├─ VRRP Heartbeat ─┤     keepalived      │ │
    │ └──────────┬──────────┘ │             │ └──────────┬──────────┘ │
    │            │ notify     │             │            │ notify     │
    │            ▼            │             │            ▼            │
    │ ┌─────────────────────┐ │             │ ┌─────────────────────┐ │
    │ │     conntrackd      │◄├─ Sync Link (FTFW) ─┤ conntrackd     │ │
    │ └──────────┬──────────┘ │ (10.254.0.0/30)│ └──────────┬──────────┘ │
    │            │ Netlink    │             │            │ Netlink    │
    │            ▼            │             │            ▼            │
    │ ┌─────────────────────┐ │             │ ┌─────────────────────┐ │
    │ │   Kernel Conntrack  │ │             │ │   Kernel Conntrack  │ │
    │ │   + nftables rules  │ │             │ │   (Cache committed) │ │
    │ └──────────┬──────────┘ │             │ └──────────┬──────────┘ │
    │            ▲            │             │            ▲            │
    │ ┌──────────┴──────────┐ │             │ ┌──────────┴──────────┐ │
    │ │    fwbull (Rust)    │◄├─ Cluster Mesh ───┤    fwbull (Rust)    │ │
    │ │ (LFD / Bans / P2P)  │ │ (HMAC-SHA256)    │ (LFD / Bans / P2P)  │ │
    │ └─────────────────────┘ │             │ └─────────────────────┘ │
    └─────────────────────────┘             └─────────────────────────┘
```

Three complementary layers work together:

1. **Virtual IP & Failover (`keepalived`)**: Handles VRRP election, ARP announcements, and triggers notify transition hooks.
2. **L4 Stateful Connection Tracking (`conntrackd`)**: Replicates Linux kernel TCP, UDP, and NAT connection states over a dedicated point-to-point interface.
3. **Firewall & Security Synchronization (`fwbull`)**: Compiles and applies atomic `nftables` rulesets, runs LFD log monitoring, and propagates IP bans across peers in real time via an authenticated UDP mesh.

---

## 🚀 Quick Setup

### 1. Configure `fwbull.toml`
On Node 1 and Node 2, use the production profile [`examples/profiles/11-high-availability-gateway-cluster.toml`](../examples/profiles/11-high-availability-gateway-cluster.toml):

```toml
[cluster]
enabled = true
node_id = "fwbull-node-01"            # Use "fwbull-node-02" on Node 2
bind_addr = "10.254.0.1:9876"         # Dedicated sync link IP
peers = ["10.254.0.2:9876"]           # Remote peer sync address
cluster_secret = "YOUR_SHARED_HMAC_SECRET_KEY_32_BYTES_MIN"
sync_temp_bans = true
sync_perm_bans = true
clock_skew_secs = 5
```

### 2. Configure `keepalived`
Place the template from [`examples/ha/keepalived.conf`](../examples/ha/keepalived.conf) in `/etc/keepalived/keepalived.conf`:

```conf
vrrp_script chk_fwbull {
    script "/usr/local/bin/fwbull cluster healthcheck --quiet"
    interval 2
    weight 2
}

vrrp_instance VI_FWBULL_GW {
    state MASTER
    interface eth0
    virtual_router_id 51
    priority 101
    virtual_ipaddress {
        192.168.1.100/24 dev eth0 label eth0:vip
    }
    track_script {
        chk_fwbull
    }
    notify_master "/usr/local/bin/fwbull cluster notify --state master"
    notify_backup "/usr/local/bin/fwbull cluster notify --state backup"
    notify_fault  "/usr/local/bin/fwbull cluster notify --state fault"
}
```

### 3. Configure `conntrackd`
Place the template from [`examples/ha/conntrackd.conf`](../examples/ha/conntrackd.conf) in `/etc/conntrackd/conntrackd.conf` adjusting the local and peer IP addresses on the dedicated sync link.

---

## 💻 Cluster CLI Reference

### `fwbull cluster healthcheck`
Validates that the firewall engine and tables are active. Designed to be called by `keepalived` `vrrp_script`.
- **Exit code 0**: Healthy and ready.
- **Exit code 1**: Unhealthy or tables corrupted.
- Flag `--quiet`: Suppresses stdout, returning only the exit code.

```bash
fwbull cluster healthcheck
# Output: HEALTHCHECK OK: table inet fwbull is active and responding
```

### `fwbull cluster notify --state <master|backup|fault>`
Executes state transition actions when VRRP state changes:
- `master`: Commits the conntrackd cache to the kernel (`conntrackd -c`), checks ruleset status, and enables active mode.
- `backup`: Switches to standby listener mode.
- `fault`: Handles degraded state.

```bash
fwbull cluster notify --state master
```

### `fwbull cluster verify-parity`
Computes and displays SHA256 checksums of the compiled `nftables` ruleset and active configuration file to verify configuration parity between cluster peers.

```bash
fwbull cluster verify-parity
```

---

## 🧪 Simulation & Automated Testing

Run the included automated HA simulation suite:

```bash
# 1. In-memory & local Rust mesh simulation
cargo test --test cluster_mesh_simulation

# 2. HA Failover simulation
bash tests/docker-lab/ha/test_failover.sh

# 3. Chaos & Network Partition simulation
bash tests/docker-lab/ha/chaos_cluster.sh
```

## 1. Configuration & Security Events

- [x] 1.1 Add `[cluster]` configuration (`enabled`, `node_id`, `bind_addr`, `peers`, `cluster_secret`, `sync_temp_bans`, `sync_perm_bans`, `clock_skew_secs`) in `src/config/mod.rs`
- [x] 1.2 Add `[portknocking]` configuration (`enabled`, `services` with `name`, `target_port`, `sequence`, `protocol`, `window_secs`, `open_secs`) in `src/config/mod.rs`
- [x] 1.3 Add `ClusterSync` and `PortKnock` security events in `src/events/mod.rs` and connect to `EventBus`

## 2. Cluster Mesh State Sync Engine

- [ ] 2.1 Implement packet serialization, HMAC-SHA256 signing, and verification in `src/cluster/crypto.rs`
- [ ] 2.2 Implement anti-replay cache and message deduplication in `src/cluster/dedup.rs`
- [ ] 2.3 Implement asynchronous UDP receiver and sender background worker `ClusterMeshWorker` in `src/cluster/mod.rs`
- [ ] 2.4 Wire `EventBus` local ban/unban events to broadcast automatically to cluster peers

## 3. Port Knocking Engine

- [ ] 3.1 Implement `KnockTracker` state machine for sliding-window sequence tracking in `src/auth/portknocking.rs`
- [ ] 3.2 Implement async UDP/TCP knock listener and dynamic firewall authorization in `src/auth/portknocking.rs`

## 4. Daemon Integration & CLI Status

- [ ] 4.1 Launch `ClusterMeshWorker` and `PortKnockingWorker` in daemon mode in `src/main.rs`
- [ ] 4.2 Expose cluster mesh peers and port knocking active services in `display_status` and CLI

## 5. Testing & Verification

- [ ] 5.1 Add unit tests for cluster packet signing, anti-replay, deduplication, and port knocking sequence transitions
- [ ] 5.2 Add Docker Lab multi-container test scenarios verifying ban propagation between server/client nodes and port knocking authentication

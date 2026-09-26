/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use crate::events::bus::EventBus;
use crate::events::SecurityEvent;
use crate::firewall::backend::FirewallBackend;
use crate::firewall::ipset::{IpSetManager, SetKind};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::Duration;
use tracing::{debug, info, warn};

pub struct DynDnsWorker<B: FirewallBackend> {
    hosts: Vec<String>,
    interval: Duration,
    backend: B,
    table_name: String,
    event_bus: EventBus,
    cache: HashMap<String, HashSet<IpAddr>>,
}

impl<B: FirewallBackend + Clone + 'static> DynDnsWorker<B> {
    pub fn new(
        hosts: Vec<String>,
        interval: Duration,
        backend: B,
        table_name: String,
        event_bus: EventBus,
    ) -> Self {
        Self {
            hosts,
            interval,
            backend,
            table_name,
            event_bus,
            cache: HashMap::new(),
        }
    }

    /// Resolve a single hostname to a set of IpAddrs
    pub async fn resolve_host(host: &str) -> Result<HashSet<IpAddr>, std::io::Error> {
        let mut addrs = HashSet::new();
        match tokio::net::lookup_host((host, 0u16)).await {
            Ok(iter) => {
                for sa in iter {
                    addrs.insert(sa.ip());
                }
                Ok(addrs)
            }
            Err(e) => Err(e),
        }
    }

    /// Run one iteration of resolving and syncing all hosts
    pub async fn tick(&mut self) {
        for host in &self.hosts {
            match Self::resolve_host(host).await {
                Ok(new_ips) => {
                    let old_ips = self.cache.entry(host.clone()).or_default();
                    let added: Vec<IpAddr> = new_ips.difference(old_ips).copied().collect();
                    let removed: Vec<IpAddr> = old_ips.difference(&new_ips).copied().collect();

                    if !added.is_empty() || !removed.is_empty() {
                        info!("DynDNS change for '{}': +{:?} -{:?}", host, added, removed);

                        // Add new IPs to allow_ipv4 / allow_ipv6
                        for ip in &added {
                            let ip_str = ip.to_string();
                            let comment = format!("DynDNS auto-whitelist ({})", host);
                            if let Err(e) = IpSetManager::add_ip(
                                &self.backend,
                                &self.table_name,
                                &ip_str,
                                SetKind::Allow,
                                None,
                                Some(&comment),
                                None,
                            )
                            .await
                            {
                                warn!("Failed to add DynDNS IP {} to allow set: {}", ip_str, e);
                            }
                        }

                        // Remove stale IPs from allow sets
                        for ip in &removed {
                            let ip_str = ip.to_string();
                            let _ = IpSetManager::remove_ip(
                                &self.backend,
                                &self.table_name,
                                &ip_str,
                                SetKind::Allow,
                                None,
                            )
                            .await;
                        }

                        let active: Vec<IpAddr> = new_ips.iter().copied().collect();
                        self.event_bus.publish(SecurityEvent::dyndns_updated(
                            host.clone(),
                            added,
                            removed,
                            active,
                        ));

                        *old_ips = new_ips;
                    } else {
                        debug!("DynDNS check for '{}': no changes ({:?})", host, old_ips);
                    }
                }
                Err(e) => {
                    warn!(
                        "DynDNS resolution error for '{}': {}. Preserving cached IPs: {:?}",
                        host,
                        e,
                        self.cache.get(host)
                    );
                }
            }
        }
    }

    /// Start the background polling loop
    pub async fn run(mut self) {
        if self.hosts.is_empty() {
            return;
        }

        info!(
            "Starting DynDNS worker monitoring {} host(s) every {:?}",
            self.hosts.len(),
            self.interval
        );

        // Initial resolution on startup
        self.tick().await;

        let mut timer = tokio::time::interval(self.interval);
        // First tick completes immediately, skip it since we just did one
        timer.tick().await;

        loop {
            timer.tick().await;
            self.tick().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::backend::CommandOutput;
    use async_trait::async_trait;
    use std::sync::Mutex;

    #[derive(Clone)]
    struct MockBackend {
        pub added: std::sync::Arc<Mutex<Vec<(String, String)>>>,
        pub deleted: std::sync::Arc<Mutex<Vec<(String, String)>>>,
    }

    impl MockBackend {
        fn new() -> Self {
            Self {
                added: std::sync::Arc::new(Mutex::new(Vec::new())),
                deleted: std::sync::Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    #[async_trait]
    impl FirewallBackend for MockBackend {
        async fn apply_ruleset(&self, _ruleset: &str) -> anyhow::Result<CommandOutput> {
            Ok(CommandOutput {
                success: true,
                stdout: "".into(),
                stderr: "".into(),
                status_code: Some(0),
            })
        }
        async fn delete_table(&self, _family: &str, _table: &str) -> anyhow::Result<CommandOutput> {
            Ok(CommandOutput {
                success: true,
                stdout: "".into(),
                stderr: "".into(),
                status_code: Some(0),
            })
        }
        async fn table_exists(&self, _family: &str, _table: &str) -> anyhow::Result<bool> {
            Ok(true)
        }
        async fn add_set_element(
            &self,
            _family: &str,
            _table_name: &str,
            set_name: &str,
            element: &str,
            _timeout_secs: Option<u64>,
            _comment: Option<&str>,
        ) -> anyhow::Result<CommandOutput> {
            self.added
                .lock()
                .unwrap()
                .push((set_name.to_string(), element.to_string()));
            Ok(CommandOutput {
                success: true,
                stdout: "".into(),
                stderr: "".into(),
                status_code: Some(0),
            })
        }
        async fn delete_set_element(
            &self,
            _family: &str,
            _table_name: &str,
            set_name: &str,
            element: &str,
        ) -> anyhow::Result<CommandOutput> {
            self.deleted
                .lock()
                .unwrap()
                .push((set_name.to_string(), element.to_string()));
            Ok(CommandOutput {
                success: true,
                stdout: "".into(),
                stderr: "".into(),
                status_code: Some(0),
            })
        }
        async fn list_set(&self, _f: &str, _t: &str, _s: &str) -> anyhow::Result<Vec<String>> {
            Ok(vec![])
        }
    }

    #[tokio::test]
    async fn test_dyndns_resolve_localhost() {
        let ips = DynDnsWorker::<MockBackend>::resolve_host("localhost")
            .await
            .unwrap();
        assert!(!ips.is_empty());
        assert!(
            ips.contains(&"127.0.0.1".parse().unwrap()) || ips.contains(&"::1".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn test_dyndns_worker_tick_and_event() {
        let mock = MockBackend::new();
        let bus = EventBus::new(10);
        let mut sub = bus.subscribe();

        let mut worker = DynDnsWorker::new(
            vec!["localhost".to_string()],
            Duration::from_secs(60),
            mock.clone(),
            "fwbull".to_string(),
            bus,
        );

        worker.tick().await;

        let added = mock.added.lock().unwrap();
        assert!(!added.is_empty());
        drop(added);

        let event = sub.try_recv().unwrap();
        if let SecurityEvent::DynDnsUpdated {
            host, added_ips, ..
        } = event
        {
            assert_eq!(host, "localhost");
            assert!(!added_ips.is_empty());
        } else {
            panic!("Expected DynDnsUpdated event");
        }
    }
}

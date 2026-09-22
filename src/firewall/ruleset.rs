use crate::config::{FwConfig, PortRange};
use crate::firewall::geoip::GeoIpDatabase;
use std::fmt::Write;

/// Compiles a `FwConfig` into an atomic nftables ruleset script
pub struct RulesetBuilder;

impl RulesetBuilder {
    pub fn build(config: &FwConfig) -> String {
        Self::build_with_geoip(config, None)
    }

    pub fn build_geoip_reload_transaction(config: &FwConfig, geoip_db: &GeoIpDatabase) -> String {
        let table_name = &config.network.table_name;
        let mut out = String::with_capacity(2048);

        if !config.geoip.enabled {
            return out;
        }

        let cc_deny_cidrs = geoip_db.get_combined_cidrs(&config.geoip.cc_deny);
        let cc_allow_cidrs = geoip_db.get_combined_cidrs(&config.geoip.cc_allow);

        // IPv4 Sets
        if !config.geoip.cc_deny.is_empty() {
            writeln!(out, "flush set inet {} cc_deny_ipv4", table_name).unwrap();
            let v4: Vec<String> = cc_deny_cidrs
                .iter()
                .filter(|ip| matches!(ip, ipnet::IpNet::V4(_)))
                .map(|ip| ip.to_string())
                .collect();
            if !v4.is_empty() {
                writeln!(out, "add element inet {} cc_deny_ipv4 {{ {} }}", table_name, v4.join(", ")).unwrap();
            }
        }

        if !config.geoip.cc_allow.is_empty() {
            writeln!(out, "flush set inet {} cc_allow_ipv4", table_name).unwrap();
            let v4: Vec<String> = cc_allow_cidrs
                .iter()
                .filter(|ip| matches!(ip, ipnet::IpNet::V4(_)))
                .map(|ip| ip.to_string())
                .collect();
            if !v4.is_empty() {
                writeln!(out, "add element inet {} cc_allow_ipv4 {{ {} }}", table_name, v4.join(", ")).unwrap();
            }
        }

        for (idx, rule) in config.geoip.cc_allow_ports.iter().enumerate() {
            let set_name = format!("cc_port_{}_v4", idx);
            writeln!(out, "flush set inet {} {}", table_name, set_name).unwrap();
            let rule_cidrs = geoip_db.get_combined_cidrs(&rule.countries);
            let v4: Vec<String> = rule_cidrs
                .iter()
                .filter(|ip| matches!(ip, ipnet::IpNet::V4(_)))
                .map(|ip| ip.to_string())
                .collect();
            if !v4.is_empty() {
                writeln!(out, "add element inet {} {} {{ {} }}", table_name, set_name, v4.join(", ")).unwrap();
            }
        }

        // IPv6 Sets
        if config.network.enable_ipv6 {
            if !config.geoip.cc_deny.is_empty() {
                writeln!(out, "flush set inet {} cc_deny_ipv6", table_name).unwrap();
                let v6: Vec<String> = cc_deny_cidrs
                    .iter()
                    .filter(|ip| matches!(ip, ipnet::IpNet::V6(_)))
                    .map(|ip| ip.to_string())
                    .collect();
                if !v6.is_empty() {
                    writeln!(out, "add element inet {} cc_deny_ipv6 {{ {} }}", table_name, v6.join(", ")).unwrap();
                }
            }

            if !config.geoip.cc_allow.is_empty() {
                writeln!(out, "flush set inet {} cc_allow_ipv6", table_name).unwrap();
                let v6: Vec<String> = cc_allow_cidrs
                    .iter()
                    .filter(|ip| matches!(ip, ipnet::IpNet::V6(_)))
                    .map(|ip| ip.to_string())
                    .collect();
                if !v6.is_empty() {
                    writeln!(out, "add element inet {} cc_allow_ipv6 {{ {} }}", table_name, v6.join(", ")).unwrap();
                }
            }

            for (idx, rule) in config.geoip.cc_allow_ports.iter().enumerate() {
                let set_name = format!("cc_port_{}_v6", idx);
                writeln!(out, "flush set inet {} {}", table_name, set_name).unwrap();
                let rule_cidrs = geoip_db.get_combined_cidrs(&rule.countries);
                let v6: Vec<String> = rule_cidrs
                    .iter()
                    .filter(|ip| matches!(ip, ipnet::IpNet::V6(_)))
                    .map(|ip| ip.to_string())
                    .collect();
                if !v6.is_empty() {
                    writeln!(out, "add element inet {} {} {{ {} }}", table_name, set_name, v6.join(", ")).unwrap();
                }
            }
        }

        out
    }

    pub fn build_cloudflare_origin_reload_transaction(
        config: &FwConfig,
        v4_subnets: &[ipnet::Ipv4Net],
        v6_subnets: &[ipnet::Ipv6Net],
    ) -> String {
        let table_name = &config.network.table_name;
        let mut out = String::with_capacity(2048);

        if !config.cloudflare.origin_protection.enabled {
            return out;
        }

        writeln!(out, "flush set inet {} cf_proxies_v4", table_name).unwrap();
        let v4_strs: Vec<String> = v4_subnets.iter().map(|ip| ip.to_string()).collect();
        if !v4_strs.is_empty() {
            writeln!(out, "add element inet {} cf_proxies_v4 {{ {} }}", table_name, v4_strs.join(", ")).unwrap();
        }

        if config.network.enable_ipv6 {
            writeln!(out, "flush set inet {} cf_proxies_v6", table_name).unwrap();
            let v6_strs: Vec<String> = v6_subnets.iter().map(|ip| ip.to_string()).collect();
            if !v6_strs.is_empty() {
                writeln!(out, "add element inet {} cf_proxies_v6 {{ {} }}", table_name, v6_strs.join(", ")).unwrap();
            }
        }

        out
    }

    pub fn build_with_geoip(config: &FwConfig, geoip_db: Option<&GeoIpDatabase>) -> String {
        let table_name = &config.network.table_name;
        let mut out = String::with_capacity(4096);

        let cc_deny_cidrs = if config.geoip.enabled && !config.geoip.cc_deny.is_empty() {
            geoip_db.map(|db| db.get_combined_cidrs(&config.geoip.cc_deny)).unwrap_or_default()
        } else {
            Vec::new()
        };

        let cc_allow_cidrs = if config.geoip.enabled && !config.geoip.cc_allow.is_empty() {
            geoip_db.map(|db| db.get_combined_cidrs(&config.geoip.cc_allow)).unwrap_or_default()
        } else {
            Vec::new()
        };

        // Header and Table definition
        writeln!(out, "#!/usr/sbin/nft -f").unwrap();
        writeln!(out, "# Generated by fwbull - do not edit manually").unwrap();
        writeln!(out, "table inet {} {{", table_name).unwrap();

        // 1. Sets for IPv4 and IPv6
        writeln!(out, "    # IP Sets for fast O(1) matching").unwrap();
        writeln!(out, "    set allow_ipv4 {{").unwrap();
        writeln!(out, "        type ipv4_addr").unwrap();
        writeln!(out, "        flags interval, timeout").unwrap();
        Self::render_set_elements(&mut out, &config.lists.allow_ips, false);
        writeln!(out, "    }}").unwrap();

        writeln!(out, "    set deny_ipv4 {{").unwrap();
        writeln!(out, "        type ipv4_addr").unwrap();
        writeln!(out, "        flags interval").unwrap();
        Self::render_set_elements(&mut out, &config.lists.deny_ips, false);
        writeln!(out, "    }}").unwrap();

        writeln!(out, "    set temp_deny_ipv4 {{").unwrap();
        writeln!(out, "        type ipv4_addr").unwrap();
        writeln!(out, "        flags interval, timeout").unwrap();
        writeln!(out, "    }}").unwrap();

        writeln!(out, "    set port_ban_tcp_v4 {{").unwrap();
        writeln!(out, "        type ipv4_addr . inet_service").unwrap();
        writeln!(out, "        flags timeout").unwrap();
        writeln!(out, "    }}").unwrap();

        writeln!(out, "    set port_ban_udp_v4 {{").unwrap();
        writeln!(out, "        type ipv4_addr . inet_service").unwrap();
        writeln!(out, "        flags timeout").unwrap();
        writeln!(out, "    }}").unwrap();

        writeln!(out, "    set threat_feed_ipv4 {{").unwrap();
        writeln!(out, "        type ipv4_addr").unwrap();
        writeln!(out, "        flags interval").unwrap();
        writeln!(out, "        auto-merge").unwrap();
        writeln!(out, "    }}").unwrap();


        if config.geoip.enabled {
            if !config.geoip.cc_deny.is_empty() {
                writeln!(out, "    set cc_deny_ipv4 {{").unwrap();
                writeln!(out, "        type ipv4_addr").unwrap();
                writeln!(out, "        flags interval").unwrap();
                Self::render_set_elements(&mut out, &cc_deny_cidrs, false);
                writeln!(out, "    }}").unwrap();
            }

            if !config.geoip.cc_allow.is_empty() {
                writeln!(out, "    set cc_allow_ipv4 {{").unwrap();
                writeln!(out, "        type ipv4_addr").unwrap();
                writeln!(out, "        flags interval").unwrap();
                Self::render_set_elements(&mut out, &cc_allow_cidrs, false);
                writeln!(out, "    }}").unwrap();
            }

            for (idx, rule) in config.geoip.cc_allow_ports.iter().enumerate() {
                let rule_cidrs = geoip_db
                    .map(|db| db.get_combined_cidrs(&rule.countries))
                    .unwrap_or_default();
                writeln!(out, "    set cc_port_{}_v4 {{", idx).unwrap();
                writeln!(out, "        type ipv4_addr").unwrap();
                writeln!(out, "        flags interval").unwrap();
                Self::render_set_elements(&mut out, &rule_cidrs, false);
                writeln!(out, "    }}").unwrap();
            }
        }

        if config.cluster_profile.enabled {
            writeln!(out, "    set cluster_nodes_ipv4 {{").unwrap();
            writeln!(out, "        type ipv4_addr").unwrap();
            writeln!(out, "        flags interval").unwrap();
            Self::render_set_elements(&mut out, &config.cluster_profile.nodes, false);
            writeln!(out, "    }}").unwrap();
        }

        if config.cloudflare.origin_protection.enabled {
            writeln!(out, "    # Cloudflare Origin Cloaking Proxies").unwrap();
            writeln!(out, "    set cf_proxies_v4 {{").unwrap();
            writeln!(out, "        type ipv4_addr").unwrap();
            writeln!(out, "        flags interval").unwrap();
            writeln!(out, "        auto-merge").unwrap();
            writeln!(out, "    }}").unwrap();
        }

        if config.network.enable_ipv6 {
            writeln!(out, "    set allow_ipv6 {{").unwrap();
            writeln!(out, "        type ipv6_addr").unwrap();
            writeln!(out, "        flags interval, timeout").unwrap();
            Self::render_set_elements(&mut out, &config.lists.allow_ips, true);
            writeln!(out, "    }}").unwrap();

            writeln!(out, "    set deny_ipv6 {{").unwrap();
            writeln!(out, "        type ipv6_addr").unwrap();
            writeln!(out, "        flags interval").unwrap();
            Self::render_set_elements(&mut out, &config.lists.deny_ips, true);
            writeln!(out, "    }}").unwrap();

            writeln!(out, "    set temp_deny_ipv6 {{").unwrap();
            writeln!(out, "        type ipv6_addr").unwrap();
            writeln!(out, "        flags interval, timeout").unwrap();
            writeln!(out, "    }}").unwrap();

            writeln!(out, "    set port_ban_tcp_v6 {{").unwrap();
            writeln!(out, "        type ipv6_addr . inet_service").unwrap();
            writeln!(out, "        flags timeout").unwrap();
            writeln!(out, "    }}").unwrap();

            writeln!(out, "    set port_ban_udp_v6 {{").unwrap();
            writeln!(out, "        type ipv6_addr . inet_service").unwrap();
            writeln!(out, "        flags timeout").unwrap();
            writeln!(out, "    }}").unwrap();

            writeln!(out, "    set threat_feed_ipv6 {{").unwrap();
            writeln!(out, "        type ipv6_addr").unwrap();
            writeln!(out, "        flags interval").unwrap();
            writeln!(out, "        auto-merge").unwrap();
            writeln!(out, "    }}").unwrap();

            if config.geoip.enabled {
                if !config.geoip.cc_deny.is_empty() {
                    writeln!(out, "    set cc_deny_ipv6 {{").unwrap();
                    writeln!(out, "        type ipv6_addr").unwrap();
                    writeln!(out, "        flags interval").unwrap();
                    Self::render_set_elements(&mut out, &cc_deny_cidrs, true);
                    writeln!(out, "    }}").unwrap();
                }

                if !config.geoip.cc_allow.is_empty() {
                    writeln!(out, "    set cc_allow_ipv6 {{").unwrap();
                    writeln!(out, "        type ipv6_addr").unwrap();
                    writeln!(out, "        flags interval").unwrap();
                    Self::render_set_elements(&mut out, &cc_allow_cidrs, true);
                    writeln!(out, "    }}").unwrap();
                }

                for (idx, rule) in config.geoip.cc_allow_ports.iter().enumerate() {
                    let rule_cidrs = geoip_db
                        .map(|db| db.get_combined_cidrs(&rule.countries))
                        .unwrap_or_default();
                    writeln!(out, "    set cc_port_{}_v6 {{", idx).unwrap();
                    writeln!(out, "        type ipv6_addr").unwrap();
                    writeln!(out, "        flags interval").unwrap();
                    Self::render_set_elements(&mut out, &rule_cidrs, true);
                    writeln!(out, "    }}").unwrap();
                }
            }

            if config.cluster_profile.enabled {
                writeln!(out, "    set cluster_nodes_ipv6 {{").unwrap();
                writeln!(out, "        type ipv6_addr").unwrap();
                writeln!(out, "        flags interval").unwrap();
                Self::render_set_elements(&mut out, &config.cluster_profile.nodes, true);
                writeln!(out, "    }}").unwrap();
            }

            if config.cloudflare.origin_protection.enabled {
                writeln!(out, "    # Cloudflare Origin Cloaking Proxies (IPv6)").unwrap();
                writeln!(out, "    set cf_proxies_v6 {{").unwrap();
                writeln!(out, "        type ipv6_addr").unwrap();
                writeln!(out, "        flags interval").unwrap();
                writeln!(out, "        auto-merge").unwrap();
                writeln!(out, "    }}").unwrap();
            }
        }

        // 2. Input Chain
        writeln!(out, "\n    chain input {{").unwrap();
        writeln!(out, "        type filter hook input priority -10; policy drop;").unwrap();
        writeln!(out, "        # Allow established and related connections").unwrap();
        writeln!(out, "        ct state established,related accept").unwrap();
        writeln!(out, "        # Drop invalid state packets").unwrap();
        writeln!(out, "        ct state invalid drop").unwrap();
        writeln!(out, "        # Allow loopback interface traffic").unwrap();
        writeln!(out, "        iif \"lo\" accept").unwrap();

        // Allow list check (highest priority before denies)
        writeln!(out, "        # Allowlisted IPs").unwrap();
        writeln!(out, "        ip saddr @allow_ipv4 accept").unwrap();
        if config.network.enable_ipv6 {
            writeln!(out, "        ip6 saddr @allow_ipv6 accept").unwrap();
        }

        // Deny list check
        writeln!(out, "        # Permanent and temporary denylists").unwrap();
        writeln!(out, "        ip saddr @deny_ipv4 drop").unwrap();
        if config.messenger.enabled {
            writeln!(out, "        # Messenger service access for temporarily banned IPs").unwrap();
            writeln!(out, "        ip saddr @temp_deny_ipv4 tcp dport {} accept", config.messenger.port).unwrap();
        }
        writeln!(out, "        ip saddr @temp_deny_ipv4 drop").unwrap();
        writeln!(out, "        ip saddr . tcp dport @port_ban_tcp_v4 drop").unwrap();
        writeln!(out, "        ip saddr . udp dport @port_ban_udp_v4 drop").unwrap();
        if config.network.enable_ipv6 {
            writeln!(out, "        ip6 saddr @deny_ipv6 drop").unwrap();
            if config.messenger.enabled {
                writeln!(out, "        # Messenger service access for temporarily banned IPs").unwrap();
                writeln!(out, "        ip6 saddr @temp_deny_ipv6 tcp dport {} accept", config.messenger.port).unwrap();
            }
            writeln!(out, "        ip6 saddr @temp_deny_ipv6 drop").unwrap();
            writeln!(out, "        ip6 saddr . tcp dport @port_ban_tcp_v6 drop").unwrap();
            writeln!(out, "        ip6 saddr . udp dport @port_ban_udp_v6 drop").unwrap();
        }

        // Dynamic Threat Intelligence Feeds
        writeln!(out, "        # Dynamic Threat Intelligence Feeds").unwrap();
        writeln!(out, "        ip saddr @threat_feed_ipv4 drop").unwrap();
        if config.network.enable_ipv6 {
            writeln!(out, "        ip6 saddr @threat_feed_ipv6 drop").unwrap();
        }

        // GeoIP Deny / Allow Filtering
        if config.geoip.enabled {
            if !config.geoip.cc_deny.is_empty() {
                writeln!(out, "        # GeoIP CC Deny").unwrap();
                writeln!(out, "        ip saddr @cc_deny_ipv4 drop").unwrap();
                if config.network.enable_ipv6 {
                    writeln!(out, "        ip6 saddr @cc_deny_ipv6 drop").unwrap();
                }
            }

            if !config.geoip.cc_allow.is_empty() {
                writeln!(out, "        # GeoIP CC Allow (drop if outside allowed countries)").unwrap();
                writeln!(out, "        ip saddr != @cc_allow_ipv4 drop").unwrap();
                if config.network.enable_ipv6 {
                    writeln!(out, "        ip6 saddr != @cc_allow_ipv6 drop").unwrap();
                }
            }

            for (idx, rule) in config.geoip.cc_allow_ports.iter().enumerate() {
                if !rule.ports.is_empty() {
                    let ports_str = Self::format_port_list(&rule.ports);
                    writeln!(out, "        # GeoIP Port Restriction (ports: {})", ports_str).unwrap();
                    writeln!(out, "        tcp dport {} ip saddr != @cc_port_{}_v4 drop", ports_str, idx).unwrap();
                    if config.network.enable_ipv6 {
                        writeln!(out, "        tcp dport {} ip6 saddr != @cc_port_{}_v6 drop", ports_str, idx).unwrap();
                    }
                }
            }
        }

        // Cloudflare Origin Protection (Restrict web ports to Cloudflare proxies)
        if config.cloudflare.origin_protection.enabled && !config.cloudflare.origin_protection.web_ports.is_empty() {
            let web_ports_str = Self::format_u16_ports(&config.cloudflare.origin_protection.web_ports);
            writeln!(out, "        # Cloudflare Origin Protection (Restrict web ports to Cloudflare proxies)").unwrap();
            writeln!(out, "        tcp dport {} ip saddr != @cf_proxies_v4 drop", web_ports_str).unwrap();
            if config.network.enable_ipv6 {
                writeln!(out, "        tcp dport {} ip6 saddr != @cf_proxies_v6 drop", web_ports_str).unwrap();
            }
        }

        // SYN Flood Protection
        if config.synflood.enabled {
            writeln!(out, "        # SYN Flood Protection").unwrap();
            writeln!(
                out,
                "        tcp flags & (fin | syn | rst | ack) == syn limit rate over {} burst {} packets drop",
                config.synflood.rate, config.synflood.burst
            ).unwrap();
        }

        // ICMP Input
        if config.ports.icmp_in {
            writeln!(out, "        # ICMP echo-request (ping) with rate limit").unwrap();
            writeln!(out, "        ip protocol icmp icmp type echo-request limit rate 1/second accept").unwrap();
            if config.network.enable_ipv6 {
                writeln!(out, "        ip6 nexthdr icmpv6 icmpv6 type {{ echo-request, nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert }} accept").unwrap();
            }
        }

        // Connlimit (Concurrent connection limit per IP)
        if config.connlimit.enabled && !config.connlimit.ports.is_empty() {
            let conn_ports = Self::format_port_list(&config.connlimit.ports);
            writeln!(out, "        # Connection Limit per IP").unwrap();
            writeln!(out, "        tcp dport {} ct count over {} drop", conn_ports, config.connlimit.max_connections).unwrap();
        }

        // Portflood (Rate limit for new connections per IP)
        if config.portflood.enabled && !config.portflood.ports.is_empty() {
            let flood_ports = Self::format_port_list(&config.portflood.ports);
            writeln!(out, "        # Port Flood Protection").unwrap();
            writeln!(
                out,
                "        tcp dport {} ct state new meter portflood_v4 {{ ip saddr timeout {}s limit rate over {}/minute }} drop",
                flood_ports, config.portflood.window_secs, config.portflood.max_hits
            ).unwrap();
        }

        // Messenger HTTP service port
        if config.messenger.enabled {
            writeln!(out, "        # Messenger HTTP service port").unwrap();
            writeln!(out, "        tcp dport {} accept", config.messenger.port).unwrap();
        }

        // Cluster Mesh UDP synchronization port
        if config.cluster.enabled {
            if let Ok(addr) = config.cluster.bind_addr.parse::<std::net::SocketAddr>() {
                writeln!(out, "        # Cluster Mesh UDP synchronization port").unwrap();
                writeln!(out, "        udp dport {} accept", addr.port()).unwrap();
            }
        }

        // Port Knocking trigger ports
        if config.portknocking.enabled {
            let mut knock_tcp_ports: Vec<u16> = Vec::new();
            let mut knock_udp_ports: Vec<u16> = Vec::new();
            for svc in &config.portknocking.services {
                let proto = svc.protocol.to_lowercase();
                for &port in &svc.sequence {
                    if (proto == "tcp" || proto == "any") && !knock_tcp_ports.contains(&port) {
                        knock_tcp_ports.push(port);
                    }
                    if (proto == "udp" || proto == "any") && !knock_udp_ports.contains(&port) {
                        knock_udp_ports.push(port);
                    }
                }
            }
            if !knock_tcp_ports.is_empty() {
                let ports_str = if knock_tcp_ports.len() == 1 {
                    knock_tcp_ports[0].to_string()
                } else {
                    format!("{{ {} }}", knock_tcp_ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", "))
                };
                writeln!(out, "        # Port Knocking TCP trigger ports").unwrap();
                writeln!(out, "        tcp dport {} accept", ports_str).unwrap();
            }
            if !knock_udp_ports.is_empty() {
                let ports_str = if knock_udp_ports.len() == 1 {
                    knock_udp_ports[0].to_string()
                } else {
                    format!("{{ {} }}", knock_udp_ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", "))
                };
                writeln!(out, "        # Port Knocking UDP trigger ports").unwrap();
                writeln!(out, "        udp dport {} accept", ports_str).unwrap();
            }
        }

        // Explicitly denied inbound TCP/UDP ports
        if !config.ports.tcp_deny_in.is_empty() {
            let tcp_deny = Self::format_port_list(&config.ports.tcp_deny_in);
            writeln!(out, "        # Explicitly denied inbound TCP ports").unwrap();
            writeln!(out, "        tcp dport {} drop", tcp_deny).unwrap();
        }
        if !config.ports.udp_deny_in.is_empty() {
            let udp_deny = Self::format_port_list(&config.ports.udp_deny_in);
            writeln!(out, "        # Explicitly denied inbound UDP ports").unwrap();
            writeln!(out, "        udp dport {} drop", udp_deny).unwrap();
        }

        // Inbound TCP ports
        if !config.ports.tcp_in.is_empty() {
            let tcp_ports = Self::format_port_list(&config.ports.tcp_in);
            writeln!(out, "        # Inbound TCP ports").unwrap();
            writeln!(out, "        tcp dport {} accept", tcp_ports).unwrap();
        }

        // Inbound UDP ports
        if !config.ports.udp_in.is_empty() {
            let udp_ports = Self::format_port_list(&config.ports.udp_in);
            writeln!(out, "        # Inbound UDP ports").unwrap();
            writeln!(out, "        udp dport {} accept", udp_ports).unwrap();
        }

        // Cluster Profile preset port rules
        if config.cluster_profile.enabled {
            if let Some(preset) = config.cluster_profile.preset {
                let (tcp_ports, udp_ports, allow_esp) = preset.ports();
                if !tcp_ports.is_empty() {
                    let ports_str = Self::format_port_list(&tcp_ports);
                    writeln!(out, "        # Cluster Profile ({:?}) TCP ports", preset).unwrap();
                    writeln!(out, "        tcp dport {} ip saddr @cluster_nodes_ipv4 accept", ports_str).unwrap();
                    if config.network.enable_ipv6 {
                        writeln!(out, "        tcp dport {} ip6 saddr @cluster_nodes_ipv6 accept", ports_str).unwrap();
                    }
                }
                if !udp_ports.is_empty() {
                    let ports_str = Self::format_port_list(&udp_ports);
                    writeln!(out, "        # Cluster Profile ({:?}) UDP ports", preset).unwrap();
                    writeln!(out, "        udp dport {} ip saddr @cluster_nodes_ipv4 accept", ports_str).unwrap();
                    if config.network.enable_ipv6 {
                        writeln!(out, "        udp dport {} ip6 saddr @cluster_nodes_ipv6 accept", ports_str).unwrap();
                    }
                }
                if allow_esp {
                    writeln!(out, "        # Cluster Profile IPsec ESP protocol for overlay encryption").unwrap();
                    writeln!(out, "        ip protocol esp ip saddr @cluster_nodes_ipv4 accept").unwrap();
                    if config.network.enable_ipv6 {
                        writeln!(out, "        ip6 nexthdr esp ip6 saddr @cluster_nodes_ipv6 accept").unwrap();
                    }
                }
            }
        }

        // Portscan logging (log SYN packets to closed ports with rate limiting)
        if config.portscan.enabled {
            writeln!(out, "        # Log TCP SYN scans to closed ports with rate limiting").unwrap();
            writeln!(
                out,
                "        tcp flags syn limit rate {} burst {} packets log prefix \"{}\" level warn",
                config.portscan.log_rate_limit,
                config.portscan.log_burst_limit,
                config.portscan.log_prefix
            ).unwrap();
        }

        // Optional logging of dropped packets with rate limiting
        if config.general.log_dropped_packets {
            writeln!(out, "        # Log dropped packets with rate limiting to prevent Log DoS").unwrap();
            writeln!(
                out,
                "        limit rate {} burst {} packets log prefix \"{}\" level warn",
                config.general.log_rate_limit,
                config.general.log_burst_limit,
                config.general.log_prefix
            ).unwrap();
        }

        writeln!(out, "    }}").unwrap();

        // 3. Output Chain
        writeln!(out, "\n    chain output {{").unwrap();
        if config.ports.filter_outbound {
            writeln!(out, "        type filter hook output priority -10; policy drop;").unwrap();
            writeln!(out, "        # Allow loopback").unwrap();
            writeln!(out, "        oif \"lo\" accept").unwrap();
            writeln!(out, "        # Allow established and related").unwrap();
            writeln!(out, "        ct state established,related accept").unwrap();
            writeln!(out, "        # Drop invalid connection states").unwrap();
            writeln!(out, "        ct state invalid drop").unwrap();

            if config.ports.icmp_out {
                writeln!(out, "        # Allow outbound ICMP (ping)").unwrap();
                writeln!(out, "        ip protocol icmp icmp type echo-request accept").unwrap();
                if config.network.enable_ipv6 {
                    writeln!(out, "        ip6 nexthdr icmpv6 icmpv6 type {{ echo-request, nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }} accept").unwrap();
                }
            }

            if !config.ports.tcp_out.is_empty() {
                let tcp_ports = Self::format_port_list(&config.ports.tcp_out);
                writeln!(out, "        # Outbound allowed TCP ports").unwrap();
                writeln!(out, "        tcp dport {} accept", tcp_ports).unwrap();
            }

            if !config.ports.udp_out.is_empty() {
                let udp_ports = Self::format_port_list(&config.ports.udp_out);
                writeln!(out, "        # Outbound allowed UDP ports").unwrap();
                writeln!(out, "        udp dport {} accept", udp_ports).unwrap();
            }

            if config.general.log_dropped_packets {
                writeln!(out, "        # Log dropped outbound packets with rate limiting").unwrap();
                writeln!(
                    out,
                    "        limit rate {} burst {} packets log prefix \"{}\" level warn",
                    config.general.log_rate_limit,
                    config.general.log_burst_limit,
                    config.general.log_prefix
                ).unwrap();
            }
        } else {
            writeln!(out, "        type filter hook output priority -10; policy accept;").unwrap();
            writeln!(out, "        # Allow loopback").unwrap();
            writeln!(out, "        oif \"lo\" accept").unwrap();
            writeln!(out, "        # Allow established and related").unwrap();
            writeln!(out, "        ct state established,related accept").unwrap();

            if !config.ports.tcp_deny_out.is_empty() {
                let tcp_deny = Self::format_port_list(&config.ports.tcp_deny_out);
                writeln!(out, "        # Explicitly denied outbound TCP ports").unwrap();
                writeln!(out, "        tcp dport {} drop", tcp_deny).unwrap();
            }

            if !config.ports.udp_deny_out.is_empty() {
                let udp_deny = Self::format_port_list(&config.ports.udp_deny_out);
                writeln!(out, "        # Explicitly denied outbound UDP ports").unwrap();
                writeln!(out, "        udp dport {} drop", udp_deny).unwrap();
            }
        }
        writeln!(out, "    }}").unwrap();

        // 4. Forward Chain
        writeln!(out, "\n    chain forward {{").unwrap();
        writeln!(out, "        type filter hook forward priority -10; policy drop;").unwrap();
        writeln!(out, "        # Allow established and related connections").unwrap();
        writeln!(out, "        ct state established,related accept").unwrap();
        writeln!(out, "        # Drop invalid connection states").unwrap();
        writeln!(out, "        ct state invalid drop").unwrap();

        if config.containers.enabled {
            if config.containers.filter_forward {
                writeln!(out, "        # Filter threats and banned IPs on forwarded/container traffic").unwrap();
                writeln!(out, "        ip saddr @allow_ipv4 accept").unwrap();
                writeln!(out, "        ip saddr @deny_ipv4 drop").unwrap();
                writeln!(out, "        ip saddr @temp_deny_ipv4 drop").unwrap();
                writeln!(out, "        ip saddr . tcp dport @port_ban_tcp_v4 drop").unwrap();
                writeln!(out, "        ip saddr . udp dport @port_ban_udp_v4 drop").unwrap();
                writeln!(out, "        ip saddr @threat_feed_ipv4 drop").unwrap();
                if config.network.enable_ipv6 {
                    writeln!(out, "        ip6 saddr @allow_ipv6 accept").unwrap();
                    writeln!(out, "        ip6 saddr @deny_ipv6 drop").unwrap();
                    writeln!(out, "        ip6 saddr @temp_deny_ipv6 drop").unwrap();
                    writeln!(out, "        ip6 saddr . tcp dport @port_ban_tcp_v6 drop").unwrap();
                    writeln!(out, "        ip6 saddr . udp dport @port_ban_udp_v6 drop").unwrap();
                    writeln!(out, "        ip6 saddr @threat_feed_ipv6 drop").unwrap();
                }
            }

            let ifaces = config.containers.all_interfaces();
            if !ifaces.is_empty() {
                writeln!(out, "        # Allow container bridge and overlay interfaces").unwrap();
                for iface in &ifaces {
                    writeln!(out, "        iifname \"{}\" accept", iface).unwrap();
                    writeln!(out, "        oifname \"{}\" accept", iface).unwrap();
                }
            }
        }

        writeln!(out, "    }}").unwrap();

        writeln!(out, "}}").unwrap();
        out
    }

    fn render_set_elements(out: &mut String, ips: &[ipnet::IpNet], ipv6: bool) {
        let matching_ips: Vec<String> = ips
            .iter()
            .filter(|ip| if ipv6 { matches!(ip, ipnet::IpNet::V6(_)) } else { matches!(ip, ipnet::IpNet::V4(_)) })
            .map(|ip| ip.to_string())
            .collect();

        if !matching_ips.is_empty() {
            writeln!(out, "        elements = {{ {} }}", matching_ips.join(", ")).unwrap();
        }
    }

    fn format_port_list(ports: &[PortRange]) -> String {
        if ports.len() == 1 {
            ports[0].to_nft_string()
        } else {
            let items: Vec<String> = ports.iter().map(|p| p.to_nft_string()).collect();
            format!("{{ {} }}", items.join(", "))
        }
    }

    fn format_u16_ports(ports: &[u16]) -> String {
        if ports.len() == 1 {
            ports[0].to_string()
        } else {
            let items: Vec<String> = ports.iter().map(|p| p.to_string()).collect();
            format!("{{ {} }}", items.join(", "))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn test_ruleset_builder_output() {
        let mut cfg = FwConfig::default();
        cfg.lists.allow_ips.push(ipnet::IpNet::from_str("192.168.1.50/32").unwrap());
        cfg.lists.deny_ips.push(ipnet::IpNet::from_str("10.0.0.0/8").unwrap());

        let ruleset = RulesetBuilder::build(&cfg);

        assert!(ruleset.contains("table inet fwbull {"));
        assert!(ruleset.contains("set allow_ipv4 {"));
        assert!(ruleset.contains("192.168.1.50/32"));
        assert!(ruleset.contains("set deny_ipv4 {"));
        assert!(ruleset.contains("10.0.0.0/8"));
        assert!(ruleset.contains("set temp_deny_ipv4 {"));
        assert!(ruleset.contains("set port_ban_tcp_v4 {"));
        assert!(ruleset.contains("ip saddr . tcp dport @port_ban_tcp_v4 drop"));
        assert!(ruleset.contains("tcp dport { 22, 80, 443 } accept"));
        assert!(ruleset.contains("udp dport 53 accept"));
        assert!(ruleset.contains("ct state established,related accept"));
        assert!(ruleset.contains("iif \"lo\" accept"));
    }

    #[test]
    fn test_ruleset_builder_with_geoip() {
        let mut cfg = FwConfig::default();
        cfg.geoip.enabled = true;
        cfg.geoip.cc_deny = vec!["CN".to_string(), "RU".to_string()];
        cfg.geoip.cc_allow = vec!["BR".to_string(), "US".to_string()];
        cfg.geoip.cc_allow_ports = vec![
            crate::config::CcPortRule {
                ports: vec![PortRange::single(22)],
                countries: vec!["BR".to_string()],
            }
        ];

        let mut db = GeoIpDatabase::new();
        db.insert_cidr("CN", ipnet::IpNet::from_str("1.0.1.0/24").unwrap());
        db.insert_cidr("RU", ipnet::IpNet::from_str("2.0.0.0/16").unwrap());
        db.insert_cidr("BR", ipnet::IpNet::from_str("177.16.0.0/12").unwrap());
        db.insert_cidr("US", ipnet::IpNet::from_str("8.8.8.0/24").unwrap());

        let ruleset = RulesetBuilder::build_with_geoip(&cfg, Some(&db));

        assert!(ruleset.contains("set cc_deny_ipv4 {"));
        assert!(ruleset.contains("1.0.1.0/24"));
        assert!(ruleset.contains("2.0.0.0/16"));

        assert!(ruleset.contains("set cc_allow_ipv4 {"));
        assert!(ruleset.contains("177.16.0.0/12"));
        assert!(ruleset.contains("8.8.8.0/24"));

        assert!(ruleset.contains("set cc_port_0_v4 {"));
        assert!(ruleset.contains("ip saddr @cc_deny_ipv4 drop"));
        assert!(ruleset.contains("ip saddr != @cc_allow_ipv4 drop"));
        assert!(ruleset.contains("tcp dport 22 ip saddr != @cc_port_0_v4 drop"));
    }

    #[test]
    fn test_ruleset_builder_with_messenger() {
        let mut cfg = FwConfig::default();
        cfg.messenger.enabled = true;
        cfg.messenger.port = 8888;

        let ruleset = RulesetBuilder::build(&cfg);

        assert!(ruleset.contains("ip saddr @temp_deny_ipv4 tcp dport 8888 accept"));
        assert!(ruleset.contains("tcp dport 8888 accept"));
    }

    #[test]
    fn test_ruleset_builder_with_containers_and_cluster_profile() {
        let mut cfg = FwConfig::default();
        cfg.containers.enabled = true;
        cfg.containers.custom_interfaces = vec!["tailscale*".to_string()];
        cfg.containers.filter_forward = true;

        cfg.cluster_profile.enabled = true;
        cfg.cluster_profile.preset = Some(crate::config::ClusterPreset::DockerSwarm);
        cfg.cluster_profile.nodes.push(ipnet::IpNet::from_str("10.0.0.1/32").unwrap());
        cfg.cluster_profile.nodes.push(ipnet::IpNet::from_str("10.0.0.2/32").unwrap());

        let ruleset = RulesetBuilder::build(&cfg);

        // Sets
        assert!(ruleset.contains("set cluster_nodes_ipv4 {"));
        assert!(ruleset.contains("10.0.0.1/32, 10.0.0.2/32"));

        // Cluster Input rules
        assert!(ruleset.contains("tcp dport { 2377, 7946 } ip saddr @cluster_nodes_ipv4 accept"));
        assert!(ruleset.contains("udp dport { 7946, 4789 } ip saddr @cluster_nodes_ipv4 accept"));
        assert!(ruleset.contains("ip protocol esp ip saddr @cluster_nodes_ipv4 accept"));

        // Forward Chain rules
        assert!(ruleset.contains("chain forward {"));
        assert!(ruleset.contains("ct state established,related accept"));
        assert!(ruleset.contains("ct state invalid drop"));
        assert!(ruleset.contains("ip saddr @deny_ipv4 drop"));
        assert!(ruleset.contains("iifname \"docker0\" accept"));
        assert!(ruleset.contains("oifname \"docker0\" accept"));
        assert!(ruleset.contains("iifname \"br-*\" accept"));
        assert!(ruleset.contains("oifname \"br-*\" accept"));
        assert!(ruleset.contains("iifname \"tailscale*\" accept"));
        assert!(ruleset.contains("oifname \"tailscale*\" accept"));
    }

    #[test]
    fn test_ruleset_builder_logging_rate_limits() {
        let mut cfg = FwConfig::default();
        cfg.general.log_dropped_packets = true;
        cfg.general.log_prefix = "drop-test: ".to_string();
        cfg.general.log_rate_limit = "20/minute".to_string();
        cfg.general.log_burst_limit = 10;

        cfg.portscan.enabled = true;
        cfg.portscan.log_prefix = "scan-test: ".to_string();
        cfg.portscan.log_rate_limit = "5/second".to_string();
        cfg.portscan.log_burst_limit = 3;

        let ruleset = RulesetBuilder::build(&cfg);

        assert!(ruleset.contains("limit rate 20/minute burst 10 packets log prefix \"drop-test: \" level warn"));
        assert!(ruleset.contains("tcp flags syn limit rate 5/second burst 3 packets log prefix \"scan-test: \" level warn"));
    }

    #[test]
    fn test_geoip_reload_transaction() {
        let mut cfg = FwConfig::default();
        cfg.network.table_name = "fwbull".to_string();
        cfg.geoip.enabled = true;
        cfg.geoip.cc_deny = vec!["CN".to_string()];
        cfg.geoip.cc_allow = vec!["BR".to_string()];
        cfg.network.enable_ipv6 = true;

        let mut db = GeoIpDatabase::new();
        db.insert_cidr("CN", "1.0.1.0/24".parse().unwrap());
        db.insert_cidr("CN", "2400::/32".parse().unwrap());
        db.insert_cidr("BR", "177.16.0.0/12".parse().unwrap());

        let transaction = RulesetBuilder::build_geoip_reload_transaction(&cfg, &db);
        assert!(transaction.contains("flush set inet fwbull cc_deny_ipv4"));
        assert!(transaction.contains("add element inet fwbull cc_deny_ipv4 { 1.0.1.0/24 }"));
        assert!(transaction.contains("flush set inet fwbull cc_allow_ipv4"));
        assert!(transaction.contains("add element inet fwbull cc_allow_ipv4 { 177.16.0.0/12 }"));
        assert!(transaction.contains("flush set inet fwbull cc_deny_ipv6"));
        assert!(transaction.contains("add element inet fwbull cc_deny_ipv6 { 2400::/32 }"));
    }

    #[test]
    fn test_ruleset_builder_explicit_deny_ports() {
        let mut cfg = FwConfig::default();
        cfg.ports.tcp_deny_in = vec![PortRange::single(80), PortRange::single(443)];
        cfg.ports.udp_deny_in = vec![PortRange::single(53)];
        cfg.ports.tcp_deny_out = vec![PortRange::single(80), PortRange::single(443)];
        cfg.ports.udp_deny_out = vec![PortRange::single(123)];

        let ruleset = RulesetBuilder::build(&cfg);

        // Input chain deny rules
        assert!(ruleset.contains("tcp dport { 80, 443 } drop"));
        assert!(ruleset.contains("udp dport 53 drop"));

        // Output chain deny rules with policy accept
        assert!(ruleset.contains("chain output {"));
        assert!(ruleset.contains("type filter hook output priority -10; policy accept;"));
        assert!(ruleset.contains("tcp dport { 80, 443 } drop"));
        assert!(ruleset.contains("udp dport 123 drop"));
    }

    #[test]
    fn test_ruleset_builder_strict_filter_outbound() {
        let mut cfg = FwConfig::default();
        cfg.ports.filter_outbound = true;
        cfg.ports.tcp_out = vec![PortRange::single(22), PortRange::single(53)];
        cfg.ports.udp_out = vec![PortRange::single(53)];
        cfg.ports.icmp_out = true;
        cfg.general.log_dropped_packets = true;

        let ruleset = RulesetBuilder::build(&cfg);

        assert!(ruleset.contains("chain output {"));
        assert!(ruleset.contains("type filter hook output priority -10; policy drop;"));
        assert!(ruleset.contains("oif \"lo\" accept"));
        assert!(ruleset.contains("ct state established,related accept"));
        assert!(ruleset.contains("ct state invalid drop"));
        assert!(ruleset.contains("ip protocol icmp icmp type echo-request accept"));
        assert!(ruleset.contains("tcp dport { 22, 53 } accept"));
        assert!(ruleset.contains("udp dport 53 accept"));
    }

    #[test]
    fn test_cloudflare_origin_protection_ruleset() {
        let mut cfg = FwConfig::default();
        cfg.cloudflare.origin_protection.enabled = true;
        cfg.cloudflare.origin_protection.web_ports = vec![80, 443];
        cfg.network.enable_ipv6 = true;

        let ruleset = RulesetBuilder::build(&cfg);

        // Check set declarations
        assert!(ruleset.contains("set cf_proxies_v4 {"));
        assert!(ruleset.contains("set cf_proxies_v6 {"));

        // Check input chain restriction
        assert!(ruleset.contains("tcp dport { 80, 443 } ip saddr != @cf_proxies_v4 drop"));
        assert!(ruleset.contains("tcp dport { 80, 443 } ip6 saddr != @cf_proxies_v6 drop"));
    }

    #[test]
    fn test_cloudflare_origin_reload_transaction() {
        let mut cfg = FwConfig::default();
        cfg.network.table_name = "fwbull".to_string();
        cfg.cloudflare.origin_protection.enabled = true;
        cfg.network.enable_ipv6 = true;

        let v4 = vec!["173.245.48.0/20".parse().unwrap()];
        let v6 = vec!["2400:cb00::/32".parse().unwrap()];

        let tx = RulesetBuilder::build_cloudflare_origin_reload_transaction(&cfg, &v4, &v6);
        assert!(tx.contains("flush set inet fwbull cf_proxies_v4"));
        assert!(tx.contains("add element inet fwbull cf_proxies_v4 { 173.245.48.0/20 }"));
        assert!(tx.contains("flush set inet fwbull cf_proxies_v6"));
        assert!(tx.contains("add element inet fwbull cf_proxies_v6 { 2400:cb00::/32 }"));
    }
}


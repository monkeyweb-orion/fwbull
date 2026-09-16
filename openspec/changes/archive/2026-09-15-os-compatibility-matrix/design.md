## Context

`fwbull` relies directly on the modern Linux `nftables` netfilter framework (using the `nft` CLI backend, atomic batch ruleset evaluations, and kernel sets with timeouts and intervals). Currently, prerequisites are mentioned briefly in `docs/01-installation.md`, but there is no centralized, formal platform compatibility reference detailing supported distros, kernel versions, hypervisors, and cloud environments.

## Goals / Non-Goals

**Goals:**
- Provide a dedicated, authoritative reference document `docs/compatibility.md`.
- Present a clear, scannable matrix of certified Linux distributions, supported kernel versions, and packaging expectations.
- Clarify virtualization (KVM, Proxmox, VMware, LXC) and cloud provider support (AWS, GCP, Azure, Hetzner).
- Document required kernel modules and explicit technical reasons for legacy OS incompatibilities.
- Integrate compatibility links and concise callouts into `README.md` and `docs/01-installation.md`.

**Non-Goals:**
- Implementing multi-OS backends (e.g. BSD pf, Windows Filtering Platform, or legacy iptables fallback).
- Automating dynamic kernel module compilation (DKMS).

## Decisions

### Decision 1: Dedicated Document (`docs/compatibility.md`) vs Inline Documentation
- **Choice**: Dedicated `docs/compatibility.md` with summaries and links in `README.md` and `docs/01-installation.md`.
- **Rationale**: Keeps `01-installation.md` focused on installation commands while providing a comprehensive technical reference for DevOps/SecOps assessing platform readiness and compliance.

### Decision 2: Categorization of Compatibility Tiers
- **Tier 1 (Fully Supported & Certified)**: Modern distributions with kernel >= 5.4 and native nftables (Ubuntu 20.04+, Debian 11+, RHEL/Rocky 8+, Alpine 3.16+, Amazon Linux 2023, Arch).
- **Tier 2 (Compatible with Considerations)**: Systems requiring specific kernel upgrades or container configurations (e.g., LXC unprivileged containers needing host netfilter module access, WSL2, Amazon Linux 2 on kernel 5.x).
- **Tier 3 (Unsupported / Incompatible)**: Legacy kernels < 4.18 (CentOS 7, Ubuntu 16.04), WSL1, and non-Linux operating systems.

## Risks / Trade-offs

- **[Risk: Stale Distribution Versions]** → Mitigation: Use major LTS releases and general kernel version criteria rather than minor point-release pinning that quickly becomes outdated.
- **[Risk: User Confusion between Host vs Container]** → Mitigation: Explicitly highlight requirements for containerized/LXC deployments (`CAP_NET_ADMIN` and kernel module loading).

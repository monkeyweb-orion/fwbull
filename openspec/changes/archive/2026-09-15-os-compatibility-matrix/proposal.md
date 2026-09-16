## Why

Operators and security engineers evaluating and deploying `fwbull` need clarity on supported Linux distributions, kernel version requirements, virtualization platforms, and cloud environments. Documenting an official Compatibility Matrix prevents deployment failures on unsupported legacy systems and builds trust for production rollouts.

## What Changes

- Create a comprehensive OS and platform compatibility guide (`docs/compatibility.md`).
- Document kernel version requirements (`Linux 4.18+`, recommended `5.4+` / `6.x+`), essential Netfilter kernel modules (`CONFIG_NF_TABLES`, `nft_compat`, `nft_counter`, `nft_limit`, `nft_hash`), and required userland tools (`nftables`).
- Detail certified Linux distributions across LTS lifecycles (Ubuntu 20.04/22.04/24.04 LTS, Debian 10/11/12, RHEL/Rocky/AlmaLinux/Oracle Linux 8/9/10, Fedora 38+, Alpine 3.16+, Amazon Linux 2023, openSUSE Leap 15+, Arch Linux).
- Document platform compatibility across hypervisors (KVM, Proxmox VE, VMware ESXi), cloud providers (AWS, GCP, Azure, Hetzner, DigitalOcean), and container runtimes (Docker, Podman, Kubernetes).
- Highlight unsupported or degraded environments (CentOS 7, Ubuntu 14.04/16.04, WSL1, rootless/unprivileged containers lacking `CAP_NET_ADMIN`).
- Update `README.md` and `docs/01-installation.md` with a summary table and direct cross-references to `docs/compatibility.md`.

## Capabilities

### New Capabilities
<!-- No new capability path needed -->

### Modified Capabilities
- `documentation/user-guide`: Add requirement for official OS and platform compatibility documentation with distribution support matrices and environment constraints.

## Impact

- Documentation files: `docs/compatibility.md` (new), `README.md` (updated), `docs/01-installation.md` (updated).
- No impact on Rust source code, runtime binaries, or firewall logic.

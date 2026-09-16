## ADDED Requirements

### Requirement: Operating System & Platform Compatibility Matrix Guide
The project SHALL provide a dedicated, official compatibility reference document (`docs/compatibility.md`) specifying certified Linux distributions, minimum and recommended Linux kernel versions, required netfilter kernel config symbols/modules, supported virtualization hypervisors, cloud provider environments, container runtime considerations, and explicitly unsupported legacy platforms.

#### Scenario: User evaluates distribution and kernel compatibility
- **WHEN** an operator consults `docs/compatibility.md` prior to installing `fwbull`
- **THEN** a clear compatibility matrix listing supported distributions (Debian, Ubuntu, RHEL/Rocky/Alma/Oracle Linux, Fedora, Alpine, Amazon Linux, openSUSE, Arch) and kernel version thresholds (minimum Linux 4.18+, recommended 5.4+/6.x+) is provided.

#### Scenario: User checks cloud and virtualization support
- **WHEN** an operator deploys `fwbull` in virtualized (KVM, Proxmox, VMware) or cloud environments (AWS, GCP, Azure, Hetzner, DigitalOcean)
- **THEN** explicit guidance on networking capabilities (`CAP_NET_ADMIN`, `CAP_NET_RAW`), LXC nesting requirements, and cloud provider considerations is documented.

#### Scenario: User checks unsupported legacy systems
- **WHEN** an operator queries compatibility for legacy or non-standard environments (CentOS 7, Ubuntu <= 16.04, WSL1, rootless unprivileged containers)
- **THEN** the documentation clearly flags these platforms as unsupported and explains the underlying kernel/nftables technical limitations.

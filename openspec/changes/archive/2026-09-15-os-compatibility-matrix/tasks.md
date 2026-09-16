## 1. Create Compatibility Documentation

- [x] 1.1 Create `docs/compatibility.md` with OS matrix, kernel requirements, hypervisor/cloud tables, and troubleshooting
- [x] 1.2 Document kernel modules (`CONFIG_NF_TABLES`, `nft_compat`, `nft_hash`, etc.) and userspace `nft` version requirements
- [x] 1.3 Document virtualization and container compatibility (KVM, Proxmox, LXC, Docker, Podman, Kubernetes, WSL2 vs WSL1)
- [x] 1.4 Detail unsupported distributions (CentOS 7, Ubuntu 14.04/16.04) and reasons for deprecation

## 2. Update Installation Guide and README

- [x] 2.1 Update `docs/01-installation.md` with summary table and link to `docs/compatibility.md`
- [x] 2.2 Update `README.md` with system requirements badge/section and link to compatibility guide

## 3. Verification & Validation

- [x] 3.1 Verify all Markdown links and anchor references render properly
- [x] 3.2 Run `openspec validate os-compatibility-matrix --strict`

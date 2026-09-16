# 🌐 Linux & Platform Compatibility Matrix

This document provides the official compatibility matrix and system readiness guidelines for **fwbull**.

**fwbull** is designed and built exclusively on top of the modern Linux **`nftables`** subsystem (via Netfilter). It operates with high performance by utilizing atomic kernel ruleset loads, native O(1) set lookups, and kernel-managed timers.

---

## 📊 Certified Linux Distributions

| Distribution | Supported Versions | Status | Package Manager Command for `nftables` |
| :--- | :--- | :--- | :--- |
| **Ubuntu** | 20.04 LTS (Focal), 22.04 LTS (Jammy), 24.04 LTS (Noble) *(18.04 supported)* | 🟢 **Tier 1 (Certified)** | `sudo apt install -y nftables` |
| **Debian** | 10 (Buster), 11 (Bullseye), 12 (Bookworm), 13 (Trixie) | 🟢 **Tier 1 (Certified)** | `sudo apt install -y nftables` |
| **RHEL / Rocky / AlmaLinux / Oracle Linux** | 8.x, 9.x, 10.x | 🟢 **Tier 1 (Certified)** | `sudo dnf install -y nftables` |
| **Fedora** | 38, 39, 40+ | 🟢 **Tier 1 (Certified)** | `sudo dnf install -y nftables` |
| **Alpine Linux** | 3.16, 3.18, 3.19, 3.20+ | 🟢 **Tier 1 (Certified)** | `sudo apk add nftables` |
| **Amazon Linux** | Amazon Linux 2023 (AL2023), Amazon Linux 2 (kernel 5.x) | 🟢 **Tier 1 (Certified)** | `sudo dnf install -y nftables` |
| **openSUSE / SLES** | Leap 15.4+, Tumbleweed, SLES 15 SP2+ | 🟢 **Tier 1 (Certified)** | `sudo zypper install -y nftables` |
| **Arch Linux / Manjaro** | Rolling Releases (latest) | 🟢 **Tier 1 (Certified)** | `sudo pacman -S --needed nftables` |

> [!NOTE]
> **Tier 1 (Certified)** indicates continuous validation, automated integration testing, and production suitability with zero workarounds required.

---

## ⚙️ Kernel Requirements & Netfilter Modules

### Kernel Versions

* **Minimum Required:** Linux Kernel **4.18+**
* **Recommended for Production:** Linux Kernel **5.4+** or **6.x+**

```
┌─────────────────────────────────────────────────────────────┐
│                 Kernel Feature Availability                 │
├─────────────────────────────────────────────────────────────┤
│  Kernel 3.13+ : Initial nftables core merge                │
│  Kernel 4.18+ : Stable sets with timeouts & intervals       │
│  Kernel 5.4+  : High-throughput batching & concatenations   │
│  Kernel 6.x+  : Optimized set lookups & hardware offloads   │
└─────────────────────────────────────────────────────────────┘
```

### Required Kernel Configuration Symbols

Most standard distribution kernels have these compiled as built-ins (`=y`) or loadable modules (`=m`):

* `CONFIG_NF_TABLES` (Core nftables subsystem)
* `CONFIG_NF_TABLES_INET` (Unified IPv4 + IPv6 `table inet` support)
* `CONFIG_NFT_COMPAT` (Netfilter compatibility layer)
* `CONFIG_NFT_COUNTER` (Packet & byte counters for telemetry and Prometheus)
* `CONFIG_NFT_LIMIT` (Rate limiting for ICMP, SYN flood, and port scan detection)
* `CONFIG_NFT_HASH` / `CONFIG_NFT_SET_RBTREE` (Constant-time O(1) set lookups)
* `CONFIG_NFT_REJECT` / `CONFIG_NFT_REJECT_INET` (Port rejection responses)

### Userspace Utilities

* **`nftables` utility:** The `nft` binary version **0.9.0+** (recommended **0.9.8+** or **1.0+**).
* **System privileges:** Root access or systemd unit capabilities: `CAP_NET_ADMIN` and `CAP_NET_RAW`.

---

## ☁️ Virtualization & Cloud Platforms

| Platform | Support Status | Notes & Configuration |
| :--- | :--- | :--- |
| **KVM / QEMU** | 🟢 Fully Supported | Native kernel execution on guest VMs. |
| **Proxmox VE (KVM VMs)** | 🟢 Fully Supported | Recommended architecture for virtual appliances. |
| **Proxmox VE (LXC Containers)** | 🟡 Supported with Config | Requires container nesting enabled (`nesting=1`) and access to host Netfilter modules. |
| **VMware ESXi / Workstation** | 🟢 Fully Supported | Standard Linux guest VMs operate transparently. |
| **AWS EC2** | 🟢 Fully Supported | Verified on Amazon Linux 2023, Ubuntu, Debian, and RHEL AMIs. |
| **Google Cloud (GCE)** | 🟢 Fully Supported | Standard compute instances with default distribution kernels. |
| **Microsoft Azure** | 🟢 Fully Supported | Azure Linux, Ubuntu, RHEL, and AlmaLinux images. |
| **Hetzner / DigitalOcean / Linode / Vultr** | 🟢 Fully Supported | Bare-metal and KVM cloud instances. |
| **WSL 2 (Windows Subsystem for Linux)** | 🟢 Supported | WSL 2 uses a genuine Linux kernel supporting nftables. |
| **WSL 1** | 🔴 Incompatible | Emulated syscall layer without Linux Netfilter subsystem. |

---

## 🐳 Containers & Kubernetes Coexistence

`fwbull` creates its own dedicated Netfilter table:

```
table inet fwbull { ... }
```

Because Netfilter processes independent tables sequentially, **`fwbull` coexists cleanly alongside other services**:

* **Docker & Podman:** Docker manages its own `table ip filter` or `table ip nat` rules. `fwbull` enforces host-level security on the `inet fwbull` table without breaking container port forwards.
* **Kubernetes (Kube-Proxy & CNI):** Standard CNI plugins (Calico, Cilium, Flannel) operate on their designated chains. For cluster nodes running `fwbull`, review the Container & Cluster Networking guidelines in [docs/](.).
* **Rootless Containers:** Containers without `CAP_NET_ADMIN` cannot manage host packet filtering. Run `fwbull` as a host daemon (`systemd`) rather than inside unprivileged user namespaces.

---

## ❌ Unsupported & Incompatible Systems

The following operating systems are **not supported**:

1. **CentOS 7 / RHEL 7 (Kernel 3.10):**
   * *Reason:* Red Hat Enterprise Linux 7 shipped with an experimental, incomplete `nftables` backport lacking interval timeouts and concatenated set types required by `fwbull`.
2. **Ubuntu 14.04 / 16.04 & Debian 8 / 9:**
   * *Reason:* Kernels and `nft` userspace binaries precede the stabilization of modern nftables features.
3. **OpenVZ 6 / 7 (Container Virtualization):**
   * *Reason:* Shares a legacy host kernel that restricts Netfilter namespace isolation.
4. **Non-Linux Operating Systems (FreeBSD, OpenBSD, macOS, Windows natively):**
   * *Reason:* `fwbull` is engineered specifically for Linux Netfilter and `nftables`. (BSD uses `pf` / `ipfw`, Windows uses WFP).

---

## 🔍 How to Validate Your System Readiness

Run these quick checks on your target server:

```bash
# 1. Verify Kernel Version (should be >= 4.18, ideally >= 5.4)
uname -r

# 2. Check if nft binary is installed and operational
nft --version

# 3. Test nftables kernel module loading
sudo nft list tables

# 4. Verify Netfilter kernel configuration (Debian/Ubuntu/RHEL)
grep -E "CONFIG_NF_TABLES|CONFIG_NFT_COMPAT" /boot/config-$(uname -r) 2>/dev/null || modprobe nf_tables
```

If `nft list tables` executes without errors (even if the output is empty), your host is **100% ready** for `fwbull`.

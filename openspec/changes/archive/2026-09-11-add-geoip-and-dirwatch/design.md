## Context

See `proposal.md` for motivation. `fwbull` has a high-performance ruleset compiler and event bus, but lacks geographic packet filtering and continuous filesystem exploit detection on writable directories.

## Goals / Non-Goals

**Goals:**
- Implement declarative GeoIP filtering via kernel-level nftables interval sets (`cc_deny_ipv4`, `cc_deny_ipv6`).
- Implement real-time directory watching (`notify` inotify) on `/tmp`, `/dev/shm`, and `/var/tmp` for detecting webshells, scripts, and ELF executables.
- Automatic quarantine (`chmod 0000`) and event dispatch on exploit detection.

**Non-Goals:**
- Real-time deep packet inspection (DPI) of payload content at wire speed.
- Antivirus signatures / YARA rule scanning engine (handled by specialized AV solutions such as ClamAV; `fwbull` focuses on instant inotify defense and firewall isolation).

## Decisions

### 1. GeoIP as Kernel-Level nftables Interval Sets
- **Decision**: Resolve country code CIDRs into dedicated `nftables` sets (`type ipv4_addr; flags interval;`) during ruleset compilation rather than inspecting every packet in userspace.
- **Rationale**: Keeps packet filtering at line rate in kernel space ($O(\log N)$ set lookup) with zero per-packet userspace daemon context switches.

### 2. Async `notify` Watcher with ELF Magic Number Inspection
- **Decision**: Monitor directory tree with `notify` using asynchronous channels. When a new file is created, examine both extension (e.g. `.php`, `.py`, `.sh`) and first 4 bytes for ELF magic header (`0x7F 'E' 'L' 'F'`).
- **Rationale**: Attackers frequently disguise ELF binaries without extensions (e.g. `/tmp/kworker` or `/dev/shm/.x`). Inspecting magic bytes catches stealth droppers.

### 3. Immediate Permission Neutralization (`chmod 0000`)
- **Decision**: On suspicious file creation with `quarantine = true`, immediately strip all file permissions (`chmod 0000`) before logging and publishing the event.
- **Rationale**: Prevents web server worker processes from executing or reading the uploaded webshell immediately.

## Risks / Trade-offs

- **[Risk] High inotify event volume in busy /tmp**: Systems with frequent temporary file creation could generate high event volume.
  - *Mitigation*: Filter events strictly on file creation/write-close (`EventKind::Create` / `EventKind::Modify(Data)`) and ignore standard subdirectories or socket files.
- **[Risk] Large memory footprint for country CIDRs**: Some large countries have tens of thousands of subnets.
  - *Mitigation*: Use interval sets with CIDR aggregation to minimize element count in nftables.

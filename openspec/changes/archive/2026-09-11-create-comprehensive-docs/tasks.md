## 1. Installation & Environment Guide

- [x] 1.1 Create `docs/01-installation.md` detailing system prerequisites, kernel nftables requirements, and Rust build steps
- [x] 1.2 Document automated installation (`scripts/install.sh`), systemd service management (`systemctl`), and uninstallation procedures

## 2. CLI Reference Guide

- [x] 2.1 Create `docs/02-cli-reference.md` documenting core subcommands (`start`, `stop`, `restart`, `status`, `list`, `audit`, `dry-run`, `daemon`)
- [x] 2.2 Document quick IP management flags (`-d`, `-a`, `-t`, `-r`, `-s`, `-c`) with syntax, parameter options, and command output examples

## 3. TOML Configuration Reference

- [x] 3.1 Create `docs/03-configuration.md` documenting `[general]`, `[ports]`, `[network]`, and `[lists]` configuration blocks with types and defaults
- [x] 3.2 Document security configuration blocks (`[lfd]`, `[portscan]`, `[synflood]`, `[connlimit]`, `[portflood]`) and include production presets

## 4. Security & Daemon Internals Guide

- [x] 4.1 Create `docs/04-lfd-and-security.md` detailing LFD log tailing, authentication regexes, sliding windows, and permanent ban escalation
- [x] 4.2 Document Portscan detection mechanics, ignore list bypass logic, SYN flood rate limiting, and TCP connection concurrency controls

## 5. Auditing, Testing, and Readme Integration

- [x] 5.1 Create `docs/05-auditing-and-testing.md` explaining `/proc/net` socket inspection (`fwbull audit`) and running the automated Docker Test Lab
- [x] 5.2 Update root `README.md` with a documentation index linking directly to all modules in `docs/`

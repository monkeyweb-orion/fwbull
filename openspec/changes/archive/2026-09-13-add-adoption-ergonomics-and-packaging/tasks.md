## 1. Shell Completions

- [x] 1.1 Add `clap_complete` dependency to `Cargo.toml`
- [x] 1.2 Implement `completions` subcomando in `src/cli/mod.rs` and `src/cli/completions.rs` supporting `bash`, `zsh`, `fish`, `powershell`, and `elvish`
- [x] 1.3 Wire `completions` command in `src/main.rs` and verify stdout generation

## 2. CSF Migration Engine (`import-csf`)

- [x] 2.1 Implement `CsfParser` in `src/cli/csf_importer.rs` to parse `csf.conf` key-value pairs, sanitize comments, and parse port strings/ranges
- [x] 2.2 Implement mapping of CSF firewall directives (`TCP_IN`, `TCP_OUT`, `UDP_IN`, `UDP_OUT`, `ICMP_IN`, `ICMP_OUT`) to fwbull `PortsConfig`
- [x] 2.3 Implement mapping of CSF LFD parameters (`LF_TRIGGER`, `LF_TRIGGER_PERM`, `LF_INTERVAL`, `CT_LIMIT`, `SYNFLOOD`) to fwbull `LfdConfig` and `GeneralConfig`
- [x] 2.4 Implement IP list importer for `csf.deny`, `csf.allow`, and `csf.ignore` with comment preservation
- [x] 2.5 Implement `import-csf` CLI command with `--dry-run`, `--output`, and `--include-lists` flags and formatted terminal migration summary
- [x] 2.6 Wire `import-csf` into `src/cli/mod.rs` and `src/main.rs`

## 3. Man Pages & System Documentation

- [x] 3.1 Create `man/fwbull.8` troff manual page documenting all CLI commands, arguments, and practical examples
- [x] 3.2 Create `man/fwbull.toml.5` troff manual page documenting all configuration sections, variables, types, and defaults

## 4. Distribution Packaging & Installer Integration

- [x] 4.1 Update `scripts/install.sh` to generate and install shell completions and manpages into standard system directories
- [x] 4.2 Configure Debian packaging metadata and scripts (`packaging/debian/` or `Cargo.toml` `[package.metadata.deb]`)
- [x] 4.3 Configure RPM packaging specification (`packaging/rpm/` or `Cargo.toml` `[package.metadata.generate-rpm]`)
- [x] 4.4 Create Arch Linux `PKGBUILD` in `packaging/arch/PKGBUILD`
- [x] 4.5 Create orchestration script `packaging/build_packages.sh`

## 5. Testing & Verification

- [x] 5.1 Add unit tests for shell completion generator
- [x] 5.2 Add unit tests for `CsfParser` covering diverse `csf.conf` formats, port ranges, and edge cases
- [x] 5.3 Add unit tests for `csf.deny` / `csf.allow` parsing and TOML generation
- [x] 5.4 Validate manpages with `man -l` or `mandoc`
- [x] 5.5 Run `cargo test` to ensure full test suite passes with zero regressions

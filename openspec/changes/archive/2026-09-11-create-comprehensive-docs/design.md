## Context

`fwbull` has a complete codebase with rich firewall features, CLI commands, configuration options, testing harnesses, and a systemd daemon. See `proposal.md` for motivation and `specs/documentation/user-guide/spec.md` for requirements.

Currently, the primary documentation is a brief `README.md` and inline source code docstrings. To provide an enterprise-grade developer and sysadmin experience, we will structure comprehensive documentation across dedicated markdown files in `docs/`.

## Goals / Non-Goals

**Goals:**
- Provide a clear, modular documentation suite organized under `docs/` in English.
- Cover all operational phases: installation, CLI flags/subcommands, TOML parameterization, LFD/security features, port auditing, and Docker testing.
- Include accurate code snippets, configuration examples, and ASCII/flow diagrams.
- Update `README.md` to serve as a fast entry point linking to these deep-dive guides.

**Non-Goals:**
- Building a static site generator pipeline (like MkDocs, mdBook, or Docusaurus) in this change; native GitHub/GitLab markdown rendering is prioritized first.
- Modifying binary application logic or Rust code.

## Decisions

### 1. Modular Numbered Files in `docs/`
- **Decision**: Organize the documentation as numbered markdown files (`01-installation.md`, `02-cli-reference.md`, `03-configuration.md`, `04-lfd-and-security.md`, `05-auditing-and-testing.md`).
- **Rationale**: Numbered prefixes establish an intuitive reading progression for new users while allowing direct linking from table of contents and README.
- **Alternatives considered**:
  - *Single massive `MANUAL.md`*: Too long and hard to navigate on mobile or GitHub previews.
  - *Nested subdirectories per topic*: Overkill for the current scope; flat numbered structure is clean and maintainable.

### 2. Standardized Language: English
- **Decision**: Write all documentation in English.
- **Rationale**: Adheres to open-source ecosystem conventions and maximizes global accessibility for Linux sysadmins and security engineers.

### 3. Comprehensive Reference Format for TOML & CLI
- **Decision**: Every configuration setting and CLI argument will follow a structured pattern: Name, Type, Default Value, Required/Optional, Description, and an annotated Example.
- **Rationale**: Eliminates guesswork when admins are crafting custom security profiles.

## Risks / Trade-offs

- **[Risk] Configuration docs drifting from Rust structs during future changes** → **Mitigation**: Base documentation directly on `src/config/mod.rs` definitions and add clear comments encouraging maintainers to update `docs/03-configuration.md` when adding config keys.
- **[Risk] Path references (Debian `/var/log/auth.log` vs RHEL `/var/log/secure`) confusing users** → **Mitigation**: Explicitly document cross-distro differences and auto-detection behavior in `04-lfd-and-security.md`.

## MODIFIED Requirements

### Requirement: CLI Commands and Flags Reference
The project SHALL provide a complete CLI reference document (`docs/02-cli-reference.md`) documenting all available subcommands (`start`, `stop`, `restart`, `status`, `list`, `audit`, `dry-run`, `daemon`), quick IP management flags (`-d`, `-a`, `-t`, `-r`, `-s`, `-c`), and the dedicated terminal monitor binary `fwbulltop`, including options, arguments, output examples, and error handling.

#### Scenario: User references CLI commands and quick flags
- **WHEN** an operator runs `fwbull` CLI commands or quick flags
- **THEN** the documentation accurately explains the syntax, expected behavior, underlying nftables set updates, and practical examples for each command.

#### Scenario: User consults interactive terminal dashboard guide
- **WHEN** an operator consults the documentation for `fwbulltop`
- **THEN** complete instructions for navigating the interactive TUI, keybindings (`q`, `r`), and interpreting real-time graphs and metrics are provided.


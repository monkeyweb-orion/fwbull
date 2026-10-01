/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use clap::CommandFactory;
use clap_complete::{generate, Shell};
use std::io;

/// Generates completion scripts for the specified shell and writes to the provided writer.
pub fn generate_completion<W: io::Write>(shell: Shell, buf: &mut W) {
    let mut cmd = crate::cli::Cli::command();
    generate(shell, &mut cmd, "fwbull", buf);
}

/// Generates completion scripts for fwbull-report.
pub fn generate_report_completion<W: io::Write>(shell: Shell, buf: &mut W) {
    let mut cmd = crate::reports::ReportCli::command();
    generate(shell, &mut cmd, "fwbull-report", buf);
}

/// Helper to print completion script directly to standard output.
pub fn print_completion(shell: Shell) {
    generate_completion(shell, &mut io::stdout());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_bash_completion() {
        let mut buf = Vec::new();
        generate_completion(Shell::Bash, &mut buf);
        let output = String::from_utf8(buf).expect("valid utf-8");
        assert!(output.contains("fwbull"));
        assert!(output.contains("start"));
        assert!(output.contains("completions"));
    }

    #[test]
    fn test_generate_zsh_completion() {
        let mut buf = Vec::new();
        generate_completion(Shell::Zsh, &mut buf);
        let output = String::from_utf8(buf).expect("valid utf-8");
        assert!(output.contains("#compdef fwbull"));
        assert!(output.contains("start"));
    }

    #[test]
    fn test_generate_fish_completion() {
        let mut buf = Vec::new();
        generate_completion(Shell::Fish, &mut buf);
        let output = String::from_utf8(buf).expect("valid utf-8");
        assert!(output.contains("complete -c fwbull"));
    }

    #[test]
    fn test_generate_report_completions() {
        let mut buf = Vec::new();
        generate_report_completion(Shell::Bash, &mut buf);
        let output = String::from_utf8(buf).expect("valid utf-8");
        assert!(output.contains("fwbull-report"));
        assert!(output.contains("preview"));
        assert!(output.contains("test-email"));
    }
}

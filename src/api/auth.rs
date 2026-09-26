/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

/// Compares two byte slices in constant time to prevent timing attacks.
pub fn constant_time_compare(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut res = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        res |= x ^ y;
    }
    res == 0
}

#[derive(Debug, Clone)]
pub struct AuthValidator {
    expected_token: String,
}

impl AuthValidator {
    pub fn new(expected_token: String) -> Self {
        Self { expected_token }
    }

    pub fn expected_token(&self) -> &str {
        &self.expected_token
    }

    /// Returns true if authentication passes
    pub fn validate(&self, auth_header: Option<&str>) -> bool {
        if self.expected_token.is_empty() {
            return true; // No auth token required
        }

        match auth_header {
            Some(header) => {
                let trimmed = header.trim();
                if let Some(token) = trimmed
                    .strip_prefix("Bearer ")
                    .or_else(|| trimmed.strip_prefix("bearer "))
                {
                    constant_time_compare(token.trim().as_bytes(), self.expected_token.as_bytes())
                } else {
                    false
                }
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_constant_time_compare() {
        assert!(constant_time_compare(b"secret", b"secret"));
        assert!(!constant_time_compare(b"secret", b"secre1"));
        assert!(!constant_time_compare(b"secret", b"secret_longer"));
        assert!(!constant_time_compare(b"secret_longer", b"secret"));
        assert!(constant_time_compare(b"", b""));
    }

    #[test]
    fn test_auth_validator() {
        let auth = AuthValidator::new("secret123".to_string());
        assert!(auth.validate(Some("Bearer secret123")));
        assert!(auth.validate(Some("bearer secret123")));
        assert!(!auth.validate(Some("Bearer wrong")));
        assert!(!auth.validate(Some("secret123")));
        assert!(!auth.validate(None));

        let open_auth = AuthValidator::new("".to_string());
        assert!(open_auth.validate(None));
        assert!(open_auth.validate(Some("Bearer anything")));
    }
}

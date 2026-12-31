//! Three-state boolean (`Undef`, `False`, `True`) matching legacy `tribool.h`.
//!
//! Eliminates the C++ overload trap where `t.set("false")` silently converted
//! the string literal pointer to `true`.

use serde::{Deserialize, Serialize};

/// A boolean that distinguishes an unset value from explicit `false`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TriBool {
    /// No explicit value has been provided.
    #[default]
    Undef,
    /// Explicitly disabled.
    False,
    /// Explicitly enabled.
    True,
}

impl TriBool {
    /// Wraps a concrete boolean.
    pub fn from_bool(value: bool) -> Self {
        if value {
            Self::True
        } else {
            Self::False
        }
    }

    /// Returns `true` when no value has been set yet.
    pub fn is_undef(self) -> bool {
        matches!(self, Self::Undef)
    }

    /// Returns `true` only when explicitly [`TriBool::True`].
    pub fn is_true(self) -> bool {
        matches!(self, Self::True)
    }

    /// Returns `true` only when explicitly [`TriBool::False`].
    pub fn is_false(self) -> bool {
        matches!(self, Self::False)
    }

    /// Returns the stored value, or `default` when [`TriBool::Undef`].
    ///
    /// # Example
    ///
    /// ```
    /// use subconverter_rs::utils::TriBool;
    ///
    /// assert_eq!(TriBool::Undef.get(true), true);
    /// assert_eq!(TriBool::False.get(true), false);
    /// ```
    pub fn get(self, default: bool) -> bool {
        match self {
            Self::Undef => default,
            Self::False => false,
            Self::True => true,
        }
    }

    /// Returns `Some(bool)` when defined, or `None` when [`TriBool::Undef`].
    pub fn as_option(self) -> Option<bool> {
        match self {
            Self::Undef => None,
            Self::False => Some(false),
            Self::True => Some(true),
        }
    }

    /// Assigns `fallback` only if `self` is currently [`TriBool::Undef`].
    pub fn define(&mut self, fallback: Self) -> Self {
        if self.is_undef() {
            *self = fallback;
        }
        *self
    }

    /// Parses a string matching C++ `tribool::set(const std::string&)`.
    ///
    /// `"true"`/`"1"` map to `True`, `"false"`/`"0"` map to `False`, an integer
    /// greater than `1` maps to `True`, and everything else yields `Undef`.
    pub fn parse(raw: &str) -> Self {
        match raw.trim() {
            "true" | "1" => Self::True,
            "false" | "0" => Self::False,
            other => {
                if let Some(n) = leading_i32(other) {
                    if n > 1 {
                        return Self::True;
                    }
                }
                Self::Undef
            }
        }
    }

    /// Case-insensitive convenience parser used for environment variables.
    pub fn parse_icase(raw: &str) -> Self {
        Self::parse(&raw.to_ascii_lowercase())
    }

    /// Parses `raw` into `self` only when `self` is currently [`TriBool::Undef`].
    pub fn parse_if_undef(&mut self, raw: &str) -> Self {
        if self.is_undef() {
            *self = Self::parse(raw);
        }
        *self
    }
}

fn leading_i32(s: &str) -> Option<i32> {
    let trimmed = s.trim_start();
    let end = trimmed
        .char_indices()
        .take_while(|(i, c)| c.is_ascii_digit() || (*i == 0 && (*c == '+' || *c == '-')))
        .map(|(i, c)| i + c.len_utf8())
        .last()?;
    trimmed[..end].parse::<i32>().ok()
}

impl From<bool> for TriBool {
    fn from(value: bool) -> Self {
        Self::from_bool(value)
    }
}

impl From<Option<bool>> for TriBool {
    fn from(value: Option<bool>) -> Self {
        match value {
            None => Self::Undef,
            Some(v) => Self::from_bool(v),
        }
    }
}

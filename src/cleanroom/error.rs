// SPDX-License-Identifier: Apache-2.0
//! The crate error type. Every failure names the column, and the row where
//! one exists.

use std::fmt;

/// An error from building, transforming or checking a table.
#[derive(Debug, Clone, PartialEq)]
pub enum Error {
    /// A value has the wrong type for its column.
    TypeMismatch {
        column: String,
        row: usize,
        expected: &'static str,
        found: &'static str,
    },
    /// A value falls outside the bin edges given for its column.
    OutOfBins { column: String, row: usize },
    /// A single value cannot be processed as requested.
    Value {
        column: String,
        row: usize,
        message: String,
    },
    /// A whole-column problem.
    Column { column: String, message: String },
    /// A parameter or schema problem that names no column.
    Schema(String),
    /// A parameter given to a mechanism is out of range.
    Parameter(String),
    /// A privacy-budget spend would exceed the total epsilon.
    BudgetExhausted { requested: f64, remaining: f64 },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::TypeMismatch {
                column,
                row,
                expected,
                found,
            } => {
                write!(
                    f,
                    "column `{column}` row {row}: expected {expected}, found {found}"
                )
            }
            Error::OutOfBins { column, row } => {
                write!(
                    f,
                    "column `{column}` row {row}: value outside the bin edges"
                )
            }
            Error::Value {
                column,
                row,
                message,
            } => {
                write!(f, "column `{column}` row {row}: {message}")
            }
            Error::Column { column, message } => {
                write!(f, "column `{column}`: {message}")
            }
            Error::Schema(message) => write!(f, "schema: {message}"),
            Error::Parameter(message) => write!(f, "parameter: {message}"),
            Error::BudgetExhausted {
                requested,
                remaining,
            } => {
                write!(
                    f,
                    "privacy budget exhausted: requested epsilon {requested}, remaining {remaining}"
                )
            }
        }
    }
}

impl std::error::Error for Error {}

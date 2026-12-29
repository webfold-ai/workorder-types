// SPDX-License-Identifier: Apache-2.0
//! Schemas: named columns with a role, a type and a record of what was done
//! to them.

use super::Error;

/// The role a column plays in the release checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// Direct identifier: pseudonymised before release.
    Identifier,
    /// Quasi-identifier: generalised and grouped for the checks.
    QuasiIdentifier,
    /// Sensitive attribute: counted per group for l-diversity.
    Sensitive,
    /// Free text: passed through a text scrubber.
    FreeText,
    /// Anything else.
    Other,
}

/// The value type of a column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DType {
    Text,
    Int,
    Real,
    /// Milliseconds since the Unix epoch.
    Time,
    /// An index into the column's dictionary.
    Category,
}

impl DType {
    /// The name used in error messages.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            DType::Text => "text",
            DType::Int => "int",
            DType::Real => "real",
            DType::Time => "time",
            DType::Category => "category",
        }
    }
}

/// The time granularity a [`DType::Time`] column is floored to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimeGranularity {
    Minute,
    Hour,
    Day,
    Week,
    Month,
}

impl TimeGranularity {
    /// The name used in column origins and bin labels.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            TimeGranularity::Minute => "minute",
            TimeGranularity::Hour => "hour",
            TimeGranularity::Day => "day",
            TimeGranularity::Week => "week",
            TimeGranularity::Month => "month",
        }
    }
}

/// What was done to a column. The time shift shared by the whole table is
/// deliberately not recorded here: it is part of the release parameters, not
/// of the released description.
#[derive(Debug, Clone, PartialEq)]
pub enum Origin {
    /// The column is as it arrived.
    Raw,
    /// Values replaced by HMAC tokens under a key held by the caller.
    Pseudonymised,
    /// Time values floored to a granularity after one shared shift.
    TimeFloored { granularity: TimeGranularity },
    /// Integer values replaced by a bin index over the given edges.
    IntBinned { edges: Vec<i64> },
    /// Real values replaced by a bin index over the given edges.
    RealBinned { edges: Vec<f64> },
    /// Category values lifted through a parent map.
    CategoryLifted { levels: u32 },
}

/// One column of a schema.
#[derive(Debug, Clone)]
pub struct Column {
    pub name: String,
    pub role: Role,
    pub dtype: DType,
    /// What was done to the column so far.
    pub origin: Origin,
    /// Labels for [`DType::Category`] values, indexed by the value. Bin
    /// columns carry their bin labels here.
    pub dictionary: Vec<String>,
}

impl Column {
    /// A raw column with no dictionary.
    #[must_use]
    pub fn new(name: impl Into<String>, role: Role, dtype: DType) -> Column {
        Column {
            name: name.into(),
            role,
            dtype,
            origin: Origin::Raw,
            dictionary: Vec::new(),
        }
    }

    /// A raw category column with a dictionary.
    #[must_use]
    pub fn category(name: impl Into<String>, role: Role, dictionary: Vec<String>) -> Column {
        Column {
            name: name.into(),
            role,
            dtype: DType::Category,
            origin: Origin::Raw,
            dictionary,
        }
    }
}

/// An ordered set of columns.
#[derive(Debug, Clone)]
pub struct Schema {
    columns: Vec<Column>,
}

impl Schema {
    /// Builds a schema. Column names must be unique and non-empty.
    pub fn new(columns: Vec<Column>) -> Result<Schema, Error> {
        let mut seen: Vec<&str> = Vec::with_capacity(columns.len());
        for column in &columns {
            if column.name.is_empty() {
                return Err(Error::Schema("column names must be non-empty".into()));
            }
            if seen.contains(&column.name.as_str()) {
                return Err(Error::Schema(format!(
                    "duplicate column name `{}`",
                    column.name
                )));
            }
            seen.push(&column.name);
        }
        Ok(Schema { columns })
    }

    /// The columns, in order.
    #[must_use]
    pub fn columns(&self) -> &[Column] {
        &self.columns
    }

    /// The index of the named column.
    pub fn index_of(&self, name: &str) -> Result<usize, Error> {
        self.columns
            .iter()
            .position(|column| column.name == name)
            .ok_or_else(|| Error::Schema(format!("no column named `{name}`")))
    }

    /// The named column.
    pub fn column(&self, name: &str) -> Result<&Column, Error> {
        let index = self.index_of(name)?;
        Ok(&self.columns[index])
    }
}

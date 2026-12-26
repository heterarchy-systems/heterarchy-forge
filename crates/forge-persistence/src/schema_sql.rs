//! Comparison forms for `SQLite` schema text. Callers differ in how strict they
//! are, so each form keeps its own strictness.

/// Drop whitespace; letter case and punctuation stay significant.
pub(crate) fn normalize_sql(value: &str) -> String {
    value
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect()
}

/// Drop whitespace and ASCII letter case.
pub(crate) fn normalize_sql_ignoring_case(value: &str) -> String {
    let mut normalized = normalize_sql(value);
    normalized.make_ascii_lowercase();
    normalized
}

pub(crate) fn schema_sql_matches(actual: &str, expected: &str) -> bool {
    normalize_sql_ignoring_case(actual) == normalize_sql_ignoring_case(expected)
}

/// Collapse whitespace runs and drop a trailing semicolon, so tokens stay
/// separated.
pub(crate) fn normalize_sql_tokens(value: &str) -> String {
    value
        .trim()
        .trim_end_matches(';')
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace("( ", "(")
        .replace(" )", ")")
        .replace(" ,", ",")
}

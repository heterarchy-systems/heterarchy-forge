//! Comparison of stored `SQLite` schema text with the expected definition.

/// Whitespace and ASCII letter case are ignored: older releases stored the same
/// definition with a different layout.
pub(crate) fn schema_sql_matches(actual: &str, expected: &str) -> bool {
    normalized(actual).eq(normalized(expected))
}

fn normalized(sql: &str) -> impl Iterator<Item = char> {
    sql.chars()
        .filter(|character| !character.is_whitespace())
        .map(|character| character.to_ascii_lowercase())
}

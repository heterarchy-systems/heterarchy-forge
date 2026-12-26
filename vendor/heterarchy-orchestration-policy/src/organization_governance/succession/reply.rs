//! The two governance reply parsers. Both read the raw runner output with
//! the turn's token and never trust anything else: a statement reply is
//! exactly one fenced JSON block carrying the token; a verifier reply is
//! one `CRITERION <criterion> #<token>: met|unmet - <evidence>` line per
//! criterion, and lines carrying another token are inert.

use serde_json::{Map, Value};

use super::{CriterionJudgment, SuccessorCriterion, SuccessorStatementSections};

/// Bytes of a reply the parsers read; a longer reply is malformed.
pub const MAX_REPLY_BYTES: usize = 64 * 1024;
const CRITERION_KEYWORD: &str = "CRITERION";
const FENCE: &str = "```";

/// Why a reply is malformed: the turn ends MALFORMED. A successor turn is
/// not retried; a recall ballot turn gets its one retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyDefect {
    TooLong,
    NotOneJsonBlock,
    InvalidJson,
    InvalidShape,
    TokenMismatch,
    NoCriterionLine,
    /// A recall opinion that is empty, too long or carries control
    /// characters.
    OpinionOutOfBounds,
    /// No `BALLOT` line carries the turn's token.
    NoBallotLine,
    /// More than one `BALLOT` line carries the turn's token.
    SeveralBallotLines,
    /// The ballot line does not read as `yes|no|abstain - <reason>`.
    UnreadableBallot,
    /// A `no` or `abstain` ballot without its reason.
    ReasonMissing,
    /// A ballot reason that is too long or carries control characters.
    ReasonOutOfBounds,
}

impl ReplyDefect {
    /// The failure code recorded on the turn.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::TooLong => "REPLY_TOO_LONG",
            Self::NotOneJsonBlock => "NOT_ONE_JSON_BLOCK",
            Self::InvalidJson => "INVALID_JSON",
            Self::InvalidShape => "INVALID_SHAPE",
            Self::TokenMismatch => "TOKEN_MISMATCH",
            Self::NoCriterionLine => "NO_CRITERION_LINE",
            Self::OpinionOutOfBounds => "OPINION_OUT_OF_BOUNDS",
            Self::NoBallotLine => "NO_BALLOT_LINE",
            Self::SeveralBallotLines => "SEVERAL_BALLOT_LINES",
            Self::UnreadableBallot => "UNREADABLE_BALLOT",
            Self::ReasonMissing => "REASON_MISSING",
            Self::ReasonOutOfBounds => "REASON_OUT_OF_BOUNDS",
        }
    }
}

/// A statement reply that carried the turn's token. Citations that are not
/// UUIDs read as the nil id, which no record has, so the mechanical check
/// rejects them as bad citations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatementReply {
    pub stand: bool,
    pub decline_reason: Option<String>,
    pub sections: Option<SuccessorStatementSections>,
    pub citations: Vec<u128>,
}

/// One verifier line bound to the turn's token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CriterionReport {
    pub criterion: SuccessorCriterion,
    pub judgment: CriterionJudgment,
    pub evidence: String,
}

/// The body of the only fenced block, when it is the only one and is
/// unlabelled or labelled `json`.
pub(in crate::organization_governance) fn single_json_block(raw: &str) -> Option<String> {
    let mut blocks: Vec<(bool, Vec<&str>)> = Vec::new();
    let mut open: Option<(bool, Vec<&str>)> = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some((_, body)) = open.as_mut() {
            if trimmed == FENCE {
                blocks.extend(open.take());
            } else {
                body.push(line);
            }
        } else if let Some(label) = trimmed.strip_prefix(FENCE) {
            let label = label.trim();
            open = Some((
                label.is_empty() || label.eq_ignore_ascii_case("json"),
                Vec::new(),
            ));
        }
    }
    match (open, blocks.as_slice()) {
        (None, [(true, body)]) => Some(body.join("\n")),
        _ => None,
    }
}

/// `8-4-4-4-12` hexadecimal.
fn parse_uuid(text: &str) -> Option<u128> {
    let groups: Vec<&str> = text.split('-').collect();
    let lengths: Vec<usize> = groups.iter().map(|group| group.len()).collect();
    if lengths != [8, 4, 4, 4, 12] {
        return None;
    }
    let hex: String = groups.concat();
    if !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    u128::from_str_radix(&hex, 16).ok()
}

fn optional_text(object: &Map<String, Value>, key: &str) -> Result<Option<String>, ReplyDefect> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(ReplyDefect::InvalidShape),
    }
}

fn sections(
    object: &Map<String, Value>,
) -> Result<Option<SuccessorStatementSections>, ReplyDefect> {
    let sections = match object.get("sections") {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Object(sections)) => sections,
        Some(_) => return Err(ReplyDefect::InvalidShape),
    };
    let section = |key: &str| Ok(optional_text(sections, key)?.unwrap_or_default());
    Ok(Some(SuccessorStatementSections {
        goal: section("goal")?,
        plan: section("plan")?,
        risks: section("risks")?,
        handover: section("handover")?,
    }))
}

fn citations(object: &Map<String, Value>) -> Result<Vec<u128>, ReplyDefect> {
    match object.get("citations") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| match item {
                Value::String(text) => Ok(parse_uuid(text).unwrap_or(0)),
                _ => Err(ReplyDefect::InvalidShape),
            })
            .collect(),
        Some(_) => Err(ReplyDefect::InvalidShape),
    }
}

/// Parse a statement reply: exactly one fenced JSON object carrying
/// `token`, a boolean `stand`, and optionally `declineReason`, `sections`
/// and `citations`.
///
/// # Errors
/// The defect that makes the reply malformed.
pub fn parse_statement_reply(raw: &str, token: &str) -> Result<StatementReply, ReplyDefect> {
    if raw.len() > MAX_REPLY_BYTES {
        return Err(ReplyDefect::TooLong);
    }
    let body = single_json_block(raw).ok_or(ReplyDefect::NotOneJsonBlock)?;
    let value: Value = serde_json::from_str(&body).map_err(|_| ReplyDefect::InvalidJson)?;
    let Value::Object(object) = value else {
        return Err(ReplyDefect::InvalidShape);
    };
    let Some(Value::String(carried)) = object.get("token") else {
        return Err(ReplyDefect::InvalidShape);
    };
    if carried != token {
        return Err(ReplyDefect::TokenMismatch);
    }
    let Some(Value::Bool(stand)) = object.get("stand") else {
        return Err(ReplyDefect::InvalidShape);
    };
    Ok(StatementReply {
        stand: *stand,
        decline_reason: optional_text(&object, "declineReason")?,
        sections: sections(&object)?,
        citations: citations(&object)?,
    })
}

/// One `CRITERION` line: its token and, when the rest reads, its report.
struct CriterionLine<'a> {
    token: &'a str,
    report: Option<CriterionReport>,
}

/// Evidence is concrete when a letter or digit remains outside `<...>`
/// placeholders.
fn concrete(evidence: &str) -> bool {
    let mut depth = 0_usize;
    for character in evidence.chars() {
        match character {
            '<' => depth = depth.saturating_add(1),
            '>' if depth > 0 => depth -= 1,
            _ if depth == 0 && character.is_alphanumeric() => return true,
            _ => {}
        }
    }
    false
}

fn criterion_report(criterion: &str, verdict: &str) -> Option<CriterionReport> {
    let criterion = SuccessorCriterion::ALL
        .into_iter()
        .find(|known| known.keyword().eq_ignore_ascii_case(criterion))?;
    let word_end = verdict
        .find(|character: char| !character.is_ascii_alphabetic())
        .unwrap_or(verdict.len());
    let mut judgment = match verdict[..word_end].to_ascii_lowercase().as_str() {
        "met" => CriterionJudgment::Met,
        "unmet" => CriterionJudgment::Unmet,
        "unobserved" => CriterionJudgment::Unobserved,
        _ => return None,
    };
    let tail = verdict[word_end..].trim_start();
    let evidence = if tail.trim_end_matches(['`', ' ', '\t']).is_empty() {
        ""
    } else {
        let mut characters = tail.chars();
        match characters.next() {
            Some('-' | ':' | '\u{2013}' | '\u{2014}') => characters.as_str(),
            _ => return None,
        }
    };
    let evidence = evidence.trim().trim_end_matches('`').trim();
    if judgment == CriterionJudgment::Met && !concrete(evidence) {
        judgment = CriterionJudgment::Unobserved;
    }
    Some(CriterionReport {
        criterion,
        judgment,
        evidence: evidence.to_owned(),
    })
}

fn criterion_line(line: &str) -> Option<CriterionLine<'_>> {
    let rest = line
        .trim_start_matches([' ', '\t', '-', '*', '`'])
        .strip_prefix(CRITERION_KEYWORD)?;
    if !rest.starts_with([' ', '\t']) {
        return None;
    }
    let rest = rest.trim_start();
    let criterion_end = rest.find(char::is_whitespace)?;
    let criterion = &rest[..criterion_end];
    let rest = rest[criterion_end..].trim_start().strip_prefix('#')?;
    let token_end = rest
        .find(|character: char| !character.is_ascii_alphanumeric())
        .unwrap_or(rest.len());
    let token = &rest[..token_end];
    let report = rest[token_end..]
        .trim_start()
        .strip_prefix(':')
        .and_then(|verdict| criterion_report(criterion, verdict.trim_start()));
    Some(CriterionLine { token, report })
}

/// Parse a verifier reply: the readable lines carrying `token`, in order.
/// Lines carrying another token are dropped before judging.
///
/// # Errors
/// `NoCriterionLine` when no line carries `token`; `TooLong`.
pub fn parse_verdict_reply(raw: &str, token: &str) -> Result<Vec<CriterionReport>, ReplyDefect> {
    if raw.len() > MAX_REPLY_BYTES {
        return Err(ReplyDefect::TooLong);
    }
    let mut carried = false;
    let mut reports = Vec::new();
    for line in raw.lines().filter_map(criterion_line) {
        if line.token != token {
            continue;
        }
        carried = true;
        reports.extend(line.report);
    }
    if carried {
        Ok(reports)
    } else {
        Err(ReplyDefect::NoCriterionLine)
    }
}

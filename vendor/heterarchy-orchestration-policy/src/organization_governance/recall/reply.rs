//! The two recall reply parsers. Both read the raw runner output with the
//! turn's token and trust nothing else: an opinion reply is exactly one
//! fenced JSON block `{"token","opinion"}`; a ballot reply carries exactly
//! one `BALLOT #<token>: yes|no|abstain - <reason>` line, and lines
//! carrying another token are inert.

use serde_json::Value;

use super::super::succession::{MAX_REPLY_BYTES, ReplyDefect, bounded_text, single_json_block};
use super::{MAX_BALLOT_REASON_CHARS, MAX_OPINION_CHARS};

const BALLOT_KEYWORD: &str = "BALLOT";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecallBallotChoice {
    Yes,
    No,
    Abstain,
}

/// A ballot that carried the turn's token. `reason` is trimmed; it is
/// always present for `No` and `Abstain`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BallotReply {
    pub choice: RecallBallotChoice,
    pub reason: Option<String>,
}

/// Parse an opinion reply: exactly one fenced JSON object carrying `token`
/// and an `opinion` of 1..=`MAX_OPINION_CHARS` characters after trimming.
/// Returns the trimmed opinion.
///
/// # Errors
/// The defect that makes the reply malformed.
pub fn parse_opinion_reply(raw: &str, token: &str) -> Result<String, ReplyDefect> {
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
    let Some(Value::String(opinion)) = object.get("opinion") else {
        return Err(ReplyDefect::InvalidShape);
    };
    if !bounded_text(opinion, MAX_OPINION_CHARS) {
        return Err(ReplyDefect::OpinionOutOfBounds);
    }
    Ok(opinion.trim().to_owned())
}

/// The token and the rest of one `BALLOT #<token>` line.
fn ballot_line(line: &str) -> Option<(&str, &str)> {
    let rest = line
        .trim_start_matches([' ', '\t', '-', '*', '`', '>'])
        .strip_prefix(BALLOT_KEYWORD)?;
    let rest = rest.trim_start().strip_prefix('#')?;
    let token_end = rest
        .find(|character: char| !character.is_ascii_alphanumeric())
        .unwrap_or(rest.len());
    Some((&rest[..token_end], &rest[token_end..]))
}

fn ballot(rest: &str) -> Result<BallotReply, ReplyDefect> {
    let verdict = rest
        .trim_start()
        .strip_prefix(':')
        .ok_or(ReplyDefect::UnreadableBallot)?
        .trim_start();
    let word_end = verdict
        .find(|character: char| !character.is_ascii_alphabetic())
        .unwrap_or(verdict.len());
    let choice = match verdict[..word_end].to_ascii_lowercase().as_str() {
        "yes" => RecallBallotChoice::Yes,
        "no" => RecallBallotChoice::No,
        "abstain" => RecallBallotChoice::Abstain,
        _ => return Err(ReplyDefect::UnreadableBallot),
    };
    let tail = verdict[word_end..].trim_start();
    let reason = if tail.trim_end_matches(['`', ' ', '\t']).is_empty() {
        ""
    } else {
        let mut characters = tail.chars();
        match characters.next() {
            Some('-' | ':' | '\u{2013}' | '\u{2014}') => characters.as_str(),
            _ => return Err(ReplyDefect::UnreadableBallot),
        }
    };
    let reason = reason.trim().trim_end_matches('`').trim();
    let reason = if reason.is_empty() {
        if choice != RecallBallotChoice::Yes {
            return Err(ReplyDefect::ReasonMissing);
        }
        None
    } else if bounded_text(reason, MAX_BALLOT_REASON_CHARS) {
        Some(reason.to_owned())
    } else {
        return Err(ReplyDefect::ReasonOutOfBounds);
    };
    Ok(BallotReply { choice, reason })
}

/// Parse a ballot reply: exactly one `BALLOT` line carries `token`; lines
/// carrying another token are dropped first. Opposing or abstaining
/// requires a reason under the voter's own name.
///
/// # Errors
/// `NoBallotLine` or `SeveralBallotLines` by the count of lines carrying
/// `token`; `UnreadableBallot`, `ReasonMissing` or `ReasonOutOfBounds` for
/// the one line; `TooLong`.
pub fn parse_ballot_reply(raw: &str, token: &str) -> Result<BallotReply, ReplyDefect> {
    if raw.len() > MAX_REPLY_BYTES {
        return Err(ReplyDefect::TooLong);
    }
    let mut carried = raw
        .lines()
        .filter_map(ballot_line)
        .filter(|(carried, _)| *carried == token);
    match (carried.next(), carried.next()) {
        (None, _) => Err(ReplyDefect::NoBallotLine),
        (Some(_), Some(_)) => Err(ReplyDefect::SeveralBallotLines),
        (Some((_, rest)), None) => ballot(rest),
    }
}

//! Peer selectors: owner-assigned gang names first, then exact names, tags and
//! fingerprints for routing, and a ranked fuzzy search for people to read.

use std::str::FromStr;

use serde::Serialize;

use super::PeerRow;
use crate::{
    error_class::{CommandError, ErrorClass},
    gang_name::{GangNameBook, GangNameLookup},
    ids::NodeId,
};

/// One exact or significant local selector match in descending relevance.
#[derive(Clone, Debug, Serialize)]
pub struct PeerSelectorMatch {
    pub node_id: NodeId,
    pub score: u8,
    pub matched_by: &'static str,
    pub exact: bool,
}

/// Resolves a selector for routing: an owner-assigned gang name first, read
/// exactly, then the ordinary selectors of [`resolve_selector_from_rows`].
///
/// A gang name the owner removed, or one bound to a revoked computer, is
/// refused outright and never falls back to another computer's self-claimed
/// name, a local tag, or a fuzzy match.
///
/// # Errors
///
/// Refuses removed and revoked gang names, unknown selectors, and selectors
/// several computers match.
pub fn resolve_peer_selector(rows: &[PeerRow], book: &GangNameBook, selector: &str) -> Result<NodeId, CommandError> {
    if NodeId::from_str(selector).is_err() {
        match book.lookup(selector) {
            GangNameLookup::Bound(node_id) => return Ok(node_id),
            GangNameLookup::Revoked(_) => {
                return Err(CommandError::new(
                    ErrorClass::PeerRevoked,
                    format!(
                        "gang name {} is bound to a revoked computer; Supgang refuses to route to it",
                        selector.to_ascii_lowercase()
                    ),
                ));
            }
            GangNameLookup::Removed => {
                return Err(CommandError::new(
                    ErrorClass::GangNameRemoved,
                    format!(
                        "gang name {} was removed by the owner; Supgang refuses it rather than matching another computer's name or tag",
                        selector.to_ascii_lowercase()
                    ),
                ));
            }
            GangNameLookup::Unknown => {}
        }
    }
    resolve_selector_from_rows(rows, selector)
}

/// Resolves a node ID, fingerprint, exact tag, or exact device name, then a
/// unique significant fuzzy match. Several matches fail closed.
pub fn resolve_selector_from_rows(rows: &[PeerRow], selector: &str) -> Result<NodeId, CommandError> {
    let candidates = selector_matches_from_rows(rows, selector)?;
    match candidates.as_slice() {
        [selected] => Ok(selected.node_id),
        [] => Err(CommandError::new(ErrorClass::PeerUnknown, NO_SIGNIFICANT_MATCH)),
        _ => Err(CommandError::new(
            ErrorClass::SelectorAmbiguous,
            format!(
                "{} peers match; run `supgang {selector}` to inspect them, then use a gang name, tag, or fingerprint",
                candidates.len()
            ),
        )),
    }
}

/// What a selector that matches no known computer is told.
pub const NO_SIGNIFICANT_MATCH: &str = "no known peer significantly matches that name, tag, or fingerprint";

/// Returns every exact match, or every significantly ranked fuzzy match. A
/// fuzzy match to a revoked computer counts only if no current one matches.
pub fn selector_matches_from_rows(rows: &[PeerRow], selector: &str) -> Result<Vec<PeerSelectorMatch>, CommandError> {
    if let Ok(node_id) = NodeId::from_str(selector) {
        return rows
            .iter()
            .any(|row| row.node_id == node_id.to_string())
            .then_some(vec![PeerSelectorMatch {
                node_id,
                score: 100,
                matched_by: "node-id",
                exact: true,
            }])
            .ok_or_else(|| CommandError::new(ErrorClass::PeerUnknown, "no known peer matches that node ID"));
    }
    if selector.len() < 2 || selector.len() > crate::profile::MAX_PEER_NAME_BYTES || !selector.is_ascii() {
        return Err(CommandError::new(
            ErrorClass::SelectorInvalid,
            "peer selector must be 2 through 63 ASCII characters, or a full node ID",
        ));
    }
    let normalized = selector.to_ascii_lowercase();
    let gang_named = rows
        .iter()
        .filter(|row| row.gang_name.as_deref() == Some(normalized.as_str()))
        .filter_map(|row| {
            Some(PeerSelectorMatch {
                node_id: NodeId::from_str(&row.node_id).ok()?,
                score: 100,
                matched_by: "gang-name",
                exact: true,
            })
        })
        .collect::<Vec<_>>();
    if !gang_named.is_empty() {
        return Ok(gang_named);
    }
    let mut exact_tags = rows
        .iter()
        .filter(|row| row.tags.iter().any(|tag| tag.eq_ignore_ascii_case(selector)))
        .filter_map(|row| {
            Some(PeerSelectorMatch {
                node_id: NodeId::from_str(&row.node_id).ok()?,
                score: 100,
                matched_by: "tag",
                exact: true,
            })
        })
        .collect::<Vec<_>>();
    if !exact_tags.is_empty() {
        sort_selector_matches(&mut exact_tags, rows);
        return Ok(exact_tags);
    }
    let mut exact = rows
        .iter()
        .filter_map(|row| exact_match(row, selector, &normalized))
        .collect::<Vec<_>>();
    if !exact.is_empty() {
        sort_selector_matches(&mut exact, rows);
        return Ok(exact);
    }
    let mut fuzzy = rows
        .iter()
        .filter_map(|row| Some((row.status == "revoked", fuzzy_match(row, &normalized)?)))
        .collect::<Vec<_>>();
    // A revoked computer cannot be reached, so a loose match to it does not
    // make a current one ambiguous. Alone, it still matches and is refused.
    if fuzzy.iter().any(|(revoked, _)| !revoked) {
        fuzzy.retain(|(revoked, _)| !revoked);
    }
    let mut fuzzy = fuzzy.into_iter().map(|(_, found)| found).collect::<Vec<_>>();
    sort_selector_matches(&mut fuzzy, rows);
    Ok(fuzzy)
}

fn exact_match(row: &PeerRow, selector: &str, normalized: &str) -> Option<PeerSelectorMatch> {
    let (matched_by, matches) = if row.name.eq_ignore_ascii_case(selector) {
        ("name", true)
    } else {
        (
            "fingerprint",
            selector.len() >= 8 && row.node_id.starts_with(normalized),
        )
    };
    if !matches {
        return None;
    }
    Some(PeerSelectorMatch {
        node_id: NodeId::from_str(&row.node_id).ok()?,
        score: 100,
        matched_by,
        exact: true,
    })
}

fn fuzzy_match(row: &PeerRow, normalized: &str) -> Option<PeerSelectorMatch> {
    let name = fuzzy_text_score(&row.name.to_ascii_lowercase(), normalized).map(|score| (score, "name"));
    let tag = row
        .tags
        .iter()
        .filter_map(|tag| fuzzy_text_score(&tag.to_ascii_lowercase(), normalized))
        .max()
        .map(|score| (score, "tag"));
    let (score, matched_by) = match (name, tag) {
        (Some(name), Some(tag)) => {
            if tag.0 >= name.0 {
                tag
            } else {
                name
            }
        }
        (Some(value), None) | (None, Some(value)) => value,
        (None, None) => return None,
    };
    Some(PeerSelectorMatch {
        node_id: NodeId::from_str(&row.node_id).ok()?,
        score,
        matched_by,
        exact: false,
    })
}

fn fuzzy_text_score(candidate: &str, query: &str) -> Option<u8> {
    if candidate.starts_with(query) {
        return Some(95_u8.saturating_sub(length_penalty(candidate, query)));
    }
    if query.len() >= 3
        && let Some(position) = candidate.find(query)
    {
        return Some(85_u8.saturating_sub(u8::try_from(position).unwrap_or(u8::MAX).min(10)));
    }
    let maximum_distance = match query.len() {
        0..=4 => 1,
        5..=8 => 2,
        _ => 3,
    };
    let distance = bounded_edit_distance(candidate.as_bytes(), query.as_bytes(), maximum_distance)?;
    Some(
        75_u8
            .saturating_sub(u8::try_from(distance).unwrap_or(u8::MAX).saturating_mul(10))
            .saturating_sub(length_penalty(candidate, query)),
    )
}

fn length_penalty(candidate: &str, query: &str) -> u8 {
    u8::try_from(candidate.len().abs_diff(query.len()))
        .unwrap_or(u8::MAX)
        .min(15)
}

fn bounded_edit_distance(left: &[u8], right: &[u8], maximum: usize) -> Option<usize> {
    if left.len().abs_diff(right.len()) > maximum {
        return None;
    }
    let mut previous = (0..=right.len()).collect::<Vec<_>>();
    let mut current = vec![0; right.len().saturating_add(1)];
    for (left_index, left_byte) in left.iter().enumerate() {
        let first = left_index.saturating_add(1);
        *current.first_mut()? = first;
        let mut row_minimum = first;
        for (right_index, right_byte) in right.iter().enumerate() {
            let next_index = right_index.saturating_add(1);
            let substitution = previous
                .get(right_index)?
                .saturating_add(usize::from(left_byte != right_byte));
            let insertion = current.get(right_index)?.saturating_add(1);
            let deletion = previous.get(next_index)?.saturating_add(1);
            let next = substitution.min(insertion).min(deletion);
            *current.get_mut(next_index)? = next;
            row_minimum = row_minimum.min(next);
        }
        if row_minimum > maximum {
            return None;
        }
        core::mem::swap(&mut previous, &mut current);
    }
    let distance = *previous.get(right.len())?;
    (distance <= maximum).then_some(distance)
}

fn sort_selector_matches(matches: &mut [PeerSelectorMatch], rows: &[PeerRow]) {
    matches.sort_by(|left, right| {
        right.score.cmp(&left.score).then_with(|| {
            let left_name = rows
                .iter()
                .find(|row| row.node_id == left.node_id.to_string())
                .map_or("", |row| row.name.as_str());
            let right_name = rows
                .iter()
                .find(|row| row.node_id == right.node_id.to_string())
                .map_or("", |row| row.name.as_str());
            left_name
                .to_ascii_lowercase()
                .cmp(&right_name.to_ascii_lowercase())
                .then_with(|| left.node_id.cmp(&right.node_id))
        })
    });
}

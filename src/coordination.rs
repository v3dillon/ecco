//! Generic work coordination, evaluated only from signed thread messages.

use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;

use crate::client;
use crate::envelope::{self, Envelope, Kind, Receipt, Stored};
use crate::identity::Identity;
use crate::session::{self, SendRequest};
use crate::wire;

pub const DEFAULT_TTL_SECONDS: u64 = 1800;
pub const MAX_TTL_SECONDS: u64 = 24 * 60 * 60;

#[derive(Debug)]
pub enum CoordinationError {
    ClaimLost(Box<WorkStatus>),
    Other(String),
}

impl From<String> for CoordinationError {
    fn from(message: String) -> Self {
        CoordinationError::Other(message)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActiveClaim {
    pub branch: Option<String>,
    pub claim_id: String,
    pub expires_at: u64,
    pub from: String,
    pub round_after: Option<String>,
    pub text: Option<String>,
    pub tseq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum WorkStatus {
    Claimed { about: String, active: ActiveClaim },
    Unclaimed { about: String },
}

impl WorkStatus {
    fn active(&self) -> Option<&ActiveClaim> {
        match self {
            WorkStatus::Claimed { active, .. } => Some(active),
            WorkStatus::Unclaimed { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimResult {
    pub about: String,
    pub claim: ActiveClaim,
    pub receipt: Receipt,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ReleaseResult {
    Unclaimed {
        about: String,
        claim_id: Option<String>,
    },
    OwnedByOther {
        about: String,
        claim_id: String,
    },
    Released {
        about: String,
        claim_id: String,
        receipt: Receipt,
    },
}

#[derive(Debug, Deserialize)]
struct ClaimBody {
    claim_id: String,
    #[serde(default)]
    after: Option<String>,
    ttl_seconds: u64,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    renewal_of: Option<String>,
}

enum RoundState {
    Empty,
    Claimed(ActiveClaim),
    Released { round_after: Option<String> },
}

/// Evaluate messages in verified relay thread-sequence order. The first claim
/// in a round is the permanent winner of that round; it is never promoted from
/// a losing claim. Only the winner's sender can renew or release it.
fn evaluate(about: &str, messages: &[Stored], now: u64) -> Result<WorkStatus, String> {
    let mut ordered: Vec<&Stored> = messages.iter().collect();
    ordered.sort_by_key(|s| s.tseq);
    let mut state = RoundState::Empty;
    for stored in ordered {
        stored.env.verify()?;
        if stored.env.about != about {
            return Err("coordination message belongs to a different thread".into());
        }
        if let Some(body) = parse_claim(stored) {
            if !(1..=MAX_TTL_SECONDS).contains(&body.ttl_seconds) {
                continue;
            }
            let make_claim = |body: ClaimBody| ActiveClaim {
                branch: body.branch,
                claim_id: body.claim_id,
                expires_at: stored.received_at.saturating_add(body.ttl_seconds),
                from: stored.env.from.clone(),
                round_after: body.after,
                text: body.text,
                tseq: stored.tseq,
            };
            state = match state {
                RoundState::Empty if body.renewal_of.is_none() => {
                    RoundState::Claimed(make_claim(body))
                }
                RoundState::Claimed(mut w)
                    if stored.received_at < w.expires_at
                        && body.after == w.round_after
                        && stored.env.from == w.from
                        && body.claim_id == w.claim_id
                        && body.renewal_of.as_deref() == Some(w.claim_id.as_str()) =>
                {
                    w.expires_at = stored.received_at.saturating_add(body.ttl_seconds);
                    w.branch = body.branch.or(w.branch);
                    w.text = body.text.or(w.text);
                    RoundState::Claimed(w)
                }
                RoundState::Claimed(w)
                    if body.renewal_of.is_none()
                        && body.after != w.round_after
                        && w.expires_at <= stored.received_at =>
                {
                    RoundState::Claimed(make_claim(body))
                }
                RoundState::Released { round_after }
                    if body.renewal_of.is_none() && body.after != round_after =>
                {
                    RoundState::Claimed(make_claim(body))
                }
                other => other,
            };
        } else if stored.env.kind == Kind::Release {
            if let RoundState::Claimed(w) = &state {
                let claim = stored.env.body.get("claim_id").and_then(Value::as_str);
                if stored.env.from == w.from && claim == Some(w.claim_id.as_str()) {
                    state = RoundState::Released {
                        round_after: w.round_after.clone(),
                    };
                }
            }
        }
    }
    Ok(match state {
        RoundState::Claimed(active) if active.expires_at > now => WorkStatus::Claimed {
            about: about.into(),
            active,
        },
        _ => WorkStatus::Unclaimed {
            about: about.into(),
        },
    })
}

fn parse_claim(stored: &Stored) -> Option<ClaimBody> {
    (stored.env.kind == Kind::Claim)
        .then(|| serde_json::from_value(stored.env.body.clone()).ok())
        .flatten()
}

pub fn status(id: &Identity, about: &str) -> Result<WorkStatus, String> {
    let messages = verified_thread(id, about)?;
    evaluate(about, &messages, envelope::now())
}

pub fn claim(
    home: &Path,
    id: &Identity,
    about: &str,
    to: Vec<String>,
    branch: Option<String>,
    ttl_seconds: u64,
    text: Option<String>,
) -> Result<ClaimResult, CoordinationError> {
    validate_ttl(ttl_seconds)?;
    validate_recipients(id, &to)?;
    let messages = verified_thread(id, about)?;
    let current = evaluate(about, &messages, envelope::now())?;
    if let Some(active) = current.active().cloned() {
        if active.from != id.addr() {
            return Err(CoordinationError::ClaimLost(Box::new(current)));
        }
        return send_claim(
            home,
            id,
            about,
            to,
            branch,
            ttl_seconds,
            text,
            active.round_after,
            active.claim_id.clone(),
            Some(active.claim_id),
        );
    }
    let after = messages
        .iter()
        .max_by_key(|s| s.tseq)
        .map(|s| s.env.id.clone());
    let mut bytes = [0_u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    send_claim(
        home,
        id,
        about,
        to,
        branch,
        ttl_seconds,
        text,
        after,
        format!("claim:{}", hex::encode(bytes)),
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn send_claim(
    home: &Path,
    id: &Identity,
    about: &str,
    to: Vec<String>,
    branch: Option<String>,
    ttl_seconds: u64,
    text: Option<String>,
    after: Option<String>,
    claim_id: String,
    renewal_of: Option<String>,
) -> Result<ClaimResult, CoordinationError> {
    let body = json!({
        "after": after,
        "branch": branch,
        "claim_id": claim_id,
        "renewal_of": renewal_of,
        "text": text,
        "ttl_seconds": ttl_seconds
    });
    let (env, receipt) = session::send(
        home,
        id,
        SendRequest {
            about: about.into(),
            kind: Kind::Claim,
            body,
            to,
            encrypt: false,
            key: None,
        },
    )?;
    let messages = verified_thread(id, about)?;
    bind_receipt(&receipt, &env, about, &messages)?;
    let status = evaluate(about, &messages, envelope::now())?;
    match &status {
        WorkStatus::Claimed { active, .. }
            if active.claim_id == claim_id && active.from == id.addr() =>
        {
            Ok(ClaimResult {
                about: about.into(),
                claim: active.clone(),
                receipt,
            })
        }
        _ => Err(CoordinationError::ClaimLost(Box::new(status))),
    }
}

pub fn release(
    home: &Path,
    id: &Identity,
    about: &str,
    claim_id: Option<String>,
) -> Result<ReleaseResult, String> {
    let current = status(id, about)?;
    let Some(active) = current.active().cloned() else {
        return Ok(ReleaseResult::Unclaimed {
            about: about.into(),
            claim_id,
        });
    };
    if active.from != id.addr() {
        return Ok(ReleaseResult::OwnedByOther {
            about: about.into(),
            claim_id: active.claim_id,
        });
    }
    if claim_id.as_ref().is_some_and(|c| c != &active.claim_id) {
        return Err("claim does not match the active owner claim".into());
    }
    let target = active.claim_id;
    let (env, receipt) = session::send(
        home,
        id,
        SendRequest {
            about: about.into(),
            kind: Kind::Release,
            body: json!({ "claim_id": target }),
            to: Vec::new(),
            encrypt: false,
            key: None,
        },
    )?;
    let messages = verified_thread(id, about)?;
    bind_receipt(&receipt, &env, about, &messages)?;
    Ok(ReleaseResult::Released {
        about: about.into(),
        claim_id: target,
        receipt,
    })
}

fn verified_thread(id: &Identity, about: &str) -> Result<Vec<Stored>, String> {
    let messages = client::thread(id, about)?;
    for stored in &messages {
        if stored.env.about != about {
            return Err("relay returned an envelope from a different thread".into());
        }
    }
    Ok(messages)
}

fn bind_receipt(
    receipt: &Receipt,
    env: &Envelope,
    about: &str,
    messages: &[Stored],
) -> Result<(), String> {
    let accepted = messages.iter().any(|stored| {
        stored.gseq == receipt.gseq
            && stored.tseq == receipt.tseq
            && stored.received_at == receipt.received_at
            && stored.env.id == receipt.id
            && stored.env.id == env.id
            && stored.env.about == about
    });
    accepted
        .then_some(())
        .ok_or_else(|| "relay receipt does not match the fetched stored row".into())
}

fn validate_recipients(id: &Identity, to: &[String]) -> Result<(), String> {
    let own_authority = id.authority();
    for addr in to {
        let (_, authority) = wire::parse_addr(addr)?;
        if authority != own_authority {
            return Err(format!(
                "work claim recipient '{addr}' is not on thread relay '{own_authority}'"
            ));
        }
    }
    Ok(())
}

fn validate_ttl(ttl_seconds: u64) -> Result<(), String> {
    if (1..=MAX_TTL_SECONDS).contains(&ttl_seconds) {
        Ok(())
    } else {
        Err(format!(
            "ttl_seconds must be between 1 and {MAX_TTL_SECONDS}"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use proptest::strategy::Strategy;
    use rand::rngs::OsRng;

    fn msg(key: &SigningKey, from: &str, kind: Kind, body: Value, tseq: u64, at: u64) -> Stored {
        Stored {
            gseq: tseq,
            tseq,
            received_at: at,
            env: Envelope::seal(
                "gh:owner/repo/issue/123".into(),
                body,
                from.into(),
                kind,
                vec![],
                vec![],
                1,
                key,
            ),
        }
    }

    fn claim(key: &SigningKey, from: &str, id: &str, tseq: u64, at: u64) -> Stored {
        msg(
            key,
            from,
            Kind::Claim,
            json!({"after":null,"branch":null,"claim_id":id,"renewal_of":null,"text":null,"ttl_seconds":10}),
            tseq,
            at,
        )
    }

    #[test]
    fn lowest_tseq_wins_and_loser_never_promotes() {
        let (a, b) = (
            SigningKey::generate(&mut OsRng),
            SigningKey::generate(&mut OsRng),
        );
        let mut messages = vec![claim(&b, "b@x", "b", 2, 100), claim(&a, "a@x", "a", 1, 100)];
        assert_eq!(
            evaluate("gh:owner/repo/issue/123", &messages, 101)
                .unwrap()
                .active()
                .unwrap()
                .claim_id,
            "a"
        );
        messages.push(msg(
            &a,
            "a@x",
            Kind::Release,
            json!({"claim_id":"a"}),
            3,
            102,
        ));
        assert!(evaluate("gh:owner/repo/issue/123", &messages, 103)
            .unwrap()
            .active()
            .is_none());
    }

    #[test]
    fn only_owner_releases() {
        let (a, b) = (
            SigningKey::generate(&mut OsRng),
            SigningKey::generate(&mut OsRng),
        );
        let messages = vec![
            claim(&a, "a@x", "a", 1, 100),
            msg(&b, "b@x", Kind::Release, json!({"claim_id":"a"}), 2, 101),
        ];
        assert!(evaluate("gh:owner/repo/issue/123", &messages, 102)
            .unwrap()
            .active()
            .is_some());
    }

    #[test]
    fn expiry_uses_received_at_and_owner_can_renew() {
        let a = SigningKey::generate(&mut OsRng);
        let mut messages = vec![claim(&a, "a@x", "a", 1, 100)];
        assert!(evaluate("gh:owner/repo/issue/123", &messages, 110)
            .unwrap()
            .active()
            .is_none());
        messages.push(msg(&a, "a@x", Kind::Claim, json!({"after":null,"branch":null,"claim_id":"a","renewal_of":"a","text":null,"ttl_seconds":20}), 2, 105));
        assert_eq!(
            evaluate("gh:owner/repo/issue/123", &messages, 110)
                .unwrap()
                .active()
                .unwrap()
                .expires_at,
            125
        );
    }

    #[test]
    fn late_old_round_renewal_cannot_replace_a_new_round() {
        let (a, b) = (
            SigningKey::generate(&mut OsRng),
            SigningKey::generate(&mut OsRng),
        );
        let mut messages = vec![claim(&a, "a@x", "a", 1, 100)];
        messages.push(msg(
            &b,
            "b@x",
            Kind::Claim,
            json!({"after":"head-2","branch":null,"claim_id":"b","renewal_of":null,"text":null,"ttl_seconds":20}),
            2,
            111,
        ));
        messages.push(msg(
            &a,
            "a@x",
            Kind::Claim,
            json!({"after":null,"branch":null,"claim_id":"a","renewal_of":"a","text":null,"ttl_seconds":100}),
            3,
            112,
        ));
        assert_eq!(
            evaluate("gh:owner/repo/issue/123", &messages, 113)
                .unwrap()
                .active()
                .unwrap()
                .claim_id,
            "b"
        );
    }

    #[test]
    fn expired_claim_cannot_be_renewed() {
        let a = SigningKey::generate(&mut OsRng);
        let messages = vec![
            claim(&a, "a@x", "a", 1, 100),
            msg(
                &a,
                "a@x",
                Kind::Claim,
                json!({"after":null,"branch":null,"claim_id":"a","renewal_of":"a","text":null,"ttl_seconds":20}),
                2,
                110,
            ),
        ];
        assert!(evaluate("gh:owner/repo/issue/123", &messages, 111)
            .unwrap()
            .active()
            .is_none());
    }

    #[test]
    fn invalid_ttls_are_ignored() {
        let a = SigningKey::generate(&mut OsRng);
        for ttl in [0, MAX_TTL_SECONDS + 1, u64::MAX] {
            let messages = vec![msg(
                &a,
                "a@x",
                Kind::Claim,
                json!({"after":null,"claim_id":"a","ttl_seconds":ttl}),
                1,
                100,
            )];
            assert!(evaluate("gh:owner/repo/issue/123", &messages, 101)
                .unwrap()
                .active()
                .is_none());
        }
        assert!(validate_ttl(0).is_err());
        assert!(validate_ttl(MAX_TTL_SECONDS + 1).is_err());
        assert!(validate_ttl(MAX_TTL_SECONDS).is_ok());
    }

    #[test]
    fn a_new_round_starts_after_release_and_after_expiry() {
        let (a, b) = (
            SigningKey::generate(&mut OsRng),
            SigningKey::generate(&mut OsRng),
        );
        let released = vec![
            claim(&a, "a@x", "a", 1, 100),
            msg(&a, "a@x", Kind::Release, json!({"claim_id":"a"}), 2, 101),
            msg(
                &b,
                "b@x",
                Kind::Claim,
                json!({"after":"release-id","claim_id":"b","ttl_seconds":10}),
                3,
                102,
            ),
        ];
        assert_eq!(
            evaluate("gh:owner/repo/issue/123", &released, 103)
                .unwrap()
                .active()
                .unwrap()
                .claim_id,
            "b"
        );
        let expired = vec![
            claim(&a, "a@x", "a", 1, 100),
            msg(
                &b,
                "b@x",
                Kind::Claim,
                json!({"after":"expired-head","claim_id":"b","ttl_seconds":10}),
                2,
                110,
            ),
        ];
        assert_eq!(
            evaluate("gh:owner/repo/issue/123", &expired, 111)
                .unwrap()
                .active()
                .unwrap()
                .claim_id,
            "b"
        );
    }

    #[test]
    fn all_claim_recipients_must_share_the_home_relay() {
        let id = Identity::generate("alice", "https://relay.example", None);
        assert!(validate_recipients(&id, &["bob@relay.example".into()]).is_ok());
        assert!(validate_recipients(&id, &["bob@other.example".into()]).is_err());
        assert!(validate_recipients(&id, &[]).is_ok());
    }

    #[derive(Debug, Clone)]
    enum Op {
        Claim {
            actor: usize,
            claim_id: u8,
            round: Option<u8>,
            ttl: u64,
            dt: u64,
        },
        Renew {
            actor: usize,
            claim_id: u8,
            round: Option<u8>,
            ttl: u64,
            dt: u64,
        },
        Release {
            actor: usize,
            claim_id: u8,
            dt: u64,
        },
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
        #[test]
        fn coordination_invariants_hold_over_arbitrary_histories(
            ops in proptest::collection::vec(
                proptest::prop_oneof![
                    (0usize..3, 0u8..4, proptest::option::of(0u8..3), 0u64..120, 0u64..30)
                        .prop_map(|(actor, claim_id, round, ttl, dt)| Op::Claim { actor, claim_id, round, ttl, dt }),
                    (0usize..3, 0u8..4, proptest::option::of(0u8..3), 0u64..120, 0u64..30)
                        .prop_map(|(actor, claim_id, round, ttl, dt)| Op::Renew { actor, claim_id, round, ttl, dt }),
                    (0usize..3, 0u8..4, 0u64..30)
                        .prop_map(|(actor, claim_id, dt)| Op::Release { actor, claim_id, dt }),
                ],
                0..16
            ),
            eval_offset in 0u64..60,
        ) {
            let keys = [
                SigningKey::from_bytes(&[1u8; 32]),
                SigningKey::from_bytes(&[2u8; 32]),
                SigningKey::from_bytes(&[3u8; 32]),
            ];
            let addrs = ["a@x", "b@x", "c@x"];
            let mut now = 1000u64;
            let mut msgs = Vec::new();
            let mut winner: Option<(String, String, Option<String>, u64, bool)> = None;

            for (idx, op) in ops.iter().enumerate() {
                let tseq = (idx + 1) as u64;
                match *op {
                    Op::Claim { actor, claim_id, round, ttl, dt } => {
                        now += dt;
                        let after = round.map(|r| format!("r{r}"));
                        let cid = format!("c{claim_id}");
                        msgs.push(msg(
                            &keys[actor],
                            addrs[actor],
                            Kind::Claim,
                            json!({"after": after, "claim_id": cid, "renewal_of": null, "ttl_seconds": ttl}),
                            tseq,
                            now,
                        ));
                        if (1..=MAX_TTL_SECONDS).contains(&ttl) {
                            let can_take = match &winner {
                                None => true,
                                Some((_, _, w_round, w_exp, w_rel)) => {
                                    after != *w_round && (*w_rel || *w_exp <= now)
                                }
                            };
                            if can_take {
                                winner = Some((addrs[actor].into(), cid, after, now + ttl, false));
                            }
                        }
                    }
                    Op::Renew { actor, claim_id, round, ttl, dt } => {
                        now += dt;
                        let after = round.map(|r| format!("r{r}"));
                        let cid = format!("c{claim_id}");
                        msgs.push(msg(
                            &keys[actor],
                            addrs[actor],
                            Kind::Claim,
                            json!({"after": after, "claim_id": cid, "renewal_of": cid, "ttl_seconds": ttl}),
                            tseq,
                            now,
                        ));
                        if (1..=MAX_TTL_SECONDS).contains(&ttl) {
                            if let Some((w_from, w_cid, w_round, w_exp, w_rel)) = &mut winner {
                                if !*w_rel && now < *w_exp && *w_from == addrs[actor] && *w_cid == cid && *w_round == after {
                                    *w_exp = now + ttl;
                                }
                            }
                        }
                    }
                    Op::Release { actor, claim_id, dt } => {
                        now += dt;
                        let cid = format!("c{claim_id}");
                        msgs.push(msg(
                            &keys[actor],
                            addrs[actor],
                            Kind::Release,
                            json!({"claim_id": cid}),
                            tseq,
                            now,
                        ));
                        if let Some((w_from, w_cid, _, _, w_rel)) = &mut winner {
                            if *w_from == addrs[actor] && *w_cid == cid {
                                *w_rel = true;
                            }
                        }
                    }
                }
            }

            // Reversed arrival order must evaluate identically because tseq defines total order.
            let mut reversed = msgs.clone();
            reversed.reverse();
            let eval_at = now + eval_offset;
            let got = evaluate("gh:owner/repo/issue/123", &msgs, eval_at).unwrap();
            let got_rev = evaluate("gh:owner/repo/issue/123", &reversed, eval_at).unwrap();
            proptest::prop_assert_eq!(&got, &got_rev);

            let expected = winner.filter(|(_, _, _, exp, rel)| !*rel && *exp > eval_at);
            match (got.active(), expected) {
                (Some(a), Some((from, cid, round, exp, _))) => {
                    proptest::prop_assert_eq!(&a.from, &from);
                    proptest::prop_assert_eq!(&a.claim_id, &cid);
                    proptest::prop_assert_eq!(&a.round_after, &round);
                    proptest::prop_assert_eq!(a.expires_at, exp);
                }
                (None, None) => {}
                (g, e) => proptest::prop_assert!(false, "divergence: got={g:?}, expected={e:?}"),
            }
        }
    }
}

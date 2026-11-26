//! Verdicts by quorum: several analysts vote, the majority decides.
//!
//! `POST /cases/:id/verdict` records one analyst's vote for the case's current review round
//! (`case_votes`). A vote is final: an analyst votes once per round. After each vote [`tally`]
//! decides:
//!
//! * a verdict with a majority of the quorum (`quorum / 2 + 1`) closes the case with it, as soon
//!   as that many analysts agree — with a quorum of 3, two agreeing votes;
//! * when the whole quorum has voted without a majority — only possible when the votes split
//!   three ways, since the quorum is odd — the case closes as UNDETERMINED with basis
//!   `NO_MAJORITY`. This is never declared before every member of the quorum has voted;
//! * otherwise the case stays open and nothing is announced.
//!
//! The quorum is `VERDICT_QUORUM` (odd, 3..=9, default 3): a single analyst's mistake must not be
//! able to decide a case, so configurations below three are refused. (`tally` itself also works
//! for a quorum of 1, which the tests of unrelated features use to close a case with one vote.)

use std::collections::BTreeMap;

use crate::domain::CaseVerdict;

/// Smallest `VERDICT_QUORUM` accepted: fewer than three analysts cannot outvote one mistake.
pub const MIN_QUORUM: u32 = 3;
/// `VERDICT_QUORUM` when unset.
pub const DEFAULT_QUORUM: u32 = MIN_QUORUM;
/// Upper bound for `VERDICT_QUORUM`; more reviewers than this is a misconfiguration.
pub const MAX_QUORUM: u32 = 9;

/// Votes one verdict needs to close the case.
pub fn majority(quorum: u32) -> u32 {
    quorum / 2 + 1
}

/// Checks a `VERDICT_QUORUM` value. Odd, so that two-way splits always produce a majority.
pub fn validate(quorum: u32) -> Result<u32, String> {
    if !(MIN_QUORUM..=MAX_QUORUM).contains(&quorum) || quorum.is_multiple_of(2) {
        return Err(format!(
            "VERDICT_QUORUM must be an odd number between {MIN_QUORUM} and {MAX_QUORUM}"
        ));
    }
    Ok(quorum)
}

/// How a closed case's verdict was reached (`cases.verdict_basis`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Basis {
    Majority,
    NoMajority,
}

impl Basis {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Majority => "MAJORITY",
            Self::NoMajority => "NO_MAJORITY",
        }
    }
}

/// Votes per verdict in a round, in a fixed order (TRUE_POSITIVE, FALSE_POSITIVE, UNDETERMINED).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tally {
    pub true_positive: u32,
    pub false_positive: u32,
    pub undetermined: u32,
}

impl Tally {
    pub fn of(votes: &[CaseVerdict]) -> Self {
        let mut t = Self::default();
        for v in votes {
            match v {
                CaseVerdict::TruePositive => t.true_positive += 1,
                CaseVerdict::FalsePositive => t.false_positive += 1,
                CaseVerdict::Undetermined => t.undetermined += 1,
            }
        }
        t
    }

    pub fn cast(&self) -> u32 {
        self.true_positive + self.false_positive + self.undetermined
    }

    fn get(&self, v: CaseVerdict) -> u32 {
        match v {
            CaseVerdict::TruePositive => self.true_positive,
            CaseVerdict::FalsePositive => self.false_positive,
            CaseVerdict::Undetermined => self.undetermined,
        }
    }

    pub fn to_json(self) -> serde_json::Value {
        serde_json::json!({
            "TRUE_POSITIVE": self.true_positive,
            "FALSE_POSITIVE": self.false_positive,
            "UNDETERMINED": self.undetermined,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Not decided yet. `remaining` = votes until the quorum is full (it closes earlier when a
    /// majority agrees before that).
    Pending {
        cast: u32,
        remaining: u32,
    },
    Decided {
        verdict: CaseVerdict,
        basis: Basis,
    },
}

/// Decides a round from its votes: a majority closes it at once, the lack of one only when the
/// whole quorum has voted.
pub fn tally(votes: &[CaseVerdict], quorum: u32) -> Outcome {
    let t = Tally::of(votes);
    let need = majority(quorum);
    for v in [
        CaseVerdict::TruePositive,
        CaseVerdict::FalsePositive,
        CaseVerdict::Undetermined,
    ] {
        if t.get(v) >= need {
            return Outcome::Decided {
                verdict: v,
                basis: Basis::Majority,
            };
        }
    }
    if t.cast() >= quorum {
        return Outcome::Decided {
            verdict: CaseVerdict::Undetermined,
            basis: Basis::NoMajority,
        };
    }
    Outcome::Pending {
        cast: t.cast(),
        remaining: quorum - t.cast(),
    }
}

/// Merges the per-signal feedback of a round's votes: for each rule, the judgement more voters
/// gave wins; a tie leaves the rule unjudged (the analysts did not agree on it either).
pub fn merge_feedback<'a>(
    votes: impl IntoIterator<Item = &'a BTreeMap<String, String>>,
) -> BTreeMap<String, String> {
    let mut counts: BTreeMap<&str, (u32, u32)> = BTreeMap::new();
    for fb in votes {
        for (rule, judgement) in fb {
            let c = counts.entry(rule.as_str()).or_default();
            match judgement.as_str() {
                "CORRECT" => c.0 += 1,
                "WRONG" => c.1 += 1,
                _ => {}
            }
        }
    }
    counts
        .into_iter()
        .filter_map(|(rule, (correct, wrong))| {
            let j = match correct.cmp(&wrong) {
                std::cmp::Ordering::Greater => "CORRECT",
                std::cmp::Ordering::Less => "WRONG",
                std::cmp::Ordering::Equal => return None,
            };
            Some((rule.to_string(), j.to_string()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use CaseVerdict::{FalsePositive as FP, TruePositive as TP, Undetermined as UN};

    #[test]
    fn majority_is_half_plus_one() {
        assert_eq!(
            [1, 3, 5, 7].map(majority),
            [1, 2, 3, 4],
            "quorum / 2 + 1 with integer division"
        );
    }

    #[test]
    fn only_odd_quorums_from_three_up_to_the_limit_are_accepted() {
        for q in [3, 5, 7, 9] {
            assert_eq!(validate(q), Ok(q));
        }
        // 1 is odd but a single analyst deciding is exactly what the quorum exists to prevent
        for q in [0, 1, 2, 4, 10, 11] {
            assert!(validate(q).is_err(), "{q}");
        }
    }

    #[test]
    fn a_quorum_of_one_decides_on_the_first_vote() {
        for v in [TP, FP, UN] {
            assert_eq!(
                tally(&[v], 1),
                Outcome::Decided {
                    verdict: v,
                    basis: Basis::Majority
                }
            );
        }
    }

    #[test]
    fn two_to_one_closes_with_the_majority() {
        assert_eq!(
            tally(&[TP, FP, TP], 3),
            Outcome::Decided {
                verdict: TP,
                basis: Basis::Majority
            }
        );
    }

    #[test]
    fn a_majority_closes_without_waiting_for_the_rest_of_the_quorum() {
        assert_eq!(
            tally(&[FP, FP], 3),
            Outcome::Decided {
                verdict: FP,
                basis: Basis::Majority
            }
        );
        assert_eq!(
            tally(&[TP, FP, TP, TP], 5),
            Outcome::Decided {
                verdict: TP,
                basis: Basis::Majority
            }
        );
        // one short of a majority is not enough
        assert_eq!(
            tally(&[TP, TP], 5),
            Outcome::Pending {
                cast: 2,
                remaining: 3
            }
        );
    }

    #[test]
    fn no_majority_is_only_declared_once_everyone_has_voted() {
        // 2:2 of five can still go either way, or end without a majority
        assert_eq!(
            tally(&[TP, TP, FP, FP], 5),
            Outcome::Pending {
                cast: 4,
                remaining: 1
            }
        );
        assert_eq!(
            tally(&[TP, TP, FP, FP, UN], 5),
            Outcome::Decided {
                verdict: UN,
                basis: Basis::NoMajority
            }
        );
        assert_eq!(
            tally(&[TP, TP, FP, FP, TP], 5),
            Outcome::Decided {
                verdict: TP,
                basis: Basis::Majority
            }
        );
    }

    /// Different votes on every run: random quorums and vote sequences are checked against the
    /// rule stated in plain terms. `PG_TEST_SEED=<n>` replays a run; a failure prints its seed.
    #[test]
    fn random_vote_sequences_follow_the_quorum_rule() {
        let seed = crate::testseed::seed();
        let mut rng = crate::testseed::Rng::new(seed);
        for round in 0..2000 {
            let quorum = [1u32, 3, 5, 7, 9][rng.below(5) as usize];
            let need = quorum / 2 + 1;
            let mut votes = Vec::new();
            let mut counts = [0u32; 3];
            loop {
                let pick = rng.below(3) as usize;
                votes.push([TP, FP, UN][pick]);
                counts[pick] += 1;
                let cast = votes.len() as u32;
                let winner = (0..3).find(|&i| counts[i] >= need);
                let got = tally(&votes, quorum);
                let ctx = format!("seed {seed} round {round} quorum {quorum} votes {votes:?}");
                match (winner, cast >= quorum) {
                    (Some(i), _) => {
                        assert_eq!(
                            got,
                            Outcome::Decided {
                                verdict: [TP, FP, UN][i],
                                basis: Basis::Majority
                            },
                            "{ctx}"
                        );
                        break;
                    }
                    (None, true) => {
                        assert_eq!(
                            got,
                            Outcome::Decided {
                                verdict: UN,
                                basis: Basis::NoMajority
                            },
                            "{ctx}"
                        );
                        break;
                    }
                    (None, false) => assert_eq!(
                        got,
                        Outcome::Pending {
                            cast,
                            remaining: quorum - cast
                        },
                        "{ctx}"
                    ),
                }
            }
            assert!(
                votes.len() as u32 <= quorum,
                "never more votes than the quorum"
            );
        }
    }

    #[test]
    fn a_three_way_split_with_a_full_quorum_is_undetermined_without_majority() {
        assert_eq!(
            tally(&[TP, FP, UN], 3),
            Outcome::Decided {
                verdict: UN,
                basis: Basis::NoMajority
            }
        );
    }

    #[test]
    fn an_undetermined_majority_is_a_real_majority() {
        assert_eq!(
            tally(&[UN, TP, UN], 3),
            Outcome::Decided {
                verdict: UN,
                basis: Basis::Majority
            }
        );
    }

    #[test]
    fn open_rounds_report_how_many_votes_are_left() {
        assert_eq!(
            tally(&[], 3),
            Outcome::Pending {
                cast: 0,
                remaining: 3
            }
        );
        assert_eq!(
            tally(&[TP], 3),
            Outcome::Pending {
                cast: 1,
                remaining: 2
            }
        );
        assert_eq!(
            tally(&[TP, FP], 3),
            Outcome::Pending {
                cast: 2,
                remaining: 1
            }
        );
        assert_eq!(
            tally(&[TP, FP, UN, TP], 5),
            Outcome::Pending {
                cast: 4,
                remaining: 1
            }
        );
    }

    #[test]
    fn two_way_splits_always_reach_a_majority_once_the_quorum_is_full() {
        for q in [1u32, 3, 5, 7, 9] {
            for tp in 0..=q {
                let votes: Vec<CaseVerdict> =
                    (0..q).map(|i| if i < tp { TP } else { FP }).collect();
                assert!(
                    matches!(
                        tally(&votes, q),
                        Outcome::Decided {
                            basis: Basis::Majority,
                            ..
                        }
                    ),
                    "q={q} tp={tp}"
                );
            }
        }
    }

    #[test]
    fn feedback_is_merged_by_majority_and_ties_are_dropped() {
        let fb = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        let votes = [
            fb(&[("A", "CORRECT"), ("B", "WRONG"), ("C", "CORRECT")]),
            fb(&[("A", "CORRECT"), ("B", "CORRECT")]),
            fb(&[("A", "WRONG"), ("C", "WRONG")]),
        ];
        // A: 2 correct / 1 wrong; B: 1 / 1 (tie); C: 1 / 1 (tie)
        assert_eq!(merge_feedback(&votes), fb(&[("A", "CORRECT")]));
        assert_eq!(merge_feedback(&votes[..1]), votes[0]);
        assert!(merge_feedback(std::iter::empty()).is_empty());
    }
}

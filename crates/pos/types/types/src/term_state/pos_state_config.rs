use crate::{
    block_info::Round,
    term_state::{
        IN_QUEUE_LOCKED_VIEWS, OUT_QUEUE_LOCKED_VIEWS, ROUND_PER_TERM,
        TERM_ELECTED_SIZE, TERM_LIST_LEN, TERM_MAX_SIZE,
    },
};
use diem_crypto::_once_cell::sync::OnceCell;

const CIP99_FORCE_RETIRE_EPOCH_COUNT: u64 = 3;

#[derive(Clone, Debug)]
pub struct PosStateConfig {
    round_per_term: Round,
    term_max_size: usize,
    term_elected_size: usize,
    in_queue_locked_views: u64,
    out_queue_locked_views: u64,

    cip99_transition_view: u64,
    cip99_in_queue_locked_views: u64,
    cip99_out_queue_locked_views: u64,
    fix_cip99_transition_view: u64,
    fix_cip99_in_queue_locked_views: u64,
    fix_cip99_out_queue_locked_views: u64,

    cip136_transition_view: u64,
    cip136_out_queue_locked_views: u64,
    cip136_in_queue_locked_views: u64,
    cip136_round_per_term: u64,

    cip156_transition_view: u64,
    cip156_dispute_locked_views: u64,
    cip173_transition_view: u64,
    out_queue_fix_transition_view: u64,

    nonce_limit_transition_view: u64,
    max_nonce_per_account: u64,
}

pub trait PosStateConfigTrait {
    fn round_per_term(&self, view: u64) -> Round;
    fn election_term_start_round(&self, view: u64) -> Round;
    fn election_term_end_round(&self, view: u64) -> Round;
    fn first_start_election_view(&self) -> u64;
    fn first_end_election_view(&self) -> u64;
    fn term_max_size(&self) -> usize;
    fn term_elected_size(&self) -> usize;
    fn in_queue_locked_views(&self, view: u64) -> u64;
    fn out_queue_fix_active(&self, view: u64) -> bool;
    fn out_queue_locked_views(&self, view: u64) -> u64;
    fn force_retired_locked_views(&self, view: u64) -> u64;

    fn force_retire_check_epoch_count(&self, view: u64) -> u64;
    fn max_nonce_per_account(&self, view: u64) -> u64;
    fn get_term_view(&self, view: u64) -> (u64, u64);
    /// Returns the configured starting view if it is representable as a `u64`.
    fn get_starting_view_for_term(&self, term: u64) -> Option<u64>;
    // Returning None means the stake should be forfeited instead of being
    // locked.
    fn dispute_locked_views(&self, view: u64) -> Option<u64>;
    /// One predicate for the whole CIP-173 dispute rule, because each half
    /// assumes the others: a chain evaluating them at different views would
    /// punish differently from one that did not.
    fn cip173_active(&self, view: u64) -> bool;
    fn cip173_transition_view(&self) -> u64;
    /// `None` while the rule is unscheduled.
    fn dispute_first_admissible_epoch(&self) -> Option<u64>;
}

impl PosStateConfig {
    pub fn new(
        round_per_term: Round, term_max_size: usize, term_elected_size: usize,
        in_queue_locked_views: u64, out_queue_locked_views: u64,
        cip99_transition_view: u64, cip99_in_queue_locked_views: u64,
        cip99_out_queue_locked_views: u64, fix_cip99_transition_view: u64,
        fix_cip99_in_queue_locked_views: u64,
        fix_cip99_out_queue_locked_views: u64,
        nonce_limit_transition_view: u64, max_nonce_per_account: u64,
        cip136_transition_view: u64, cip136_in_queue_locked_views: u64,
        cip136_out_queue_locked_views: u64, cip136_round_per_term: u64,
        cip156_transition_view: u64, cip156_dispute_locked_views: u64,
        cip173_transition_view: u64, out_queue_fix_transition_view: u64,
    ) -> Self {
        let config = Self {
            round_per_term,
            term_max_size,
            term_elected_size,
            in_queue_locked_views,
            out_queue_locked_views,
            cip99_transition_view,
            cip99_in_queue_locked_views,
            cip99_out_queue_locked_views,
            fix_cip99_transition_view,
            fix_cip99_in_queue_locked_views,
            fix_cip99_out_queue_locked_views,
            cip136_transition_view,
            cip136_out_queue_locked_views,
            cip136_in_queue_locked_views,
            cip136_round_per_term,
            cip156_transition_view,
            cip156_dispute_locked_views,
            cip173_transition_view,
            out_queue_fix_transition_view,
            nonce_limit_transition_view,
            max_nonce_per_account,
        };
        assert!(
            config.cip173_activation_starts_a_term(),
            "pos_cip173_transition_view {} must be the first view of a term",
            cip173_transition_view,
        );
        config
    }

    fn term_view(&self, view: u64) -> (u64, u64) {
        if view < self.cip136_transition_view {
            (view / self.round_per_term, view % self.round_per_term)
        } else {
            let transition_term =
                self.cip136_transition_view / self.round_per_term;
            let view_after = view - self.cip136_transition_view;
            (
                transition_term + view_after / self.cip136_round_per_term,
                view_after % self.cip136_round_per_term,
            )
        }
    }

    /// The replay watermark cannot be backfilled, so an epoch straddling the
    /// activation would hold offences already punished under the old rule and
    /// let them be filed again as new.
    fn cip173_activation_starts_a_term(&self) -> bool {
        self.cip173_transition_view == u64::MAX
            || self.term_view(self.cip173_transition_view).1 == 0
    }
}

impl PosStateConfigTrait for OnceCell<PosStateConfig> {
    fn round_per_term(&self, view: u64) -> Round {
        let conf = self.get().unwrap();
        if view < conf.cip136_transition_view {
            conf.round_per_term
        } else {
            conf.cip136_round_per_term
        }
    }

    /// A term `n` is open for election in the view range
    /// `(n * ROUND_PER_TERM - ELECTION_TERM_START_ROUND, n * ROUND_PER_TERM -
    /// ELECTION_TERM_END_ROUND]`
    fn election_term_start_round(&self, view: u64) -> Round {
        self.round_per_term(view) / 2 * 3
    }

    fn election_term_end_round(&self, view: u64) -> Round {
        self.round_per_term(view) / 2
    }

    fn first_start_election_view(&self) -> u64 {
        TERM_LIST_LEN as u64 * self.round_per_term(0)
            - self.election_term_start_round(0)
    }

    fn first_end_election_view(&self) -> u64 {
        TERM_LIST_LEN as u64 * self.round_per_term(0)
            - self.election_term_end_round(0)
    }

    fn term_max_size(&self) -> usize { self.get().unwrap().term_max_size }

    fn term_elected_size(&self) -> usize {
        self.get().unwrap().term_elected_size
    }

    fn in_queue_locked_views(&self, view: u64) -> u64 {
        let conf = self.get().unwrap();
        if view >= conf.fix_cip99_transition_view
            && view < conf.cip136_transition_view
        {
            conf.fix_cip99_in_queue_locked_views
        } else if view >= conf.cip99_transition_view
            && view < conf.fix_cip99_transition_view
        {
            conf.cip99_in_queue_locked_views
        } else if view >= conf.cip136_transition_view {
            conf.cip136_in_queue_locked_views
        } else {
            conf.in_queue_locked_views
        }
    }

    fn out_queue_fix_active(&self, view: u64) -> bool {
        let conf = self.get().unwrap();
        conf.out_queue_fix_transition_view != u64::MAX
            && view >= conf.out_queue_fix_transition_view
    }

    fn out_queue_locked_views(&self, view: u64) -> u64 {
        let conf = self.get().unwrap();
        // Preserve the original priority until both transitions are active.
        if view >= conf.cip136_transition_view
            && self.out_queue_fix_active(view)
        {
            conf.cip136_out_queue_locked_views
        } else if view >= conf.fix_cip99_transition_view {
            conf.fix_cip99_out_queue_locked_views
        } else if view >= conf.cip99_transition_view
            && view < conf.cip136_transition_view
        {
            conf.cip99_out_queue_locked_views
        } else if view >= conf.cip136_transition_view {
            conf.cip136_out_queue_locked_views
        } else {
            conf.out_queue_locked_views
        }
    }

    fn force_retired_locked_views(&self, view: u64) -> u64 {
        self.out_queue_locked_views(view)
    }

    fn force_retire_check_epoch_count(&self, view: u64) -> u64 {
        let conf = self.get().unwrap();
        if view >= conf.cip99_transition_view {
            // This is set according to the value of `TERM_LIST_LEN`.
            // Since `TERM_LIST_LEN` is hardcoded, we do not parameterize this.
            CIP99_FORCE_RETIRE_EPOCH_COUNT
        } else {
            1
        }
    }

    fn max_nonce_per_account(&self, view: u64) -> u64 {
        let conf = self.get().unwrap();
        if view >= conf.nonce_limit_transition_view {
            conf.max_nonce_per_account
        } else {
            u64::MAX
        }
    }

    fn get_term_view(&self, view: u64) -> (u64, u64) {
        self.get().unwrap().term_view(view)
    }

    fn get_starting_view_for_term(&self, term: u64) -> Option<u64> {
        let conf = self.get().unwrap();
        let transition_term = conf.cip136_transition_view / conf.round_per_term;
        if term < transition_term {
            Some(term * conf.round_per_term)
        } else {
            (term - transition_term)
                .checked_mul(conf.cip136_round_per_term)
                .and_then(|offset| {
                    conf.cip136_transition_view.checked_add(offset)
                })
        }
    }

    fn dispute_locked_views(&self, view: u64) -> Option<u64> {
        let conf = self.get().unwrap();
        if view < conf.cip156_transition_view {
            None
        } else {
            Some(conf.cip156_dispute_locked_views)
        }
    }

    fn cip173_active(&self, view: u64) -> bool {
        view >= self.cip173_transition_view()
    }

    fn cip173_transition_view(&self) -> u64 {
        self.get().unwrap().cip173_transition_view
    }

    fn dispute_first_admissible_epoch(&self) -> Option<u64> {
        let conf = self.get().unwrap();
        if conf.cip173_transition_view == u64::MAX {
            return None;
        }
        // Epoch `n` is term `n - 1`.
        Some(conf.term_view(conf.cip173_transition_view).0 + 1)
    }
}

pub static POS_STATE_CONFIG: OnceCell<PosStateConfig> = OnceCell::new();

impl Default for PosStateConfig {
    fn default() -> Self {
        Self {
            round_per_term: ROUND_PER_TERM,
            term_max_size: TERM_MAX_SIZE,
            term_elected_size: TERM_ELECTED_SIZE,
            in_queue_locked_views: IN_QUEUE_LOCKED_VIEWS,
            out_queue_locked_views: OUT_QUEUE_LOCKED_VIEWS,
            cip99_transition_view: u64::MAX,
            cip99_out_queue_locked_views: IN_QUEUE_LOCKED_VIEWS,
            cip99_in_queue_locked_views: OUT_QUEUE_LOCKED_VIEWS,
            fix_cip99_transition_view: u64::MAX,
            fix_cip99_out_queue_locked_views: IN_QUEUE_LOCKED_VIEWS,
            fix_cip99_in_queue_locked_views: OUT_QUEUE_LOCKED_VIEWS,
            cip136_transition_view: u64::MAX,
            cip136_out_queue_locked_views: IN_QUEUE_LOCKED_VIEWS,
            cip136_in_queue_locked_views: OUT_QUEUE_LOCKED_VIEWS,
            cip136_round_per_term: ROUND_PER_TERM,
            cip156_transition_view: u64::MAX,
            cip156_dispute_locked_views: u64::MAX,
            cip173_transition_view: u64::MAX,
            out_queue_fix_transition_view: u64::MAX,
            nonce_limit_transition_view: u64::MAX,
            max_nonce_per_account: u64::MAX,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn out_queue_fix_does_not_activate_cip136_early() {
        for (cip136_transition_view, delay) in [(30, 2880), (u64::MAX, 1440)] {
            let config = OnceCell::with_value(PosStateConfig {
                out_queue_fix_transition_view: 0,
                cip99_transition_view: 10,
                cip99_out_queue_locked_views: 18720,
                fix_cip99_transition_view: 20,
                fix_cip99_out_queue_locked_views: 1440,
                cip136_transition_view,
                cip136_out_queue_locked_views: 2880,
                ..Default::default()
            });
            assert!(config.out_queue_fix_active(0));
            for (view, expected) in [
                (0, OUT_QUEUE_LOCKED_VIEWS),
                (10, 18720),
                (29, 1440),
                (30, delay),
            ] {
                assert_eq!(config.out_queue_locked_views(view), expected);
                assert_eq!(config.force_retired_locked_views(view), expected);
            }
        }
    }

    fn with_cip173_at(view: u64) -> PosStateConfig {
        PosStateConfig {
            cip173_transition_view: view,
            ..Default::default()
        }
    }

    #[test]
    fn cip173_must_activate_on_a_term_boundary() {
        assert!(with_cip173_at(u64::MAX).cip173_activation_starts_a_term());
        assert!(with_cip173_at(2 * ROUND_PER_TERM)
            .cip173_activation_starts_a_term());
        assert!(!with_cip173_at(2 * ROUND_PER_TERM + 1)
            .cip173_activation_starts_a_term());
    }
}

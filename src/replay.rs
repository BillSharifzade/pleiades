//! Anti-replay window for datagram counters.
//!
//! A sliding bitmap (RFC 6479 style) over the most recent
//! [`ReplayWindow::SIZE`] counters. Checking and recording are separate steps:
//! a counter is recorded only after the packet that carried it has been
//! authenticated, so forged packets cannot move the window.

const WORDS: usize = 32;
const BITS: u64 = (WORDS as u64) * 64;

/// Tracks which counters have been seen.
#[derive(Clone, Debug)]
pub struct ReplayWindow {
    words: [u64; WORDS],
    /// One more than the highest counter accepted; 0 means none yet.
    next: u64,
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    /// Number of counters remembered behind the highest one.
    pub const SIZE: u64 = BITS - 64;

    /// An empty window.
    pub const fn new() -> Self {
        ReplayWindow { words: [0; WORDS], next: 0 }
    }

    /// Highest counter accepted so far.
    pub fn highest(&self) -> Option<u64> {
        self.next.checked_sub(1)
    }

    /// Whether `counter` may still be accepted. Does not change the window.
    pub fn check(&self, counter: u64) -> bool {
        if counter >= self.next {
            return counter != u64::MAX;
        }
        if self.next - counter > Self::SIZE {
            return false;
        }
        !self.bit(counter)
    }

    /// Records `counter` as seen. Returns false, changing nothing, if it was
    /// already seen or is too old.
    pub fn commit(&mut self, counter: u64) -> bool {
        if !self.check(counter) {
            return false;
        }
        if counter >= self.next {
            // Clear every word the window slides across.
            let old_top = self.next.saturating_sub(1) / 64;
            let new_top = counter / 64;
            let span = (new_top - old_top).min(WORDS as u64);
            for i in 1..=span {
                self.clear_word((old_top + i) % (WORDS as u64));
            }
            self.next = counter + 1;
        }
        self.set_bit(counter);
        true
    }

    #[allow(clippy::indexing_slicing, reason = "index is reduced modulo WORDS")]
    fn clear_word(&mut self, idx: u64) {
        self.words[(idx % WORDS as u64) as usize] = 0;
    }

    #[allow(clippy::indexing_slicing, reason = "index is reduced modulo WORDS")]
    fn bit(&self, counter: u64) -> bool {
        let word = (counter / 64 % WORDS as u64) as usize;
        self.words[word] >> (counter % 64) & 1 == 1
    }

    #[allow(clippy::indexing_slicing, reason = "index is reduced modulo WORDS")]
    fn set_bit(&mut self, counter: u64) {
        let word = (counter / 64 % WORDS as u64) as usize;
        self.words[word] |= 1 << (counter % 64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::collections::BTreeSet;

    #[test]
    fn accepts_in_order_and_rejects_repeats() {
        let mut w = ReplayWindow::new();
        for c in 0..10_000 {
            assert!(w.commit(c));
            assert!(!w.commit(c));
        }
        assert_eq!(w.highest(), Some(9_999));
    }

    #[test]
    fn accepts_reordered_within_window_only() {
        let mut w = ReplayWindow::new();
        assert!(w.commit(5_000));
        assert!(w.commit(5_000 - ReplayWindow::SIZE + 1));
        assert!(!w.commit(5_000 - ReplayWindow::SIZE));
        assert!(w.commit(4_999));
        assert!(!w.commit(4_999));
    }

    #[test]
    fn check_does_not_record() {
        let w = ReplayWindow::new();
        assert!(w.check(7));
        assert!(w.check(7));
    }

    #[test]
    fn huge_jump_clears_everything() {
        let mut w = ReplayWindow::new();
        for c in 0..100 {
            assert!(w.commit(c));
        }
        assert!(w.commit(1 << 40));
        assert!(!w.commit(99));
        assert!(!w.commit(1 << 40));
        assert!(w.commit((1 << 40) + 1));
    }

    #[test]
    fn word_boundary_does_not_keep_stale_bits() {
        // The highest counter sits at the end of a word; the next word must be cleared when entered.
        let mut w = ReplayWindow::new();
        assert!(w.commit(1744));
        assert!(w.commit(3775));
        assert!(w.commit(3793));
        assert!(w.commit(3792));
    }

    #[test]
    fn last_counter_is_never_accepted() {
        let mut w = ReplayWindow::new();
        assert!(!w.commit(u64::MAX));
        assert!(w.commit(u64::MAX - 1));
    }

    proptest! {
        /// The window agrees with a set-based model on arbitrary sequences.
        #[test]
        fn matches_reference_model(seq in proptest::collection::vec(0u64..4_000, 1..400)) {
            let mut w = ReplayWindow::new();
            let mut seen = BTreeSet::new();
            let mut high: Option<u64> = None;
            for c in seq {
                let expect = !seen.contains(&c)
                    && high.is_none_or(|h| c + ReplayWindow::SIZE > h);
                prop_assert_eq!(w.commit(c), expect);
                if expect {
                    seen.insert(c);
                    high = Some(high.map_or(c, |h| h.max(c)));
                }
            }
        }
    }
}

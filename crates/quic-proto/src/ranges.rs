/// A set of `u64` stored as sorted, non-adjacent half-open ranges `[start, end)`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RangeSet {
    v: Vec<(u64, u64)>,
}

impl RangeSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.v.is_empty()
    }

    pub fn as_slice(&self) -> &[(u64, u64)] {
        &self.v
    }

    pub fn contains(&self, x: u64) -> bool {
        let i = self.v.partition_point(|r| r.1 <= x);
        self.v.get(i).is_some_and(|r| r.0 <= x)
    }

    /// True if every value in `[s, e)` is a member.
    #[cfg(test)]
    pub fn contains_range(&self, s: u64, e: u64) -> bool {
        if s >= e {
            return true;
        }
        let i = self.v.partition_point(|r| r.1 <= s);
        self.v.get(i).is_some_and(|r| r.0 <= s && r.1 >= e)
    }

    pub fn insert(&mut self, s: u64, e: u64) {
        if s >= e {
            return;
        }
        // First range that touches or follows [s, e).
        let lo = self.v.partition_point(|r| r.1 < s);
        let mut hi = lo;
        let (mut ns, mut ne) = (s, e);
        while hi < self.v.len() && self.v[hi].0 <= e {
            ns = ns.min(self.v[hi].0);
            ne = ne.max(self.v[hi].1);
            hi += 1;
        }
        self.v.splice(lo..hi, [(ns, ne)]);
    }

    pub fn insert_one(&mut self, x: u64) {
        // The usual case, packets arriving in order: the last range grows.
        if let Some(l) = self.v.last_mut()
            && l.1 == x
        {
            l.1 = x + 1;
            return;
        }
        self.insert(x, x + 1);
    }

    pub fn remove(&mut self, s: u64, e: u64) {
        if s >= e {
            return;
        }
        let lo = self.v.partition_point(|r| r.1 <= s);
        let mut hi = lo;
        let mut keep: [Option<(u64, u64)>; 2] = [None, None];
        while hi < self.v.len() && self.v[hi].0 < e {
            let (rs, re) = self.v[hi];
            if rs < s {
                keep[0] = Some((rs, s));
            }
            if re > e {
                keep[1] = Some((e, re));
            }
            hi += 1;
        }
        self.v.splice(lo..hi, keep.into_iter().flatten());
    }

    /// Remove and return the lowest range, shortened to at most `max` values.
    pub fn pop_front(&mut self, max: u64) -> Option<(u64, u64)> {
        let (s, e) = *self.v.first()?;
        let e2 = e.min(s.saturating_add(max));
        if e2 == e {
            self.v.remove(0);
        } else {
            self.v[0].0 = e2;
        }
        Some((s, e2))
    }

    /// Drop the oldest ranges so at most `n` remain.
    pub fn truncate_oldest(&mut self, n: usize) {
        if self.v.len() > n {
            let extra = self.v.len() - n;
            self.v.drain(..extra);
        }
    }

    pub fn clear(&mut self) {
        self.v.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_merges_overlapping_and_adjacent() {
        let mut r = RangeSet::new();
        r.insert(10, 20);
        r.insert(30, 40);
        r.insert(20, 30);
        assert_eq!(r.as_slice(), &[(10, 40)]);
        r.insert(0, 5);
        r.insert(50, 60);
        r.insert(4, 11);
        assert_eq!(r.as_slice(), &[(0, 40), (50, 60)]);
        assert!(r.contains(0) && r.contains(39) && !r.contains(40) && r.contains(55));
        assert!(r.contains_range(5, 30) && !r.contains_range(35, 45));
    }

    #[test]
    fn remove_splits_and_trims() {
        let mut r = RangeSet::new();
        r.insert(0, 100);
        r.remove(40, 60);
        assert_eq!(r.as_slice(), &[(0, 40), (60, 100)]);
        r.remove(0, 10);
        r.remove(90, 200);
        assert_eq!(r.as_slice(), &[(10, 40), (60, 90)]);
        r.remove(0, 1000);
        assert!(r.is_empty());
    }

    #[test]
    fn pop_front_respects_max() {
        let mut r = RangeSet::new();
        r.insert(5, 15);
        assert_eq!(r.pop_front(4), Some((5, 9)));
        assert_eq!(r.pop_front(100), Some((9, 15)));
        assert_eq!(r.pop_front(1), None);
    }

    #[test]
    fn matches_a_naive_model_on_random_operations() {
        let mut x: u64 = 0x1234_5678_9abc_def1;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut r = RangeSet::new();
        let mut model = [false; 256];
        for _ in 0..5000 {
            let a = next() % 256;
            let b = a + next() % 20;
            let b = b.min(256);
            if next() % 3 == 0 {
                r.remove(a, b);
                (a..b).for_each(|i| model[i as usize] = false);
            } else {
                r.insert(a, b);
                (a..b).for_each(|i| model[i as usize] = true);
            }
            for i in 0..256u64 {
                assert_eq!(r.contains(i), model[i as usize]);
            }
            // sorted, non-empty, non-adjacent
            for w in r.as_slice().windows(2) {
                assert!(w[0].1 < w[1].0);
            }
            assert!(r.as_slice().iter().all(|(s, e)| s < e));
        }
    }

    #[test]
    fn inserting_one_equals_inserting_its_range() {
        let (mut a, mut b) = (RangeSet::default(), RangeSet::default());
        for x in [3, 4, 5, 9, 10, 7, 6, 8, 11, 11, 3, 20, 0] {
            a.insert_one(x);
            b.insert(x, x + 1);
            assert_eq!(a.as_slice(), b.as_slice(), "after {x}");
        }
    }
}

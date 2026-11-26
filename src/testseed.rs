//! Seeds for the randomized tests.
//!
//! Tests that only ever replay the same hand-written cases prove the code handles those cases.
//! The randomized tests draw different inputs on every run and check them against a rule stated
//! independently of the implementation, so each CI run covers ground the last one did not.
//!
//! A run is reproducible: the seed is printed with every failure, and `PG_TEST_SEED=<n>` replays
//! it. Without the variable the seed comes from the clock.

/// The seed of this test run: `PG_TEST_SEED`, or the clock.
pub fn seed() -> u64 {
    match std::env::var("PG_TEST_SEED") {
        Ok(v) if !v.trim().is_empty() => v
            .trim()
            .parse()
            .expect("PG_TEST_SEED must be an unsigned integer"),
        _ => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1),
    }
}

/// SplitMix64: small, dependency-free, and good enough to pick test inputs.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform-enough value in `0..n` (`n > 0`).
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len() as u64) as usize]
    }

    /// Shuffles in place (Fisher-Yates).
    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            items.swap(i, self.below(i as u64 + 1) as usize);
        }
    }
}

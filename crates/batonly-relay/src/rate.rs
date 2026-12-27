//! Token buckets for the relay's rate limits, in integer arithmetic.
//!
//! A bucket holds up to `capacity` tokens and gains `amount` tokens every
//! `period_ms`. Internally the level is kept in units of 1/`period_ms` of a
//! token, so refills are exact.

/// A token bucket.
#[derive(Debug, Clone)]
pub struct Bucket {
    capacity: u128,
    amount: u128,
    period_ms: u128,
    level: u128,
    last_ms: i64,
}

impl Bucket {
    /// A full bucket of `capacity` tokens refilling `amount` per `period_ms`.
    #[must_use]
    pub fn new(capacity: u64, amount: u64, period_ms: u64, now_ms: i64) -> Self {
        let period_ms = u128::from(period_ms.max(1));
        let capacity = u128::from(capacity);
        Self {
            capacity,
            amount: u128::from(amount.max(1)),
            period_ms,
            level: capacity * period_ms,
            last_ms: now_ms,
        }
    }

    fn refill(&mut self, now_ms: i64) {
        if now_ms > self.last_ms {
            let elapsed = u128::from(now_ms.abs_diff(self.last_ms));
            self.level = (self.level + elapsed * self.amount).min(self.capacity * self.period_ms);
            self.last_ms = now_ms;
        }
    }

    /// Whether `n` tokens are available now; if not, the milliseconds until
    /// they will be.
    ///
    /// # Errors
    ///
    /// The wait in milliseconds when the tokens are not there.
    pub fn check(&mut self, n: u64, now_ms: i64) -> Result<(), u64> {
        self.refill(now_ms);
        let need = u128::from(n) * self.period_ms;
        if self.level >= need {
            Ok(())
        } else if need > self.capacity * self.period_ms {
            // Never satisfiable; wait a whole period.
            Err(u64::try_from(self.period_ms).unwrap_or(u64::MAX))
        } else {
            let wait = (need - self.level).div_ceil(self.amount);
            Err(u64::try_from(wait).unwrap_or(u64::MAX).max(1))
        }
    }

    /// Take `n` tokens if available.
    ///
    /// # Errors
    ///
    /// As [`Bucket::check`]; nothing is taken.
    pub fn take(&mut self, n: u64, now_ms: i64) -> Result<(), u64> {
        self.check(n, now_ms)?;
        self.level -= u128::from(n) * self.period_ms;
        Ok(())
    }

    /// Take `n` tokens, going no lower than empty.
    pub fn take_saturating(&mut self, n: u64, now_ms: i64) {
        self.refill(now_ms);
        self.level = self.level.saturating_sub(u128::from(n) * self.period_ms);
    }

    /// Whether the bucket is full (so forgetting it changes nothing).
    #[must_use]
    pub fn is_full(&mut self, now_ms: i64) -> bool {
        self.refill(now_ms);
        self.level >= self.capacity * self.period_ms
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_then_sustained_rate() {
        // 60/min sustained, burst 120.
        let mut b = Bucket::new(120, 60, 60_000, 0);
        for _ in 0..120 {
            b.take(1, 0).unwrap();
        }
        assert_eq!(b.take(1, 0), Err(1000));
        assert_eq!(b.take(1, 999), Err(1));
        b.take(1, 1000).unwrap();
        assert!(b.take(1, 1000).is_err());
        assert!(!b.is_full(1000));
        assert!(b.is_full(200_000));
    }

    #[test]
    fn bytes_per_hour() {
        let mut b = Bucket::new(1000, 1000, 3_600_000, 0);
        b.take(900, 0).unwrap();
        let wait = b.take(200, 0).unwrap_err();
        assert_eq!(wait, 360_000);
        b.take(200, 360_000).unwrap();
        assert_eq!(b.take(2000, 360_000), Err(3_600_000));
    }
}

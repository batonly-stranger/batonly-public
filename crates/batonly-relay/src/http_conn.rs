//! Per-connection control for plain HTTP requests (#200).
//!
//! Each accepted connection gets an [`HttpConn`], handed to handlers as a
//! request extension. A memory-backend blob download sets a deadline on
//! it, and the task serving the connection drops the connection when the
//! deadline passes, wherever hyper is stuck: a client that stops reading
//! leaves hyper waiting to write, never polling the response body, so a
//! timer in the body alone would never fire. The connection can also hold
//! things that must live exactly as long as it does (a download's blob
//! transfer slot; a download's connection serves only that download).

use std::any::Any;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::watch;
use tokio::time::Instant;

/// A connection's deadline and the things it holds.
#[derive(Clone)]
pub(crate) struct HttpConn(Arc<Inner>);

struct Inner {
    deadline: watch::Sender<Option<Instant>>,
    held: Mutex<Vec<Box<dyn Any + Send>>>,
}

impl std::fmt::Debug for HttpConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpConn")
            .field("deadline", &*self.0.deadline.borrow())
            .finish_non_exhaustive()
    }
}

impl Default for HttpConn {
    fn default() -> Self {
        Self(Arc::new(Inner {
            deadline: watch::Sender::new(None),
            held: Mutex::new(Vec::new()),
        }))
    }
}

impl HttpConn {
    /// Close the connection at `at`, or at an earlier deadline already set.
    /// A deadline is never cleared: set it only on a connection that serves
    /// no further requests (`Connection: close`).
    pub(crate) fn close_at(&self, at: Instant) {
        self.0.deadline.send_if_modified(|d| match d {
            Some(old) if *old <= at => false,
            _ => {
                *d = Some(at);
                true
            }
        });
    }

    /// Keep `x` until [`HttpConn::release`] (the connection closed).
    pub(crate) fn hold(&self, x: Box<dyn Any + Send>) {
        self.0
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(x);
    }

    /// Drop everything [`HttpConn::hold`] kept: the connection is closed.
    pub(crate) fn release(&self) {
        let held = std::mem::take(&mut *self.0.held.lock().unwrap_or_else(PoisonError::into_inner));
        drop(held);
    }

    /// Resolve once a deadline is set and has passed; never before.
    pub(crate) async fn expired(&self) {
        let mut rx = self.0.deadline.subscribe();
        loop {
            let at = *rx.borrow_and_update();
            match at {
                Some(at) => {
                    tokio::select! {
                        () = tokio::time::sleep_until(at) => return,
                        _ = rx.changed() => {}
                    }
                }
                // The sender lives as long as `self`, so this cannot fail.
                None => {
                    let _ = rx.changed().await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn fires_at_the_earliest_deadline() {
        let c = HttpConn::default();
        let start = Instant::now();
        c.close_at(start + Duration::from_secs(5));
        // A later deadline does not move an earlier one.
        c.close_at(start + Duration::from_secs(50));
        c.expired().await;
        assert_eq!(Instant::now() - start, Duration::from_secs(5));
    }

    #[tokio::test(start_paused = true)]
    async fn waits_while_no_deadline_is_set_and_wakes_when_one_is() {
        let c = HttpConn::default();
        let start = Instant::now();
        let r = tokio::time::timeout(Duration::from_secs(3600), c.expired()).await;
        assert!(r.is_err(), "fired with no deadline set");
        let waiter = tokio::spawn({
            let c = c.clone();
            async move { c.expired().await }
        });
        tokio::time::sleep(Duration::from_secs(10)).await;
        c.close_at(Instant::now() + Duration::from_secs(2));
        waiter.await.unwrap();
        assert_eq!(Instant::now() - start, Duration::from_secs(3612));
    }

    #[test]
    fn held_things_go_on_release() {
        let c = HttpConn::default();
        let token = Arc::new(());
        c.hold(Box::new(Arc::clone(&token)));
        assert_eq!(Arc::strong_count(&token), 2);
        c.release();
        assert_eq!(Arc::strong_count(&token), 1);
    }
}

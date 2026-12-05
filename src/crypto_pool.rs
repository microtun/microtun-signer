//! Dedicated CPU workers for server-side signing and key decryption.

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Arc,
};

use rayon_core::{ThreadPool, ThreadPoolBuildError, ThreadPoolBuilder};
use tokio::sync::{Semaphore, oneshot};

/// The Rayon pool is shared by the public and admin APIs. Tokio only waits
/// for admission and results; it never executes the crypto jobs itself.
pub struct CryptoPool {
    pool: ThreadPool,
    permits: Arc<Semaphore>,
}

/// A job failed to run to completion (as opposed to a crypto operation error).
#[derive(Debug)]
pub struct CryptoJobError;

impl CryptoPool {
    pub fn new(workers: usize) -> Result<Self, ThreadPoolBuildError> {
        let pool = ThreadPoolBuilder::new()
            .num_threads(workers)
            .thread_name(|index| format!("crypto-{index}"))
            .build()?;
        let permits = Arc::new(Semaphore::new(pool.current_num_threads()));
        Ok(Self { pool, permits })
    }

    pub async fn run<F, T>(&self, job: F) -> Result<T, CryptoJobError>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        // Limit outstanding Rayon jobs to the number of workers. Additional
        // requests wait asynchronously instead of filling the pool's queue.
        let permit = self
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| CryptoJobError)?;
        let (tx, rx) = oneshot::channel();
        // Keep the owned permit in the worker even if the caller disconnects.
        // Catch panics here: an unhandled detached Rayon job panic aborts.
        self.pool.spawn(move || {
            let result = catch_unwind(AssertUnwindSafe(job)).map_err(|_| CryptoJobError);
            drop(permit);
            let _ = tx.send(result);
        });
        rx.await.map_err(|_| CryptoJobError)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn runs_on_named_crypto_workers() {
        let pool = CryptoPool::new(1).unwrap();
        let name = pool
            .run(|| std::thread::current().name().unwrap().to_owned())
            .await
            .unwrap();
        assert_eq!(name, "crypto-0");
    }

    #[tokio::test]
    async fn job_panics_are_errors_and_the_pool_remains_usable() {
        let pool = CryptoPool::new(1).unwrap();
        assert!(
            pool.run(|| -> usize { panic!("test job panic") })
                .await
                .is_err()
        );
        assert_eq!(pool.run(|| 42).await.unwrap(), 42);
    }

    #[tokio::test]
    async fn cancelled_request_keeps_its_permit_until_the_job_finishes() {
        let pool = Arc::new(CryptoPool::new(1).unwrap());
        let (started_tx, started_rx) = oneshot::channel();
        let (finish_tx, finish_rx) = std::sync::mpsc::channel();
        let request = tokio::spawn({
            let pool = pool.clone();
            async move {
                pool.run(move || {
                    started_tx.send(()).unwrap();
                    finish_rx.recv().unwrap();
                })
                .await
            }
        });
        started_rx.await.unwrap();
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());
        assert_eq!(pool.permits.available_permits(), 0);
        finish_tx.send(()).unwrap();
        assert_eq!(pool.run(|| 42).await.unwrap(), 42);
        assert_eq!(pool.permits.available_permits(), 1);
    }
}

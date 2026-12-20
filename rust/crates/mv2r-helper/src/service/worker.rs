//! Monitor worker thread with a stop signal, ported from
//! `native/jni/service/worker.c`.
//!
//! The C version uses an `eventfd` as the stop descriptor (`worker_wait`
//! polls it).  The Rust port keeps the same contract with a condition
//! variable so it is portable and host-testable:
//!
//! * [`Worker::start`] stops any previous worker, then starts a named thread
//!   running `f(stop_token)`;
//! * [`Worker::stop`] signals the stop token and joins the thread (never call
//!   while holding the service lock);
//! * [`StopToken::wait`] waits up to `ms` and returns `true` once stop was
//!   requested (`worker_wait(stop_fd, ms)`).

use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Stop signal handed to a worker thread.
pub struct StopToken {
    state: Mutex<bool>,
    cv: Condvar,
}

impl StopToken {
    fn new() -> Self {
        Self {
            state: Mutex::new(false),
            cv: Condvar::new(),
        }
    }

    /// Requests the worker to stop and wakes waiters.
    pub fn request_stop(&self) {
        let mut stopped = self.state.lock().unwrap_or_else(|e| e.into_inner());
        *stopped = true;
        self.cv.notify_all();
    }

    /// Whether stop was requested.
    pub fn is_stopped(&self) -> bool {
        *self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Waits up to `ms` milliseconds; returns `true` when asked to stop.
    pub fn wait(&self, ms: u64) -> bool {
        let deadline = std::time::Instant::now() + Duration::from_millis(ms);
        let mut stopped = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if *stopped {
                return true;
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                return false;
            }
            let (guard, _) = self
                .cv
                .wait_timeout(stopped, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            stopped = guard;
        }
    }
}

/// `worker_wait(stop_fd, ms)`: true when stop was requested before timeout.
pub fn worker_wait(token: &StopToken, ms: u64) -> bool {
    token.wait(ms)
}

/// A monitor thread (`worker_t`).
#[derive(Default)]
pub struct Worker {
    handle: Option<JoinHandle<()>>,
    token: Option<Arc<StopToken>>,
    name: Option<String>,
}

impl Worker {
    /// Creates an empty (not started) worker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts the worker thread with thread name `name`.
    pub fn start<F>(&mut self, name: &str, f: F) -> bool
    where
        F: FnOnce(Arc<StopToken>) + Send + 'static,
    {
        self.stop();
        let token = Arc::new(StopToken::new());
        let token2 = token.clone();
        let builder = thread::Builder::new().name(name.to_string());
        match builder.spawn(move || f(token2)) {
            Ok(handle) => {
                self.handle = Some(handle);
                self.token = Some(token);
                self.name = Some(name.to_string());
                true
            }
            Err(_) => false,
        }
    }

    /// True while a thread is running (until `stop` or the closure returns).
    pub fn is_started(&self) -> bool {
        self.handle.is_some()
    }

    /// Thread name given to `start`.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Signals stop and joins the thread (`worker_stop`).  Calling stop on an
    /// already stopped worker is a no-op.
    pub fn stop(&mut self) {
        if let Some(token) = self.token.take() {
            token.request_stop();
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Instant;

    #[test]
    fn start_and_stop_runs_closure_with_token() {
        let mut w = Worker::new();
        let (tx, rx) = mpsc::channel();
        assert!(w.start("mv-mon", move |stop| {
            tx.send(stop.is_stopped()).unwrap();
            while !stop.wait(50) {}
            tx.send(true).unwrap();
        }));
        assert!(w.is_started());
        assert_eq!(w.name(), Some("mv-mon"));
        assert!(!rx.recv().unwrap());
        w.stop();
        assert!(!w.is_started());
        assert!(rx.recv().unwrap());
        // Stopping twice is safe.
        w.stop();
    }

    #[test]
    fn wait_times_out_and_wakes_on_stop() {
        let token = Arc::new(StopToken::new());
        let t0 = Instant::now();
        assert!(!worker_wait(&token, 30));
        let elapsed = t0.elapsed();
        assert!(elapsed.as_millis() >= 25);
        let t2 = token.clone();
        let stopper = thread::spawn(move || {
            thread::sleep(Duration::from_millis(30));
            t2.request_stop();
        });
        let t1 = Instant::now();
        assert!(worker_wait(&token, 2000));
        assert!(t1.elapsed().as_millis() < 1500);
        stopper.join().unwrap();
        assert!(token.is_stopped());
        // Already stopped: immediate true.
        assert!(token.wait(1000));
    }

    #[test]
    fn start_replaces_previous_worker() {
        let mut w = Worker::new();
        let (tx1, rx1) = mpsc::channel();
        w.start("first", move |stop| {
            let _ = tx1.send(1);
            while !stop.wait(10) {}
            let _ = tx1.send(2);
        });
        assert_eq!(rx1.recv().unwrap(), 1);
        let (tx2, rx2) = mpsc::channel();
        w.start("second", move |_stop| {
            let _ = tx2.send(3);
        });
        // The first worker was stopped and joined before the second started.
        assert_eq!(rx1.recv().unwrap(), 2);
        assert_eq!(rx2.recv().unwrap(), 3);
        w.stop();
        assert!(!w.is_started());
    }

    #[test]
    fn worker_drop_stops_thread() {
        let (tx, rx) = mpsc::channel();
        {
            let mut w = Worker::new();
            w.start("drop", move |stop| {
                while !stop.wait(10) {}
                let _ = tx.send("stopped");
            });
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), "stopped");
    }
}

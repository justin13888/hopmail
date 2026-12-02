//! Named points where a test can SIGKILL the process, to check that what's durable survives.
//!
//! With the `crash-points` feature, [`point`] kills the process with SIGKILL when the
//! `HOPMAIL_CRASH_AT` environment variable names that point. Without the feature it compiles to
//! nothing. Only `hopmail-e2e`'s tests turn the feature on, as a dev-dependency, so no binary
//! that's built to be deployed has it.

/// SIGKILLs this process if `HOPMAIL_CRASH_AT` is `name`.
#[cfg(feature = "crash-points")]
pub fn point(name: &str) {
    if std::env::var_os("HOPMAIL_CRASH_AT").is_some_and(|v| v == name) {
        let me = rustix::process::getpid();
        let _ = rustix::process::kill_process(me, rustix::process::Signal::KILL);
        // The signal isn't delivered instantly; nothing after this point may run.
        loop {
            std::thread::park();
        }
    }
}

/// Does nothing: built without `crash-points`.
#[cfg(not(feature = "crash-points"))]
#[inline(always)]
pub fn point(_name: &str) {}

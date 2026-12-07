//! Periodic sync of the enclave clock from the hypervisor PTP clock.
//!
//! The enclave has no NTP client. Clock drift can make certificate validation
//! reject a certificate as expired or not yet valid.
//!
//! This module expects a hypervisor PTP clock at `/dev/ptp0`. The enclave
//! kernel must expose that device. [`start`] copies its time into
//! `CLOCK_REALTIME` once, then a thread repeats the copy at a fixed interval.
//!
//! [`start`] reports a failed first copy, and the boot sequence decides what
//! it means for the build (`bootstrap::check_clock`). A failed later copy is
//! logged and leaves the clock unchanged.

use std::fs::File;
use std::os::unix::io::{AsRawFd, RawFd};
use std::thread;
use std::time::Duration;

use nix::sys::time::TimeValLike;
use nix::time::{clock_gettime, clock_settime, ClockId};

/// Hypervisor PTP clock exposed to the enclave by the built-in `ptp_kvm` driver.
const PTP_DEVICE: &str = "/dev/ptp0";

/// Time between sync attempts. A failed attempt leaves the clock unchanged.
const SYNC_INTERVAL: Duration = Duration::from_secs(300);

/// Linux `FD_TO_CLOCKID(fd)` = `((~(clockid_t)fd) << 3) | CLOCKFD`, with
/// `CLOCKFD == 3`. Turns a PTP device fd into a dynamic POSIX clock id.
fn fd_to_clockid(fd: RawFd) -> nix::libc::clockid_t {
    ((!(fd as nix::libc::clockid_t)) << 3) | 3
}

/// Copy the PTP clock of `device` to CLOCK_REALTIME. Returns the offset in
/// whole seconds (new - old) for logging.
fn sync_from_ptp(device: &str) -> Result<i64, String> {
    let dev = File::open(device).map_err(|e| format!("open {device}: {e}"))?;
    let clockid = ClockId::from_raw(fd_to_clockid(dev.as_raw_fd()));

    let host = clock_gettime(clockid).map_err(|e| format!("read PTP clock: {e}"))?;
    let before =
        clock_gettime(ClockId::CLOCK_REALTIME).map_err(|e| format!("read CLOCK_REALTIME: {e}"))?;
    clock_settime(ClockId::CLOCK_REALTIME, host).map_err(|e| format!("set CLOCK_REALTIME: {e}"))?;

    // Keep `dev` open until after the PTP read: closing the fd makes `clockid`
    // invalid.
    drop(dev);
    Ok(host.num_seconds() - before.num_seconds())
}

fn log_synced(device: &str, offset: i64) {
    if offset.abs() >= 1 {
        tracing::info!(
            offset_secs = offset,
            device,
            "disciplined CLOCK_REALTIME from hypervisor PTP"
        );
    } else {
        tracing::debug!(device, "clock within 1s of PTP; no adjustment");
    }
}

fn run(device: &'static str) {
    loop {
        thread::sleep(SYNC_INTERVAL);
        match sync_from_ptp(device) {
            Ok(offset) => log_synced(device, offset),
            Err(e) => tracing::warn!(
                error = %e,
                "PTP clock sync failed; continuing on current clock"
            ),
        }
    }
}

/// Copy the PTP clock once, then start the thread that repeats the copy.
/// An error means that the clock is the boot clock, or that nothing keeps it
/// from drifting. The caller logs it.
pub fn start() -> Result<(), String> {
    start_from(PTP_DEVICE)
}

fn start_from(device: &'static str) -> Result<(), String> {
    let offset = sync_from_ptp(device)
        .map_err(|e| format!("the first copy of the PTP clock failed: {e}"))?;
    log_synced(device, offset);
    thread::Builder::new()
        .name("clock-sync".into())
        .spawn(move || run(device))
        .map_err(|e| format!("the clock-sync thread did not start: {e}"))?;
    tracing::info!(
        device,
        interval_secs = SYNC_INTERVAL.as_secs(),
        "clock-sync thread started"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{fd_to_clockid, start_from};

    /// The open fails before the clock is read or set, and no thread starts.
    #[test]
    fn a_missing_ptp_device_fails_the_start() {
        let err = start_from("/nonexistent/ptp0").unwrap_err();
        assert!(
            err.starts_with("the first copy of the PTP clock failed: open /nonexistent/ptp0"),
            "{err}"
        );
    }

    // Cross-checked against the C macro `((~(clockid_t)fd << 3) | 3)`.
    #[test]
    fn fd_to_clockid_matches_kernel_macro() {
        assert_eq!(fd_to_clockid(0), -5);
        assert_eq!(fd_to_clockid(3), -29);
        assert_eq!(fd_to_clockid(5), -45);
        for fd in 0..64 {
            assert_eq!(fd_to_clockid(fd), ((!fd) << 3) | 3);
        }
    }
}

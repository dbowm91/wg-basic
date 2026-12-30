//! The one-shot local protocol client used by the `serve` and `doctor` roles.
//!
//! One connection carries one request. The response must match both the protocol
//! version and the request id, so a stale or mismatched reply is refused rather
//! than accepted. Protocol errors are projected onto typed `io` errors.

use super::framing::{read_frame_before, write_frame_before, CLIENT_IO_TIMEOUT};
use super::wire::{
    ProtocolError, RequestEnvelope, RequestOperation, ResponseBody, ResponseEnvelope,
    PROTOCOL_VERSION,
};
use nix::{
    errno::Errno,
    fcntl::{fcntl, FcntlArg, FdFlag},
    poll::{poll, PollFd, PollFlags, PollTimeout},
    sys::socket::{
        connect, getsockopt, socket, sockopt, AddressFamily, SockFlag, SockType, UnixAddr,
    },
};
use std::{
    io::{self, Read, Write},
    os::{
        fd::{AsFd, AsRawFd},
        unix::net::UnixStream,
    },
    path::Path,
    time::{Duration, Instant},
};

pub fn request(
    path: impl AsRef<Path>,
    operation: RequestOperation,
    request_id: u64,
) -> io::Result<ResponseBody> {
    request_within(path, operation, request_id, CLIENT_IO_TIMEOUT)
}

/// Sends one request with an explicit transport timeout instead of the default
/// client inactivity bound.
///
/// Callers that hold an outer wall-clock budget (the startup backend probe)
/// pass the remaining budget so one stalled attempt cannot consume the whole
/// wait.
pub fn request_within(
    path: impl AsRef<Path>,
    operation: RequestOperation,
    request_id: u64,
    timeout: Duration,
) -> io::Result<ResponseBody> {
    let deadline = Instant::now().checked_add(timeout);
    let stream = connect_within(path.as_ref(), deadline, timeout)?;
    let mut stream = DeadlineStream {
        stream,
        deadline,
        fallback: timeout,
    };
    let request = RequestEnvelope {
        protocol_version: PROTOCOL_VERSION,
        request_id,
        operation,
    };
    let payload = serde_json::to_vec(&request)
        .map_err(|_| io::Error::other("could not encode protocol request"))?;
    write_frame_before(&mut stream, &payload, deadline)?;
    let payload = read_frame_before(&mut stream, deadline)?;
    let response = serde_json::from_slice::<ResponseEnvelope>(&payload)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "malformed protocol response"))?;
    if response.protocol_version != PROTOCOL_VERSION || response.request_id != request_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "protocol response correlation failed",
        ));
    }
    // Each wire refusal keeps its `ErrorKind` *and* the original
    // `ProtocolError` as the error payload, so a caller can classify on what
    // netd actually said instead of guessing from a lossy transport kind.
    match response.result {
        Ok(body) => Ok(body),
        Err(error) => Err(io::Error::new(io_error_kind(error), error)),
    }
}

/// Connects to a Unix socket without letting a full listener backlog block
/// past the request's absolute deadline.
fn connect_within(
    path: &Path,
    deadline: Option<Instant>,
    timeout: Duration,
) -> io::Result<UnixStream> {
    let address = UnixAddr::new(path).map_err(io::Error::from)?;
    let socket = socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::empty(),
        None,
    )
    .map_err(io::Error::from)?;
    let stream = UnixStream::from(socket);
    fcntl(stream.as_fd(), FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC)).map_err(io::Error::from)?;
    stream.set_nonblocking(true)?;

    loop {
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "connecting to netd socket timed out",
            ));
        }
        match connect(stream.as_raw_fd(), &address) {
            Ok(()) | Err(Errno::EISCONN) => break,
            Err(Errno::EINPROGRESS) | Err(Errno::EALREADY) => {
                wait_writable(&stream, deadline, timeout)?;
                if stream.peer_addr().is_ok() {
                    break;
                }
            }
            Err(Errno::EAGAIN) => {
                // The listener's accept queue is full, so the connection was
                // not queued and poll would report writable immediately.
                let remaining = remaining_time(deadline, timeout);
                if remaining.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "connecting to netd socket timed out",
                    ));
                }
                std::thread::sleep(remaining.min(Duration::from_millis(10)));
            }
            Err(error) => return Err(io::Error::from(error)),
        }
    }
    stream.set_nonblocking(false)?;
    Ok(stream)
}

/// A connected socket whose every read and write is bounded by the request's
/// single absolute deadline instead of restarting the full timeout.
struct DeadlineStream {
    stream: UnixStream,
    deadline: Option<Instant>,
    fallback: Duration,
}

impl DeadlineStream {
    fn remaining(&self) -> io::Result<Duration> {
        let remaining = remaining_time(self.deadline, self.fallback);
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "protocol request deadline exceeded",
            ));
        }
        // A sub-microsecond remaining time would truncate to a zero timeval,
        // which Unix interprets as "no timeout".
        Ok(remaining.max(Duration::from_micros(1)))
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let remaining = self.remaining()?;
        self.stream.set_read_timeout(Some(remaining))?;
        map_deadline_timeout(self.stream.read(buffer))
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let remaining = self.remaining()?;
        self.stream.set_write_timeout(Some(remaining))?;
        map_deadline_timeout(self.stream.write(buffer))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

fn map_deadline_timeout(result: io::Result<usize>) -> io::Result<usize> {
    match result {
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "protocol request deadline exceeded",
            ))
        }
        other => other,
    }
}

/// Waits until a nonblocking connect completes or fails, bounded by the
/// deadline and reporting the socket's pending error.
fn wait_writable(
    stream: &UnixStream,
    deadline: Option<Instant>,
    timeout: Duration,
) -> io::Result<()> {
    loop {
        let remaining = remaining_time(deadline, timeout);
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "connecting to netd socket timed out",
            ));
        }
        let poll_timeout = PollTimeout::try_from(remaining).unwrap_or(PollTimeout::MAX);
        let mut fds = [PollFd::new(stream.as_fd(), PollFlags::POLLOUT)];
        match poll(&mut fds, poll_timeout) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "connecting to netd socket timed out",
                ));
            }
            Ok(_) => {
                let events = fds[0].revents().unwrap_or(PollFlags::POLLERR);
                if events.intersects(
                    PollFlags::POLLOUT
                        | PollFlags::POLLERR
                        | PollFlags::POLLHUP
                        | PollFlags::POLLNVAL,
                ) {
                    let error =
                        getsockopt(stream, sockopt::SocketError).map_err(io::Error::from)?;
                    return if error == 0 {
                        Ok(())
                    } else {
                        Err(io::Error::from_raw_os_error(error))
                    };
                }
            }
            Err(Errno::EINTR) => {}
            Err(error) => return Err(io::Error::from(error)),
        }
    }
}

fn remaining_time(deadline: Option<Instant>, timeout: Duration) -> Duration {
    match deadline {
        Some(deadline) => deadline.saturating_duration_since(Instant::now()),
        None => timeout,
    }
}

/// The transport kind that best summarizes a wire refusal.
///
/// `AlreadyExists` for `Conflict` is load-bearing: it is the historical
/// mapping several callers assert on.
fn io_error_kind(error: ProtocolError) -> io::ErrorKind {
    match error {
        ProtocolError::Unauthorized | ProtocolError::PermissionDenied => {
            io::ErrorKind::PermissionDenied
        }
        ProtocolError::UnsupportedBackend => io::ErrorKind::Unsupported,
        ProtocolError::UnsupportedVersion | ProtocolError::MalformedRequest => {
            io::ErrorKind::InvalidData
        }
        ProtocolError::InternalFailure | ProtocolError::KernelRejected => io::ErrorKind::Other,
        ProtocolError::NotFound => io::ErrorKind::NotFound,
        ProtocolError::Conflict => io::ErrorKind::AlreadyExists,
        ProtocolError::InvalidInput => io::ErrorKind::InvalidInput,
        ProtocolError::BackendFailure => io::ErrorKind::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;
    use std::thread;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_socket_path() -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "wg-basic-protocol-client-{}-{}.sock",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn a_trickling_response_is_bounded_by_the_total_request_deadline() {
        let path = temp_socket_path();
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = Arc::clone(&stop);
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut header = [0u8; 4];
            stream.read_exact(&mut header).unwrap();
            let size = u32::from_be_bytes(header) as usize;
            let mut request = vec![0u8; size];
            stream.read_exact(&mut request).unwrap();
            // Announce a full frame, then trickle one byte at a time. If each
            // read restarted the full timeout, the frame would still complete;
            // under one total deadline it times out mid-frame.
            let frame_size = 64u32;
            stream.write_all(&frame_size.to_be_bytes()).unwrap();
            for _ in 0..frame_size {
                if server_stop.load(Ordering::Relaxed) {
                    break;
                }
                thread::sleep(Duration::from_millis(40));
                if server_stop.load(Ordering::Relaxed) {
                    break;
                }
                if stream.write_all(b" ").is_err() {
                    break;
                }
            }
        });
        let started = Instant::now();
        let error = request_within(&path, RequestOperation::Ping, 1, Duration::from_millis(150))
            .unwrap_err();
        let elapsed = started.elapsed();
        stop.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_file(&path);
        server.join().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(
            elapsed < Duration::from_secs(1),
            "the whole request must stay inside one deadline: {elapsed:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(100),
            "the deadline must be spent before timing out: {elapsed:?}"
        );
    }
}

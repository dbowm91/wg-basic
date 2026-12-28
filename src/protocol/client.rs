//! The one-shot local protocol client used by the `serve` and `doctor` roles.
//!
//! One connection carries one request. The response must match both the protocol
//! version and the request id, so a stale or mismatched reply is refused rather
//! than accepted. Protocol errors are projected onto typed `io` errors.

use super::framing::{read_frame, write_frame, CLIENT_IO_TIMEOUT};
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
    io,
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
    let mut stream = connect_within(path.as_ref(), timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let request = RequestEnvelope {
        protocol_version: PROTOCOL_VERSION,
        request_id,
        operation,
    };
    let payload = serde_json::to_vec(&request)
        .map_err(|_| io::Error::other("could not encode protocol request"))?;
    write_frame(&mut stream, &payload)?;
    let payload = read_frame(&mut stream)?;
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
/// past `timeout`.
fn connect_within(path: &Path, timeout: Duration) -> io::Result<UnixStream> {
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

    let deadline = Instant::now().checked_add(timeout);
    loop {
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

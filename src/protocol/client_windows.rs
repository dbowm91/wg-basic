//! One-shot named-pipe client. The frame and the correlation rules are the
//! same ones the Unix client uses.

use super::framing::{read_frame_before, write_frame_before, CLIENT_IO_TIMEOUT};
use super::wire::{
    ProtocolError, RequestEnvelope, RequestOperation, ResponseBody, ResponseEnvelope,
    PROTOCOL_VERSION,
};
use std::{
    fs::File,
    io,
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
    let name = path
        .as_ref()
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "pipe name is not Unicode"))?;
    let deadline = Instant::now().checked_add(timeout);
    let remaining = remaining_time(deadline, timeout);
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "connecting to netd pipe timed out",
        ));
    }
    let mut stream = TimedPipe {
        file: wg_basic_win32_sys::connect_pipe_within(name, remaining)?,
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
    match response.result {
        Ok(body) => Ok(body),
        Err(error) => Err(io::Error::new(io_error_kind(error), error)),
    }
}

/// Applies the request's absolute remaining deadline to one connected pipe
/// handle instead of restarting the full timeout for every read or write.
struct TimedPipe {
    file: File,
    deadline: Option<Instant>,
    fallback: Duration,
}

impl TimedPipe {
    fn remaining(&self) -> io::Result<Duration> {
        let remaining = remaining_time(self.deadline, self.fallback);
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "protocol request deadline exceeded",
            ));
        }
        Ok(remaining)
    }
}

impl io::Read for TimedPipe {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let remaining = self.remaining()?;
        wg_basic_win32_sys::read_pipe(&self.file, buffer, remaining)
    }
}

impl io::Write for TimedPipe {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let remaining = self.remaining()?;
        wg_basic_win32_sys::write_pipe(&self.file, buffer, remaining)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn remaining_time(deadline: Option<Instant>, fallback: Duration) -> Duration {
    match deadline {
        Some(deadline) => deadline.saturating_duration_since(Instant::now()),
        None => fallback,
    }
}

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

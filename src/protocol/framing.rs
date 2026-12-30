use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

pub const MAX_FRAME_SIZE: usize = 32 * 1024 * 1024;

/// Total time a server spends reading one request frame.
///
/// The per-read timeout of the underlying stream still bounds a silent peer;
/// this budget bounds a peer that trickles bytes fast enough to satisfy every
/// read but never completes the frame.
pub const FRAME_READ_DEADLINE: Duration = Duration::from_secs(10);

/// Total time a server spends writing one response frame.
///
/// The per-write timeout of the underlying stream still bounds a stalled peer;
/// this budget bounds a peer that drains bytes slowly enough to satisfy every
/// write but never completes the frame.
pub const FRAME_WRITE_DEADLINE: Duration = Duration::from_secs(10);

/// Per-connection read and write bound for a protocol client.
///
/// This is a client-side liveness bound, not the server's slow-peer bound. An
/// apply can legitimately run for several seconds per operation (nft is bounded
/// at 5s per invocation, pfctl at 10s per invocation across several calls, and
/// helper waits are 5s + 5s), and a cycle may touch multiple interfaces.
/// Timing out before the server's own bounds would turn a healthy but slow
/// apply into an unknown outcome.
pub const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(120);

pub fn read_frame(reader: &mut impl Read) -> io::Result<Vec<u8>> {
    read_frame_by(reader, None)
}

/// Reads one request frame under a total deadline.
///
/// Client response reads keep [`read_frame`]: an apply can legitimately run
/// longer than this budget, so only the server bounds request framing this way.
pub fn read_frame_within(reader: &mut impl Read, budget: Duration) -> io::Result<Vec<u8>> {
    read_frame_before(reader, Instant::now().checked_add(budget))
}

/// Reads one frame under an absolute deadline already computed by the caller.
///
/// A protocol client passes the same deadline it used for connect and write, so
/// the whole request shares one wall-clock budget instead of restarting it per
/// transport operation.
pub(crate) fn read_frame_before(
    reader: &mut impl Read,
    deadline: Option<Instant>,
) -> io::Result<Vec<u8>> {
    read_frame_by(reader, deadline)
}

fn read_frame_by(reader: &mut impl Read, deadline: Option<Instant>) -> io::Result<Vec<u8>> {
    let mut header = [0_u8; 4];
    read_exact_by(reader, &mut header, deadline)?;
    let size = u32::from_be_bytes(header) as usize;
    if size == 0 || size > MAX_FRAME_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid protocol frame size",
        ));
    }
    let mut payload = vec![0; size];
    read_exact_by(reader, &mut payload, deadline)?;
    Ok(payload)
}

fn read_exact_by(
    reader: &mut impl Read,
    mut buffer: &mut [u8],
    deadline: Option<Instant>,
) -> io::Result<()> {
    while !buffer.is_empty() {
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(frame_deadline_exceeded());
        }
        match reader.read(buffer) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "failed to fill whole buffer",
                ))
            }
            Ok(read) => {
                buffer = &mut buffer[read..];
                if deadline.is_some_and(|deadline| Instant::now() >= deadline) && !buffer.is_empty()
                {
                    return Err(frame_deadline_exceeded());
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error)
                if deadline.is_some()
                    && matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
            {
                // The stream's own per-read timeout expired. Keeping that
                // bound means a silent peer still yields the server after the
                // short inactivity timeout, while the absolute deadline above
                // bounds a peer that keeps trickling bytes.
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "protocol frame read timed out",
                ));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn frame_deadline_exceeded() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "protocol frame read deadline exceeded",
    )
}

pub fn write_frame(writer: &mut impl Write, payload: &[u8]) -> io::Result<()> {
    write_frame_before(writer, payload, None)
}

/// Writes one response frame under a total deadline.
///
/// Client request writes keep [`write_frame`] because connect and read already
/// share one request deadline; the server bounds response framing this way.
pub fn write_frame_within(
    writer: &mut impl Write,
    payload: &[u8],
    budget: Duration,
) -> io::Result<()> {
    write_frame_before(writer, payload, Instant::now().checked_add(budget))
}

/// Writes one frame under an absolute deadline.
///
/// A partial write can consume the whole budget; every later write then sees
/// no remaining time and fails with `TimedOut` instead of restarting the
/// transport timeout.
pub(crate) fn write_frame_before(
    writer: &mut impl Write,
    payload: &[u8],
    deadline: Option<Instant>,
) -> io::Result<()> {
    if payload.is_empty() || payload.len() > MAX_FRAME_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid protocol frame size",
        ));
    }
    let size = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid protocol frame size"))?;
    write_all_before(writer, &size.to_be_bytes(), deadline)?;
    write_all_before(writer, payload, deadline)
}

fn write_all_before(
    writer: &mut impl Write,
    mut buffer: &[u8],
    deadline: Option<Instant>,
) -> io::Result<()> {
    while !buffer.is_empty() {
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(frame_write_deadline_exceeded());
        }
        match writer.write(buffer) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole buffer",
                ))
            }
            Ok(written) => {
                buffer = &buffer[written..];
                if deadline.is_some_and(|deadline| Instant::now() >= deadline) && !buffer.is_empty()
                {
                    return Err(frame_write_deadline_exceeded());
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error)
                if deadline.is_some()
                    && matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
            {
                return Err(frame_write_deadline_exceeded());
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn frame_write_deadline_exceeded() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "protocol frame write deadline exceeded",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn accepts_max_frame_and_rejects_oversized_before_payload_allocation() {
        let mut frame = Vec::from((MAX_FRAME_SIZE as u32).to_be_bytes());
        frame.extend(std::iter::repeat_n(0_u8, MAX_FRAME_SIZE));
        assert_eq!(
            read_frame(&mut Cursor::new(frame)).unwrap().len(),
            MAX_FRAME_SIZE
        );

        let mut oversized = Cursor::new(((MAX_FRAME_SIZE as u32) + 1).to_be_bytes());
        assert_eq!(
            read_frame(&mut oversized).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(oversized.position(), 4);
    }

    #[test]
    fn truncated_and_empty_frames_fail() {
        assert_eq!(
            read_frame(&mut Cursor::new([0, 0, 0])).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_eq!(
            read_frame(&mut Cursor::new([0, 0, 0, 0]))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            read_frame(&mut Cursor::new([0, 0, 0, 2, b'{']))
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn a_trickling_reader_is_bounded_by_the_total_deadline() {
        struct Trickle {
            delivered: usize,
        }
        impl Read for Trickle {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                if self.delivered >= 4 {
                    return Ok(0);
                }
                std::thread::sleep(Duration::from_millis(15));
                self.delivered += 1;
                buffer[0] = 0;
                Ok(1)
            }
        }
        let mut reader = Trickle { delivered: 0 };
        let error = read_frame_within(&mut reader, Duration::from_millis(40)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(reader.delivered < 4, "the deadline must fire mid-frame");
    }

    #[test]
    fn a_trickling_writer_is_bounded_by_the_total_deadline() {
        struct Trickle {
            written: usize,
        }
        impl Write for Trickle {
            fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
                std::thread::sleep(Duration::from_millis(15));
                let take = buffer.len().min(1);
                self.written += take;
                Ok(take)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut writer = Trickle { written: 0 };
        let deadline = Instant::now().checked_add(Duration::from_millis(100));
        let error = write_frame_before(&mut writer, &[0u8; 32], deadline).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(
            writer.written < 36,
            "the deadline must fire before the whole frame is written"
        );
    }

    #[test]
    fn a_trickling_writer_is_bounded_by_write_frame_within() {
        struct Trickle {
            written: usize,
        }
        impl Write for Trickle {
            fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
                std::thread::sleep(Duration::from_millis(15));
                let take = buffer.len().min(1);
                self.written += take;
                Ok(take)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut writer = Trickle { written: 0 };
        let error =
            write_frame_within(&mut writer, &[0u8; 32], Duration::from_millis(40)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(writer.written < 36);
    }

    #[test]
    fn a_stalled_reader_keeps_the_per_read_timeout_within_the_budget() {
        struct Stalled;
        impl Read for Stalled {
            fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::WouldBlock, "idle"))
            }
        }
        let error = read_frame_within(&mut Stalled, Duration::from_secs(1)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }
}

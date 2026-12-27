use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

pub const MAX_FRAME_SIZE: usize = 32 * 1024 * 1024;

/// Total time a server spends reading one request frame.
///
/// The per-read timeout of the underlying stream still bounds a silent peer;
/// this budget bounds a peer that trickles bytes fast enough to satisfy every
/// read but never completes the frame.
pub const FRAME_READ_DEADLINE: Duration = Duration::from_secs(10);

/// Per-connection read and write bound for a protocol client.
///
/// This is a client-side liveness bound, not the server's slow-peer bound. An
/// apply can legitimately run for several seconds per operation (nft is bounded
/// at 5s per invocation, pfctl at 10s per invocation across several calls,
/// Amnezia UAPI at 5s, helper waits at 5s + 5s), and a cycle may touch multiple
/// interfaces. Timing out before the server's own bounds would turn a healthy
/// but slow apply into an unknown outcome.
pub const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(120);

pub fn read_frame(reader: &mut impl Read) -> io::Result<Vec<u8>> {
    read_frame_by(reader, None)
}

/// Reads one request frame under a total deadline.
///
/// Client response reads keep [`read_frame`]: an apply can legitimately run
/// longer than this budget, so only the server bounds request framing this way.
pub fn read_frame_within(reader: &mut impl Read, budget: Duration) -> io::Result<Vec<u8>> {
    read_frame_by(reader, Some(Instant::now() + budget))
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
    if payload.is_empty() || payload.len() > MAX_FRAME_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid protocol frame size",
        ));
    }
    let size = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid protocol frame size"))?;
    writer.write_all(&size.to_be_bytes())?;
    writer.write_all(payload)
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

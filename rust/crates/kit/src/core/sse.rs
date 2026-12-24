//! Server-Sent Events framing shared by the MPP metered session stream and
//! x402 metered streaming.
//!
//! The decoder follows the [HTML Living Standard][sse] closely enough for both
//! protocols: LF and CRLF line endings, multi-line `data:` fields, comments,
//! and lines split anywhere across network chunks. Every buffer it grows is
//! capped, so a peer cannot make it allocate without bound.
//!
//! The encoder writes one complete frame per call, so a caller that sends each
//! frame as one write never interleaves two events.
//!
//! [sse]: https://html.spec.whatwg.org/multipage/server-sent-events.html

use super::{Error, Result};

/// A parsed Server-Sent Event frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub data: String,
    pub id: Option<String>,
    pub retry: Option<u64>,
}

#[derive(Default)]
struct PartialSseEvent {
    event: Option<String>,
    data: String,
    id: Option<String>,
    retry: Option<u64>,
}

/// Longest SSE line [`SseDecoder`] buffers while waiting for its newline.
pub const MAX_SSE_LINE_BYTES: usize = 1024 * 1024;

/// Largest event [`SseDecoder`] assembles from its `data` lines.
pub const MAX_SSE_EVENT_BYTES: usize = 1024 * 1024;

/// Incremental SSE decoder.
///
/// Feed raw HTTP chunks with [`push_chunk`](Self::push_chunk). It returns all
/// complete events decoded from that chunk and retains partial data internally.
/// A line longer than [`MAX_SSE_LINE_BYTES`] or an event larger than
/// [`MAX_SSE_EVENT_BYTES`] is an error, so a stream cannot grow the buffer
/// without bound.
#[derive(Default)]
pub struct SseDecoder {
    /// Bytes of the line in progress; never holds a newline.
    buffer: Vec<u8>,
    current: PartialSseEvent,
}

impl SseDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_chunk(&mut self, chunk: &[u8]) -> Result<Vec<SseEvent>> {
        let mut events = vec![];
        let mut rest = chunk;
        // Only the new bytes are scanned for a newline, and a line is decoded
        // once it is complete, so a character split across chunks is intact.
        while let Some(index) = rest.iter().position(|byte| *byte == b'\n') {
            self.extend_line(&rest[..index])?;
            rest = &rest[index + 1..];
            let mut line = std::mem::take(&mut self.buffer);
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            if let Some(event) = self.process_line(&decode_line(line)?)? {
                events.push(event);
            }
        }
        self.extend_line(rest)?;
        Ok(events)
    }

    fn extend_line(&mut self, bytes: &[u8]) -> Result<()> {
        if self.buffer.len() + bytes.len() > MAX_SSE_LINE_BYTES {
            return Err(Error::Other(format!(
                "SSE line exceeds {MAX_SSE_LINE_BYTES} bytes"
            )));
        }
        self.buffer.extend_from_slice(bytes);
        Ok(())
    }

    /// Flush an incomplete final event, if any, at EOF.
    pub fn finish(&mut self) -> Result<Vec<SseEvent>> {
        let mut events = vec![];
        if !self.buffer.is_empty() {
            let mut line = std::mem::take(&mut self.buffer);
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            if let Some(event) = self.process_line(&decode_line(line)?)? {
                events.push(event);
            }
        }
        if let Some(event) = self.dispatch_current() {
            events.push(event);
        }
        Ok(events)
    }

    fn process_line(&mut self, line: &str) -> Result<Option<SseEvent>> {
        if line.is_empty() {
            return Ok(self.dispatch_current());
        }
        if line.starts_with(':') {
            return Ok(None);
        }

        let (field, value) = match line.split_once(':') {
            Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
            None => (line, ""),
        };

        match field {
            "event" => self.current.event = Some(value.to_string()),
            "data" => {
                if self.current.data.len() + value.len() + 1 > MAX_SSE_EVENT_BYTES {
                    return Err(Error::Other(format!(
                        "SSE event data exceeds {MAX_SSE_EVENT_BYTES} bytes"
                    )));
                }
                if !self.current.data.is_empty() {
                    self.current.data.push('\n');
                }
                self.current.data.push_str(value);
            }
            "id" => self.current.id = Some(value.to_string()),
            "retry" => {
                self.current.retry = value.parse().ok();
            }
            _ => {}
        }
        Ok(None)
    }

    fn dispatch_current(&mut self) -> Option<SseEvent> {
        if self.current.event.is_none()
            && self.current.data.is_empty()
            && self.current.id.is_none()
            && self.current.retry.is_none()
        {
            return None;
        }

        let current = std::mem::take(&mut self.current);
        Some(SseEvent {
            event: current.event,
            data: current.data,
            id: current.id,
            retry: current.retry,
        })
    }
}

fn decode_line(line: Vec<u8>) -> Result<String> {
    String::from_utf8(line).map_err(|e| Error::Other(format!("SSE line is not valid UTF-8: {e}")))
}

/// SSE comment frame a server sends to keep an idle connection open.
pub const SSE_KEEPALIVE_FRAME: &str = ": keepalive\n\n";

/// Format one SSE frame: `event:`, one `data:` line per line of `data`, then
/// the blank line that dispatches it.
///
/// Frames never carry `id:`: neither protocol's streams are resumable via
/// `Last-Event-ID`. An event name that is empty or holds a line break would
/// split the frame, so it is refused rather than escaped.
pub fn encode_event(event: &str, data: &str) -> Result<String> {
    if event.is_empty() || event.contains(['\r', '\n']) {
        return Err(Error::Other(format!("invalid SSE event name: {event:?}")));
    }
    if data.len() > MAX_SSE_EVENT_BYTES {
        return Err(Error::Other(format!(
            "SSE event data exceeds {MAX_SSE_EVENT_BYTES} bytes"
        )));
    }
    // `event: ` + name + `\n` + per line `data: ` + `\n`, + the final `\n`.
    let mut frame = String::with_capacity(event.len() + data.len() + 16);
    frame.push_str("event: ");
    frame.push_str(event);
    frame.push('\n');
    for line in split_lines(data) {
        frame.push_str("data: ");
        frame.push_str(line);
        frame.push('\n');
    }
    frame.push('\n');
    debug_assert!(frame.ends_with("\n\n"));
    Ok(frame)
}

/// Split on CRLF, CR or LF, the three line terminators a decoder accepts, so
/// a terminator inside `data` becomes a line break rather than a dispatch.
fn split_lines(data: &str) -> impl Iterator<Item = &str> {
    let mut rest = Some(data);
    std::iter::from_fn(move || {
        let current = rest?;
        match current.find(['\r', '\n']) {
            Some(index) => {
                let terminator = if current[index..].starts_with("\r\n") {
                    2
                } else {
                    1
                };
                rest = Some(&current[index + terminator..]);
                Some(&current[..index])
            }
            None => {
                rest = None;
                Some(current)
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_decoder_handles_split_chunks() {
        let mut decoder = SseDecoder::new();
        assert!(decoder
            .push_chunk(b"event: message\ndata: {\"delta\"")
            .unwrap()
            .is_empty());
        let events = decoder
            .push_chunk(b":\"hi\"}\n\n")
            .expect("second chunk dispatches");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event.as_deref(), Some("message"));
        assert_eq!(events[0].data, r#"{"delta":"hi"}"#);
    }

    #[test]
    fn sse_decoder_handles_metadata_crlf_comments_and_finish() {
        let mut decoder = SseDecoder::new();
        let events = decoder
            .push_chunk(
                b": keepalive\r\nid: evt-1\r\nretry: 250\r\ndata: hello\r\ndata: world\r\n\r\n",
            )
            .unwrap();
        assert_eq!(
            events,
            vec![SseEvent {
                event: None,
                data: "hello\nworld".to_string(),
                id: Some("evt-1".to_string()),
                retry: Some(250),
            }]
        );

        assert!(decoder
            .push_chunk(b"retry: nope\nunknown\n\n")
            .unwrap()
            .is_empty());
        assert!(decoder
            .push_chunk(b"event: message\ndata: tail")
            .unwrap()
            .is_empty());
        let events = decoder.finish().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event.as_deref(), Some("message"));
        assert_eq!(events[0].data, "tail");
    }

    #[test]
    fn sse_decoder_rejects_invalid_utf8() {
        let err = SseDecoder::new().push_chunk(&[0xff, b'\n']).unwrap_err();
        assert!(err.to_string().contains("valid UTF-8"));
    }

    #[test]
    fn sse_decoder_keeps_a_character_split_across_chunks() {
        let mut decoder = SseDecoder::new();
        let text = "data: caf\u{e9}\n\n".as_bytes();
        let split = text.len() - 3;
        assert!(decoder.push_chunk(&text[..split]).unwrap().is_empty());
        let events = decoder.push_chunk(&text[split..]).unwrap();
        assert_eq!(events[0].data, "caf\u{e9}");
    }

    #[test]
    fn sse_decoder_bounds_an_unterminated_line() {
        let mut decoder = SseDecoder::new();
        let chunk = vec![b'A'; 64 * 1024];
        let mut buffered = 0;
        let err = loop {
            match decoder.push_chunk(&chunk) {
                Ok(events) => {
                    assert!(events.is_empty());
                    buffered += chunk.len();
                    assert!(buffered <= MAX_SSE_LINE_BYTES, "line grew past the cap");
                }
                Err(err) => break err,
            }
        };
        assert!(err.to_string().contains("SSE line exceeds"), "{err}");

        // A line at the cap still decodes.
        let mut decoder = SseDecoder::new();
        let mut line = b"data: ".to_vec();
        line.resize(MAX_SSE_LINE_BYTES, b'A');
        assert!(decoder.push_chunk(&line).unwrap().is_empty());
        let events = decoder.push_chunk(b"\n\n").unwrap();
        assert_eq!(events[0].data.len(), MAX_SSE_LINE_BYTES - "data: ".len());
    }

    #[test]
    fn sse_decoder_bounds_an_event_built_from_many_lines() {
        let mut decoder = SseDecoder::new();
        let mut line = b"data: ".to_vec();
        line.extend(std::iter::repeat_n(b'A', 64 * 1024));
        line.push(b'\n');
        let mut pushed = 0;
        let err = loop {
            match decoder.push_chunk(&line) {
                Ok(events) => {
                    assert!(events.is_empty());
                    pushed += line.len();
                    assert!(pushed <= 2 * MAX_SSE_EVENT_BYTES, "event grew past the cap");
                }
                Err(err) => break err,
            }
        };
        assert!(err.to_string().contains("SSE event data exceeds"), "{err}");
    }

    #[test]
    fn encoder_round_trips_through_the_decoder() {
        for data in ["", "one", "two\nlines", "crlf\r\nand\rcr", "trailing\n"] {
            let frame = encode_event("x402-payment-required", data).unwrap();
            let mut decoder = SseDecoder::new();
            let events = decoder.push_chunk(frame.as_bytes()).unwrap();
            assert_eq!(events.len(), 1, "{data:?}");
            assert_eq!(events[0].event.as_deref(), Some("x402-payment-required"));
            let expected = data.replace("\r\n", "\n").replace('\r', "\n");
            assert_eq!(events[0].data, expected);
            assert_eq!(events[0].id, None, "frames never carry an id");
        }
    }

    #[test]
    fn encoder_refuses_event_names_that_would_split_the_frame() {
        assert!(encode_event("", "x").is_err());
        assert!(encode_event("a\nb", "x").is_err());
        assert!(encode_event("a\rb", "x").is_err());
        assert!(encode_event("message", "x").is_ok());
    }

    #[test]
    fn encoder_refuses_data_past_the_decoder_cap() {
        let data = "A".repeat(MAX_SSE_EVENT_BYTES + 1);
        assert!(encode_event("message", &data).is_err());
    }

    #[test]
    fn keepalive_is_a_comment_the_decoder_skips() {
        let mut decoder = SseDecoder::new();
        assert!(decoder
            .push_chunk(SSE_KEEPALIVE_FRAME.as_bytes())
            .unwrap()
            .is_empty());
    }
}

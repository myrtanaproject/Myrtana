//! Control-port reply framing: stem's `socket.recv_message` (control-spec section 2.3), pure.
//!
//! A line is `CCC<div><content>\r\n` with `CCC` three of `[a-zA-Z0-9]` and `<div>` one of
//! `' '` (the last line), `'-'` (a mid-reply line) or `'+'` (a data line: the data block follows
//! up to a lone `.\r\n`; a leading `..` loses one dot; the block lines are joined by `'\n'`).
//! The content is kept as bytes, erased on drop; it is decoded as UTF-8 with replacement only when
//! read as text (stem's `_to_unicode`). Size limits guard against an endless reply.

use std::fmt;

use zeroize::Zeroizing;

/// The longest line accepted, CRLF included.
pub const MAX_LINE_LEN: usize = 16 * 1024;
/// The largest reply accepted (sum of the raw lines).
pub const MAX_REPLY_LEN: usize = 1024 * 1024;

/// A malformed reply (stem `ProtocolError`) or a reply over the limits. No content in the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// The line does not start with `CCC` + divider.
    BadPrefix,
    /// The line does not end with CRLF.
    NoCrlf,
    /// A line or the reply is over [`MAX_LINE_LEN`] / [`MAX_REPLY_LEN`].
    TooLong,
}

/// One reply line: status code, divider, content (without CRLF; for '+' the data block).
pub struct ReplyLine {
    pub code: [u8; 3],
    pub divider: u8,
    content: Zeroizing<Vec<u8>>,
}

impl ReplyLine {
    /// The status code as text (three ASCII alphanumerics).
    pub fn code_str(&self) -> &str {
        std::str::from_utf8(&self.code).unwrap_or("???")
    }

    /// The raw content bytes.
    pub fn content_bytes(&self) -> &[u8] {
        &self.content
    }

    /// The content decoded as UTF-8 with replacement (stem `_to_unicode`).
    pub fn content_text(&self) -> Zeroizing<String> {
        Zeroizing::new(String::from_utf8_lossy(&self.content).into_owned())
    }
}

/// A complete reply (stem `ControlMessage`). Never empty. `Debug` shows only the codes.
pub struct Reply {
    lines: Vec<ReplyLine>,
}

impl Reply {
    /// The lines in order.
    pub fn lines(&self) -> &[ReplyLine] {
        &self.lines
    }

    /// stem `ControlMessage.is_ok`: any line has the code 250.
    pub fn is_ok(&self) -> bool {
        self.lines.iter().any(|l| &l.code == b"250")
    }

    /// The status code of the first line (stem `content()[0][0]`).
    pub fn first_code(&self) -> &str {
        self.lines[0].code_str()
    }
}

impl fmt::Debug for Reply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let codes: Vec<&str> = self.lines.iter().map(ReplyLine::code_str).collect();
        write!(f, "Reply(codes={codes:?}, content=[redacted])")
    }
}

/// Incremental framer: feed it whole raw lines (each ending with `\n`, as `readline` gives them);
/// it returns the reply when its last line arrives.
#[derive(Default)]
pub struct ReplyFramer {
    lines: Vec<ReplyLine>,
    data: Option<ReplyLine>, // the '+' line whose data block is being read
    total: usize,
}

impl fmt::Debug for ReplyFramer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ReplyFramer(lines={}, total={})",
            self.lines.len(),
            self.total
        )
    }
}

fn is_prefix_char(c: u8) -> bool {
    c.is_ascii_alphanumeric()
}

impl ReplyFramer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds one raw line (end of stream is the caller's: stem `SocketClosed`). Returns
    /// `Ok(Some(reply))` when the reply is complete; the framer is then ready for the next one.
    pub fn push_line(&mut self, raw: &[u8]) -> Result<Option<Reply>, FrameError> {
        if raw.len() > MAX_LINE_LEN {
            return Err(FrameError::TooLong);
        }
        self.total = self.total.saturating_add(raw.len());
        if self.total > MAX_REPLY_LEN {
            return Err(FrameError::TooLong);
        }
        if let Some(mut line) = self.data.take() {
            if !raw.ends_with(b"\r\n") {
                return Err(FrameError::NoCrlf);
            }
            if raw == b".\r\n" {
                self.lines.push(line);
                return Ok(None);
            }
            let mut body = &raw[..raw.len() - 2];
            if body.starts_with(b"..") {
                body = &body[1..];
            }
            // stem: content_block += b'\n' + line, the block starting with the '+' line content
            line.content.push(b'\n');
            line.content.extend_from_slice(body);
            self.data = Some(line);
            return Ok(None);
        }
        if raw.len() < 4 || !raw[..3].iter().all(|&c| is_prefix_char(c)) {
            return Err(FrameError::BadPrefix);
        }
        let divider = raw[3];
        if !matches!(divider, b' ' | b'-' | b'+') {
            return Err(FrameError::BadPrefix);
        }
        if !raw.ends_with(b"\r\n") {
            return Err(FrameError::NoCrlf);
        }
        // stem: content = line[4:-2]. The divider is not '\r', so a line ending with CRLF has at
        // least 6 bytes and 4 <= len - 2.
        let content = raw[4..raw.len() - 2].to_vec();
        let line = ReplyLine {
            code: [raw[0], raw[1], raw[2]],
            divider,
            content: Zeroizing::new(content),
        };
        match divider {
            b' ' => {
                self.lines.push(line);
                self.total = 0;
                Ok(Some(Reply {
                    lines: std::mem::take(&mut self.lines),
                }))
            }
            b'-' => {
                self.lines.push(line);
                Ok(None)
            }
            _ => {
                self.data = Some(line);
                Ok(None)
            }
        }
    }
}

/// Frames a whole reply from bytes (for tests and fixed data). `Ok(None)` if the bytes end before
/// the reply does; bytes after the reply are ignored.
pub fn parse_reply(bytes: &[u8]) -> Result<Option<Reply>, FrameError> {
    let mut framer = ReplyFramer::new();
    let mut rest = bytes;
    while !rest.is_empty() {
        let cut = rest
            .iter()
            .position(|&b| b == b'\n')
            .map_or(rest.len(), |i| i + 1);
        let (line, tail) = rest.split_at(cut);
        rest = tail;
        if let Some(r) = framer.push_line(line)? {
            return Ok(Some(r));
        }
    }
    Ok(None)
}

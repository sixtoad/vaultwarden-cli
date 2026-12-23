//! The owner's typed lines: from a terminal, or from the wizard's pipe.
use std::io::{BufRead, Read};
use std::sync::mpsc::SyncSender;
use zeroize::Zeroizing;

/// Longer than any spelling of a code; the rest of a longer line is discarded.
pub const MAX_LINE: usize = 64;

/// No `Debug`: a line is the comparison code.
pub enum ConsoleInput {
    /// One line without its end, or an empty one for a line that is too long
    /// or not UTF-8: not a code either way.
    Line(Zeroizing<String>),
    /// End of input: the console is gone.
    Closed,
}

/// Lines that wait to be looked at; the rest stays in the pipe.
pub const MAX_WAITING_LINES: usize = 8;

/// Reads lines until the end of `input` or until nobody listens.
pub fn read_lines(mut input: impl BufRead, lines: &SyncSender<ConsoleInput>) {
    loop {
        let mut line = Zeroizing::new(Vec::with_capacity(MAX_LINE + 1));
        let limit = u64::try_from(MAX_LINE + 1).unwrap_or(u64::MAX);
        let next = match input.by_ref().take(limit).read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => ConsoleInput::Closed,
            Ok(_) if line.last() == Some(&b'\n') => {
                let text = std::str::from_utf8(&line).unwrap_or_default();
                ConsoleInput::Line(Zeroizing::new(text.trim().to_owned()))
            }
            // A line without an end is never taken for a whole one.
            Ok(_) if line.len() <= MAX_LINE => ConsoleInput::Closed,
            Ok(_) => {
                discard_line(&mut input);
                ConsoleInput::Line(Zeroizing::default())
            }
        };
        let closed = matches!(next, ConsoleInput::Closed);
        if lines.send(next).is_err() || closed {
            return;
        }
    }
}

fn discard_line(input: &mut impl BufRead) {
    loop {
        let (used, done) = match input.fill_buf() {
            Ok([]) | Err(_) => return,
            Ok(buffer) => buffer
                .iter()
                .position(|b| *b == b'\n')
                .map_or((buffer.len(), false), |at| (at + 1, true)),
        };
        input.consume(used);
        if done {
            return;
        }
    }
}

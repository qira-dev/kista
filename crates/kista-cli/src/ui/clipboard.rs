//! Copy to the desktop clipboard. The desktop's own tool is tried first, because several
//! common terminals (GNOME Terminal among them) ignore the OSC 52 escape sequence.

use std::io::{self, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc::Sender;
use std::thread;
use std::time::{Duration, Instant};

use crate::ui::app::Event;

/// `(variable that must be set, program, arguments)`.
const TOOLS: [(&str, &str, &[&str]); 3] = [
    ("WAYLAND_DISPLAY", "wl-copy", &[]),
    ("DISPLAY", "xclip", &["-selection", "clipboard"]),
    ("DISPLAY", "xsel", &["--clipboard", "--input"]),
];

/// Runs off the interface thread and reports how the text was copied.
pub fn copy(text: String, tx: Sender<Event>) {
    thread::spawn(move || {
        // Over SSH the desktop of this machine is not where the user is.
        let remote = std::env::var_os("SSH_CONNECTION").is_some();
        let tool = TOOLS.iter().find_map(|(variable, program, args)| {
            let usable = !remote && std::env::var_os(variable).is_some();
            (usable && pipe_to(program, args, text.as_bytes())).then_some(*program)
        });
        if tool.is_none() {
            let mut out = io::stdout().lock();
            let _ = write!(out, "\x1b]52;c;{}\x07", base64(text.as_bytes()));
            let _ = out.flush();
        }
        let _ = tx.send(Event::Copied(tool));
    });
}

/// True when the program took the text and ended successfully.
fn pipe_to(program: &str, args: &[&str], text: &[u8]) -> bool {
    let spawned = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = spawned else {
        return false;
    };
    // Dropping stdin ends the input.
    let written = child
        .stdin
        .take()
        .is_some_and(|mut stdin| stdin.write_all(text).is_ok());
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(2) {
        match child.try_wait() {
            Ok(Some(status)) => return written && status.success(),
            Ok(None) => thread::sleep(Duration::from_millis(10)),
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    false
}

fn base64(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let byte = |i: usize| u32::from(chunk.get(i).copied().unwrap_or(0));
        let n = byte(0) << 16 | byte(1) << 8 | byte(2);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(TABLE[(n >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{base64, pipe_to};

    #[test]
    fn base64_pads_like_rfc_4648() {
        for (input, expected) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(input.as_bytes()), expected);
        }
    }

    #[test]
    fn only_a_successful_tool_counts_as_copied() {
        assert!(pipe_to("cat", &[], b"text"));
        assert!(!pipe_to("false", &[], b"text"));
        assert!(!pipe_to("kista-no-such-program", &[], b"text"));
    }
}

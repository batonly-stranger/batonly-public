//! Run the CLI with its standard input and standard error on a
//! pseudo-terminal, as a person at a terminal would: the safety-word
//! prompts refuse to run otherwise. Standard output stays a pipe (the link
//! `pair show` prints is read from it).

#![allow(dead_code)]

use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};

/// How long [`Tty::wait`] waits for the last of the terminal's output once
/// the child has ended.
const DRAIN_LIMIT: Duration = Duration::from_secs(30);

/// A child on a terminal: what it printed to the terminal (standard error,
/// and the echo of what was typed) is collected as it comes.
pub struct Tty {
    pub child: Child,
    master: File,
    screen: Arc<Mutex<Vec<u8>>>,
    /// Signalled when the reader has read the terminal to its end.
    drained: Receiver<()>,
}

/// A new terminal: its controlling end, and the end a child gets.
pub fn open() -> (File, File) {
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let name = ptsname(&master, Vec::new()).unwrap();
    let slave = OpenOptions::new()
        .read(true)
        .write(true)
        .open(name.to_str().unwrap())
        .unwrap();
    (File::from(master), slave)
}

/// Spawn `cmd` with standard input and standard error on a new terminal
/// (standard output piped).
pub fn spawn(cmd: Command) -> Tty {
    spawn_typed(cmd, b"")
}

/// [`spawn`], with `typed` already typed at the terminal before the child
/// starts: the bytes are waiting in the terminal's input when the child
/// first looks at it.
pub fn spawn_typed(mut cmd: Command, typed: &[u8]) -> Tty {
    let (mut master, slave) = open();
    if !typed.is_empty() {
        // The terminal end the child gets is open, so the bytes are kept
        // in its input queue until the child reads or discards them.
        master.write_all(typed).unwrap();
    }
    cmd.stdin(Stdio::from(slave.try_clone().unwrap()))
        .stderr(Stdio::from(slave))
        .stdout(Stdio::piped());
    let child = cmd.spawn().unwrap();
    // The parent's ends of the terminal go with `cmd`.
    drop(cmd);
    let screen = Arc::new(Mutex::new(Vec::new()));
    let (mut reader, sink) = (master.try_clone().unwrap(), Arc::clone(&screen));
    let (done, drained) = channel();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        // Ends when the terminal closes (EOF or EIO once the child is gone).
        while let Ok(n) = reader.read(&mut buf) {
            if n == 0 {
                break;
            }
            sink.lock().unwrap().extend_from_slice(&buf[..n]);
        }
        let _ = done.send(());
    });
    Tty {
        child,
        master,
        screen,
        drained,
    }
}

impl Tty {
    /// Type `text` at the terminal.
    pub fn send(&mut self, text: &[u8]) {
        self.master.write_all(text).unwrap();
    }

    /// Whether the terminal's echo is on now (its settings are the same
    /// read from either end).
    pub fn echo_on(&self) -> bool {
        rustix::termios::tcgetattr(&self.master)
            .unwrap()
            .local_modes
            .contains(rustix::termios::LocalModes::ECHO)
    }

    /// What the terminal shows so far.
    pub fn screen(&self) -> String {
        String::from_utf8_lossy(&self.screen.lock().unwrap()).into_owned()
    }

    /// Wait until the terminal shows `text`, at most `limit`.
    pub fn wait_for(&self, text: &str, limit: Duration) -> bool {
        let start = Instant::now();
        while start.elapsed() < limit {
            if self.screen().contains(text) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    /// Wait for the child, killing it after `limit`: whether it succeeded,
    /// its standard output, and what the terminal showed.
    pub fn wait(mut self, limit: Duration) -> (bool, String, String) {
        let start = Instant::now();
        while self.child.try_wait().unwrap().is_none() {
            if start.elapsed() > limit {
                let _ = self.child.kill();
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let out = self.child.wait_with_output().unwrap();
        // The last of the terminal's output: the reader ends once the
        // terminal is closed by the child, which has ended.
        let _ = self.drained.recv_timeout(DRAIN_LIMIT);
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&self.screen.lock().unwrap()).into_owned(),
        )
    }
}

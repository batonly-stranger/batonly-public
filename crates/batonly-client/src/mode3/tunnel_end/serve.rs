//! One served connection: the stream's bytes into the server's stdin, the
//! server's stdout into the stream, until either side ends.

use std::io;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::oneshot;
use tokio::time::Instant;

use super::server::{ServerControl, ServerProcess};

/// How long B's FIN may trail the server's failed exit and still count as
/// having caused it.
#[cfg(not(test))]
const FIN_AFTER_EXIT: Duration = Duration::from_millis(500);
/// Long in tests, so that "stop cuts the wait" is told apart from the
/// wait running out even on a loaded machine.
#[cfg(test)]
const FIN_AFTER_EXIT: Duration = Duration::from_secs(5);

/// How a served connection ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServeEnd {
    /// The server exited cleanly, or with an error after B had closed its
    /// side, and the stream was closed with FIN.
    Closed,
    /// Retired (`conn + 1` attached), frozen or closed by A: the server was
    /// killed and the stream reset.
    Stopped,
    /// The stream died (B's RST, a dead link, a protocol error): the server
    /// was killed.
    StreamFailed(io::ErrorKind, String),
    /// The server failed (exited non-zero, broke its pipes, or didn't finish
    /// exiting): it was killed and the stream reset.
    ServerFailed(String),
}

/// How one direction of the copy ended.
enum Pump {
    /// The source ended (EOF).
    Eof,
    /// Reading the source failed.
    Read(io::Error),
    /// Writing the destination failed.
    Write(io::Error),
}

async fn pump<R, W>(r: &mut R, w: &mut W) -> Pump
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match r.read(&mut buf).await {
            Ok(0) => return Pump::Eof,
            Ok(n) => n,
            Err(e) => return Pump::Read(e),
        };
        if let Err(e) = w.write_all(&buf[..n]).await {
            return Pump::Write(e);
        }
        if let Err(e) = w.flush().await {
            return Pump::Write(e);
        }
    }
}

/// Stream to server. Takes the read half and the server's input by value,
/// so the input is closed (EOF for the server) as soon as the stream's FIN
/// arrives, and hands the read half back.
async fn upstream<S>(
    mut r: ReadHalf<S>,
    mut input: Box<dyn AsyncWrite + Send + Unpin>,
) -> (ReadHalf<S>, Pump)
where
    S: AsyncRead + AsyncWrite,
{
    let end = pump(&mut r, &mut input).await;
    let _ = input.shutdown().await;
    drop(input);
    (r, end)
}

/// Server to stream. Takes both by value and hands the write half back, so
/// the future can stay pinned across `select!` rounds (a copy dropped
/// mid-write would lose bytes).
async fn downstream<S>(
    mut output: Box<dyn AsyncRead + Send + Unpin>,
    mut w: WriteHalf<S>,
) -> (WriteHalf<S>, Pump)
where
    S: AsyncRead + AsyncWrite,
{
    let end = pump(&mut output, &mut w).await;
    (w, end)
}

/// Serves one connection until it ends or `stop` fires (or is dropped).
/// `grace` bounds the waits of an ending connection: the server's exit after
/// its output closed (and the reverse), and B's FIN after A's.
#[allow(clippy::too_many_lines)] // one connection's life, in order
pub(super) async fn serve<S>(
    stream: S,
    server: ServerProcess,
    mut stop: oneshot::Receiver<()>,
    grace: Duration,
) -> ServeEnd
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let ServerProcess {
        input,
        output,
        mut control,
    } = server;
    let (r, w) = tokio::io::split(stream);
    let up = upstream(r, input);
    let down = downstream(output, w);
    tokio::pin!(up, down);
    let mut reader: Option<ReadHalf<S>> = None;
    // B's FIN arrived (the stream to the server ended cleanly).
    let mut peer_fin = false;
    let mut writer: Option<WriteHalf<S>> = None;
    let mut exited: Option<io::Result<bool>> = None;
    // Set once the output closed or the server exited: the other must follow
    // by then.
    let mut deadline: Option<Instant> = None;
    loop {
        if writer.is_some() && exited.is_some() {
            break;
        }
        let tick = async {
            match deadline {
                Some(d) => tokio::time::sleep_until(d).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = &mut stop => return stopped(control.as_mut()).await,
            (r, end) = &mut up, if reader.is_none() => {
                match end {
                    Pump::Read(e) => {
                        control.kill().await;
                        return ServeEnd::StreamFailed(e.kind(), e.to_string());
                    }
                    // B's FIN (the server's stdin is now closed), or the server
                    // stopped reading: its exit decides.
                    Pump::Eof => peer_fin = true,
                    Pump::Write(_) => {}
                }
                reader = Some(r);
            }
            (w, end) = &mut down, if writer.is_none() => match end {
                Pump::Eof => {
                    writer = Some(w);
                    deadline.get_or_insert_with(|| Instant::now() + grace);
                }
                Pump::Read(e) => {
                    control.kill().await;
                    return ServeEnd::ServerFailed(format!("reading the server's output: {e}"));
                }
                Pump::Write(e) => {
                    control.kill().await;
                    return ServeEnd::StreamFailed(e.kind(), e.to_string());
                }
            },
            st = control.wait(), if exited.is_none() => {
                exited = Some(st);
                deadline.get_or_insert_with(|| Instant::now() + grace);
            }
            () = tick => {
                control.kill().await;
                return ServeEnd::ServerFailed("the server didn't finish exiting".into());
            }
        }
    }
    // Whatever the server left behind in its process group goes too.
    control.kill().await;
    // A server that fails once B has closed its side ended the connection
    // as B wanted: msb's server exits with "early eof" when B's client
    // closes without a full SSH disconnect (seen on msb 0.7.14). B's FIN may
    // be a moment behind the exit that it caused.
    if matches!(exited, Some(Ok(false))) && reader.is_none() {
        tokio::select! {
            _ = &mut stop => return ServeEnd::Stopped,
            r = tokio::time::timeout(FIN_AFTER_EXIT, up.as_mut()) => {
                if let Ok((r, end)) = r {
                    peer_fin = matches!(end, Pump::Eof);
                    reader = Some(r);
                }
            }
        }
    }
    match exited {
        Some(Ok(true)) => {}
        Some(Ok(false)) if peer_fin => {}
        Some(Ok(false)) => return ServeEnd::ServerFailed("the server exited with an error".into()),
        Some(Err(e)) => return ServeEnd::ServerFailed(format!("waiting for the server: {e}")),
        None => unreachable!("the loop ends only after the exit"),
    }
    // A's FIN, then B's: read the stream to its end (discarding what the
    // server can no longer take) within the grace time, so the stream ends
    // cleanly. If B doesn't close in time, dropping the stream resets it.
    let Some(mut w) = writer else {
        unreachable!("the loop ends only after the output closed")
    };
    if let Err(e) = w.shutdown().await {
        return ServeEnd::StreamFailed(e.kind(), e.to_string());
    }
    let drain = async {
        let mut r = match reader {
            Some(r) => r,
            None => up.as_mut().await.0,
        };
        let mut sink = tokio::io::sink();
        pump(&mut r, &mut sink).await
    };
    tokio::select! {
        _ = &mut stop => ServeEnd::Stopped,
        end = tokio::time::timeout(grace, drain) => match end {
            Ok(Pump::Read(e)) => ServeEnd::StreamFailed(e.kind(), e.to_string()),
            Ok(_) | Err(_) => ServeEnd::Closed,
        },
    }
}

async fn stopped(control: &mut dyn ServerControl) -> ServeEnd {
    control.kill().await;
    ServeEnd::Stopped
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use async_trait::async_trait;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    const T: Duration = Duration::from_secs(20);

    /// An in-memory echo server: what goes into its input comes out of its
    /// output; it exits (successfully) when its input closes.
    struct Echo {
        task: Option<tokio::task::JoinHandle<()>>,
        killed: Arc<AtomicBool>,
    }

    #[async_trait]
    impl ServerControl for Echo {
        async fn wait(&mut self) -> io::Result<bool> {
            match self.task.as_mut() {
                Some(t) => {
                    let ok = t.await.is_ok();
                    self.task = None;
                    Ok(ok)
                }
                None => std::future::pending().await,
            }
        }
        async fn kill(&mut self) {
            // Killed while running (kill() also comes after an exit).
            if let Some(t) = self.task.take() {
                t.abort();
                let _ = t.await;
                self.killed.store(true, Ordering::SeqCst);
            }
        }
    }

    fn echo() -> (ServerProcess, Arc<AtomicBool>) {
        let (input, mut from_a) = duplex(4096);
        let (mut to_a, output) = duplex(4096);
        let task = tokio::spawn(async move {
            tokio::io::copy(&mut from_a, &mut to_a).await.unwrap();
            to_a.shutdown().await.unwrap();
        });
        let killed = Arc::new(AtomicBool::new(false));
        (
            ServerProcess {
                input: Box::new(input),
                output: Box::new(output),
                control: Box::new(Echo {
                    task: Some(task),
                    killed: Arc::clone(&killed),
                }),
            },
            killed,
        )
    }

    #[tokio::test]
    async fn bytes_go_both_ways_byte_exact_and_fin_closes_cleanly() {
        let (a, mut b) = duplex(8192);
        let (server, killed) = echo();
        let (_stop, stop_rx) = oneshot::channel();
        let job = tokio::spawn(serve(a, server, stop_rx, T));
        // 1 MiB of every byte value, more than any buffer on the way.
        let data: Vec<u8> = (0..1u32 << 20).map(|i| (i * 31 % 251) as u8).collect();
        let (mut br, mut bw) = tokio::io::split(&mut b);
        let write = async {
            bw.write_all(&data).await.unwrap();
            bw.shutdown().await.unwrap(); // B's FIN
        };
        let read = async {
            let mut got = Vec::new();
            br.read_to_end(&mut got).await.unwrap(); // A's FIN is EOF
            got
        };
        let ((), got) = tokio::time::timeout(T, async { tokio::join!(write, read) })
            .await
            .unwrap();
        assert!(got == data, "echoed bytes differ");
        assert_eq!(
            tokio::time::timeout(T, job).await.unwrap().unwrap(),
            ServeEnd::Closed
        );
        assert!(!killed.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn stop_kills_the_server() {
        let (a, mut b) = duplex(8192);
        let (server, killed) = echo();
        let (stop, stop_rx) = oneshot::channel();
        let job = tokio::spawn(serve(a, server, stop_rx, T));
        b.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        b.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        stop.send(()).unwrap();
        assert_eq!(
            tokio::time::timeout(T, job).await.unwrap().unwrap(),
            ServeEnd::Stopped
        );
        assert!(killed.load(Ordering::SeqCst));
    }

    #[cfg(unix)]
    fn process(script: &str) -> (ServerProcess, u32) {
        let child = tokio::process::Command::new("/bin/sh")
            .args(["-c", script])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = child.id().unwrap();
        (ServerProcess::from_child(child).unwrap(), pid)
    }

    /// Whether `pid` still exists (a zombie counts as gone).
    #[cfg(unix)]
    fn alive(pid: u32) -> bool {
        let out = std::process::Command::new("ps")
            .args(["-o", "stat=", "-p", &pid.to_string()])
            .output()
            .unwrap();
        let stat = String::from_utf8_lossy(&out.stdout);
        let stat = stat.trim();
        !stat.is_empty() && !stat.starts_with('Z')
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_real_process_is_killed_and_reaped_when_stopped() {
        let (a, mut b) = duplex(8192);
        let (server, pid) = process("exec cat");
        let (stop, stop_rx) = oneshot::channel();
        let job = tokio::spawn(serve(a, server, stop_rx, T));
        b.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        b.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        assert!(alive(pid));
        stop.send(()).unwrap();
        assert_eq!(job.await.unwrap(), ServeEnd::Stopped);
        assert!(!alive(pid), "the server process is gone, not a zombie");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_server_exiting_cleanly_ends_with_fin_and_one_failing_does_not() {
        // Exits 0 after its output: B gets the bytes, then EOF.
        let (a, mut b) = duplex(8192);
        let (server, _) = process("printf bye");
        let (_stop, stop_rx) = oneshot::channel();
        let job = tokio::spawn(serve(a, server, stop_rx, Duration::from_millis(300)));
        let mut got = Vec::new();
        tokio::time::timeout(T, b.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, b"bye");
        // B never sends its FIN: the drain gives up after the grace time.
        assert_eq!(
            tokio::time::timeout(T, job).await.unwrap().unwrap(),
            ServeEnd::Closed
        );

        let (a, _b) = duplex(8192);
        let (server, pid) = process("exit 3");
        let (_stop, stop_rx) = oneshot::channel();
        let end = tokio::time::timeout(T, serve(a, server, stop_rx, T))
            .await
            .unwrap();
        assert!(matches!(end, ServeEnd::ServerFailed(_)), "{end:?}");
        assert!(!alive(pid));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn b_closing_its_side_closes_the_servers_stdin() {
        let (a, mut b) = duplex(8192);
        // Reads all of stdin, then reports how much it got and exits.
        let (server, pid) = process("wc -c | tr -d ' '");
        let (_stop, stop_rx) = oneshot::channel();
        let job = tokio::spawn(serve(a, server, stop_rx, T));
        b.write_all(&vec![7u8; 100_000]).await.unwrap();
        b.shutdown().await.unwrap();
        let mut got = Vec::new();
        tokio::time::timeout(T, b.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, b"100000\n");
        assert_eq!(job.await.unwrap(), ServeEnd::Closed);
        assert!(!alive(pid));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_server_that_closes_its_output_but_never_exits_is_killed() {
        let (a, _b) = duplex(8192);
        let (server, pid) = process("exec >&- ; exec sleep 300");
        let (_stop, stop_rx) = oneshot::channel();
        let end = tokio::time::timeout(T, serve(a, server, stop_rx, Duration::from_millis(200)))
            .await
            .unwrap();
        assert!(matches!(end, ServeEnd::ServerFailed(_)), "{end:?}");
        assert!(!alive(pid));
    }

    /// A server started as its own process group leader, as the real one is.
    #[cfg(unix)]
    fn group_process(script: &str) -> (ServerProcess, u32) {
        let child = tokio::process::Command::new("/bin/sh")
            .args(["-c", script])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .process_group(0)
            .spawn()
            .unwrap();
        let pid = child.id().unwrap();
        (ServerProcess::from_group_leader(child).unwrap(), pid)
    }

    /// Reads one line (a PID) from B's side.
    #[cfg(unix)]
    async fn read_pid(b: &mut tokio::io::DuplexStream) -> u32 {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            b.read_exact(&mut byte).await.unwrap();
            if byte[0] == b'\n' {
                break;
            }
            line.push(byte[0]);
        }
        String::from_utf8(line).unwrap().parse().unwrap()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stopping_kills_the_servers_whole_process_group() {
        // A wrapper that doesn't exec, with a helper beside it.
        let (a, mut b) = duplex(8192);
        let (server, pid) = group_process("sleep 300 & echo $!; cat");
        let (stop, stop_rx) = oneshot::channel();
        let job = tokio::spawn(serve(a, server, stop_rx, T));
        let helper = tokio::time::timeout(T, read_pid(&mut b)).await.unwrap();
        assert!(alive(helper));
        stop.send(()).unwrap();
        assert_eq!(job.await.unwrap(), ServeEnd::Stopped);
        assert!(!alive(pid));
        // The helper isn't our child: it is reaped by init once killed.
        for _ in 0..100 {
            if !alive(helper) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!alive(helper), "the helper went with the group");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_helper_left_behind_by_a_clean_exit_is_killed_too() {
        let (a, mut b) = duplex(8192);
        let (server, _) = group_process("sleep 300 >/dev/null 2>&1 & echo $!");
        let (_stop, stop_rx) = oneshot::channel();
        let job = tokio::spawn(serve(a, server, stop_rx, Duration::from_millis(300)));
        let helper = tokio::time::timeout(T, read_pid(&mut b)).await.unwrap();
        assert_eq!(
            tokio::time::timeout(T, job).await.unwrap().unwrap(),
            ServeEnd::Closed
        );
        for _ in 0..100 {
            if !alive(helper) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!alive(helper), "the helper went with the group");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dropping_a_group_leaders_control_kills_its_group() {
        let (mut server, _) = group_process("sleep 300 & echo $!; exec cat");
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            server.output.read_exact(&mut byte).await.unwrap();
            if byte[0] == b'\n' {
                break;
            }
            line.push(byte[0]);
        }
        let helper: u32 = String::from_utf8(line).unwrap().parse().unwrap();
        assert!(alive(helper));
        drop(server);
        for _ in 0..100 {
            if !alive(helper) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            !alive(helper),
            "dropped without kill(): the group still goes"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_server_failing_after_bs_fin_still_ends_cleanly() {
        let (a, mut b) = duplex(8192);
        // Like msb's "early eof": fails once its input ends.
        let (server, _) = process("cat >/dev/null; exit 1");
        let (_stop, stop_rx) = oneshot::channel();
        let job = tokio::spawn(serve(a, server, stop_rx, T));
        b.write_all(b"bye").await.unwrap();
        b.shutdown().await.unwrap();
        let mut rest = Vec::new();
        tokio::time::timeout(T, b.read_to_end(&mut rest))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(job.await.unwrap(), ServeEnd::Closed);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stop_cuts_the_wait_for_bs_fin_after_a_failed_exit_short() {
        let (a, _b) = duplex(8192);
        let (server, _) = process("exec >&- ; exit 1");
        let (stop, stop_rx) = oneshot::channel();
        let started = std::time::Instant::now();
        let job = tokio::spawn(serve(a, server, stop_rx, T));
        tokio::time::sleep(Duration::from_millis(150)).await;
        stop.send(()).unwrap();
        assert_eq!(job.await.unwrap(), ServeEnd::Stopped);
        assert!(
            started.elapsed() < FIN_AFTER_EXIT,
            "{:?}",
            started.elapsed()
        );
    }
}

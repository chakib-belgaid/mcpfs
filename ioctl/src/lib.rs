use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, ensure};
use mcpfs_vfs::{FsError, MAX_TOOL_INPUT, ToolStatus, Vfs};
use serde_json::Value;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub const FRAME: usize = 4096;
const HEADER: usize = 4;
const PAYLOAD: usize = FRAME - HEADER;
pub const APPEND: u32 = nix::request_code_write!(b'M', 0x70, FRAME) as u32;
pub const RUN: u32 = nix::request_code_none!(b'M', 0x71) as u32;
pub const NEXT: u32 = nix::request_code_read!(b'M', 0x72, FRAME) as u32;
// A zero RUN result comes from a daemon that does not report tool status.
pub const RUN_SUCCEEDED: i32 = 1;
pub const RUN_FAILED: i32 = 2;
// NEXT still returns compact JSON. Decode the string before printing it.
pub const RUN_TEXT: i32 = 3;

pub fn errno(error: FsError) -> i32 {
    match error {
        FsError::NotFound => libc::ENOENT,
        FsError::NotDirectory => libc::ENOTDIR,
        FsError::IsDirectory => libc::EISDIR,
        FsError::BadHandle => libc::EBADF,
        FsError::PermissionDenied => libc::EACCES,
        FsError::TooManyOpenFiles => libc::EMFILE,
        FsError::SnapshotBudget => libc::ENOSPC,
        FsError::NoAttribute => libc::ENODATA,
        FsError::NotTool => libc::ENOTTY,
        FsError::Io => libc::EIO,
    }
}

pub fn listxattr(vfs: &Vfs, ino: u64) -> Result<Vec<u8>, i32> {
    let names = vfs.listxattr(ino).map_err(errno)?;
    Ok(names
        .into_iter()
        .flat_map(|name| name.bytes().chain([0]))
        .collect())
}

fn fill_frame(frame: &mut [u8], data: &[u8]) {
    frame[..HEADER].copy_from_slice(&(data.len() as u32).to_le_bytes());
    frame[HEADER..HEADER + data.len()].copy_from_slice(data);
}

fn frame(data: &[u8]) -> [u8; FRAME] {
    let mut frame = [0; FRAME];
    fill_frame(&mut frame, data);
    frame
}

fn payload(frame: &[u8]) -> Result<&[u8], i32> {
    let header = frame.get(..HEADER).ok_or(libc::EINVAL)?;
    let len = u32::from_le_bytes(header.try_into().unwrap()) as usize;
    frame[HEADER..].get(..len).ok_or(libc::EINVAL)
}

#[derive(Clone, Debug, Default)]
struct ByteBudget(Option<Arc<Semaphore>>);

impl ByteBudget {
    fn reserve(&self, bytes: usize) -> Result<Option<OwnedSemaphorePermit>, i32> {
        self.0
            .as_ref()
            .map(|budget| {
                budget
                    .clone()
                    .try_acquire_many_owned(bytes.try_into().map_err(|_| libc::ENOSPC)?)
                    .map_err(|_| libc::ENOSPC)
            })
            .transpose()
    }
}

#[derive(Debug, Default)]
struct BufferedInput {
    bytes: Box<[u8]>,
    len: usize,
    permit: Option<OwnedSemaphorePermit>,
}

impl BufferedInput {
    fn append(&mut self, bytes: &[u8], budget: &ByteBudget) -> Result<(), i32> {
        let end = self.len + bytes.len();
        if end > MAX_TOOL_INPUT {
            return Err(libc::E2BIG);
        }
        if end > self.bytes.len() {
            let capacity = end.max(self.bytes.len() * 2).min(MAX_TOOL_INPUT);
            // Account for both buffers while copying into the larger allocation.
            let permit = budget.reserve(capacity)?;
            let mut buffer = vec![0; capacity].into_boxed_slice();
            buffer[..self.len].copy_from_slice(self.as_slice());
            self.bytes = buffer;
            self.permit = permit;
        }
        self.bytes[self.len..end].copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// State belongs to a single open file description. Only RUN may dispatch a remote call.
#[derive(Debug)]
enum Call {
    Input(BufferedInput),
    Running,
    Output {
        bytes: Vec<u8>,
        offset: usize,
        _permit: Option<OwnedSemaphorePermit>,
    },
    Done,
}

impl Call {
    fn is_input(&self) -> bool {
        matches!(self, Self::Input(_))
    }

    fn append(&mut self, data: &[u8], budget: &ByteBudget) -> Result<(), i32> {
        let Self::Input(input) = self else {
            return Err(libc::EALREADY);
        };
        input.append(payload(data)?, budget)
    }

    fn begin(&mut self) -> Result<BufferedInput, i32> {
        let Self::Input(input) = self else {
            return Err(libc::EALREADY);
        };
        let bytes = std::mem::take(input);
        *self = Self::Running;
        Ok(bytes)
    }

    fn finish(&mut self, bytes: Vec<u8>, budget: &ByteBudget) -> Result<(), i32> {
        // The remote call has already run, even if there is no room for its output.
        *self = Self::Done;
        let permit = budget.reserve(bytes.capacity())?;
        *self = Self::Output {
            bytes,
            offset: 0,
            _permit: permit,
        };
        Ok(())
    }

    fn next(&mut self) -> Result<Vec<u8>, i32> {
        let (bytes, offset) = match self {
            Self::Output { bytes, offset, .. } => (bytes, offset),
            Self::Done => return Ok(vec![0; FRAME]),
            _ => return Err(libc::EAGAIN),
        };
        let end = (*offset + PAYLOAD).min(bytes.len());
        let mut result = vec![0; FRAME];
        fill_frame(&mut result, &bytes[*offset..end]);
        if end == bytes.len() {
            *self = Self::Done;
        } else {
            *offset = end;
        }
        Ok(result)
    }
}

/// Linux's restricted ioctl framing is shared by the local and guest adapters.
#[derive(Default)]
pub struct Ioctls {
    calls: Mutex<HashMap<u64, Arc<Mutex<Call>>>>,
    budget: ByteBudget,
}

pub enum Prepared {
    Reply(Vec<u8>),
    Run(Run),
}

pub struct Run {
    ino: u64,
    fh: u64,
    input: BufferedInput,
    state: Arc<Mutex<Call>>,
    budget: ByteBudget,
}

impl Ioctls {
    pub fn with_byte_limit(limit: usize) -> Self {
        Self {
            calls: Mutex::default(),
            budget: ByteBudget(Some(Arc::new(Semaphore::new(limit)))),
        }
    }

    pub fn clear(&self, vfs: &Vfs) {
        let mut calls = self.calls.lock().unwrap();
        vfs.clear_handles();
        calls.clear();
    }

    pub fn release(&self, vfs: &Vfs, ino: u64, fh: u64) {
        if vfs.release(ino, fh) {
            let call = self.calls.lock().unwrap().remove(&fh);
            drop(call);
        }
    }

    /// Prepare RUN synchronously so a later APPEND cannot race argument decoding.
    pub fn prepare(
        &self,
        vfs: &Vfs,
        ino: u64,
        fh: u64,
        cmd: u32,
        input: &[u8],
        output: u32,
    ) -> Result<Prepared, i32> {
        let state = {
            let mut calls = self.calls.lock().unwrap();
            vfs.validate_tool(ino, fh).map_err(errno)?;
            calls
                .entry(fh)
                .or_insert_with(|| Arc::new(Mutex::new(Call::Input(BufferedInput::default()))))
                .clone()
        };
        let mut call = state.lock().unwrap();
        match cmd {
            APPEND if input.len() == FRAME && output == 0 => {
                if !call.is_input() {
                    return Err(libc::EALREADY);
                }
                vfs.check_tool_exec(ino, fh).map_err(errno)?;
                call.append(input, &self.budget)?;
                Ok(Prepared::Reply(Vec::new()))
            }
            RUN if input.is_empty() && output == 0 => {
                if !call.is_input() {
                    return Err(libc::EALREADY);
                }
                vfs.check_tool_exec(ino, fh).map_err(errno)?;
                let input = call.begin()?;
                drop(call);
                Ok(Prepared::Run(Run {
                    ino,
                    fh,
                    input,
                    state,
                    budget: self.budget.clone(),
                }))
            }
            NEXT if input.is_empty() && output as usize == FRAME => {
                Ok(Prepared::Reply(call.next()?))
            }
            _ => Err(libc::ENOTTY),
        }
    }
}

impl Run {
    pub async fn execute(self, vfs: &Vfs) -> Result<i32, i32> {
        let Self {
            ino,
            fh,
            input,
            state,
            budget,
        } = self;
        let parsed = tokio::task::spawn_blocking(move || {
            serde_json::from_slice(input.as_slice()).map_err(|_| input)
        });
        let arguments = match parsed.await {
            Ok(Ok(arguments)) => arguments,
            Ok(Err(input)) => {
                *state.lock().unwrap() = Call::Input(input);
                return Err(libc::EINVAL);
            }
            Err(error) => {
                *state.lock().unwrap() = Call::Input(BufferedInput::default());
                eprintln!("mcpfs: decoding tool arguments: {error}");
                return Err(libc::EIO);
            }
        };
        let result = match vfs.invoke(ino, fh, arguments).await {
            Ok(result) => result,
            Err(error) => {
                *state.lock().unwrap() = Call::Input(BufferedInput::default());
                return Err(errno(error));
            }
        };
        state.lock().unwrap().finish(result.bytes, &budget)?;
        Ok(match result.status {
            ToolStatus::Json => RUN_SUCCEEDED,
            ToolStatus::Error => RUN_FAILED,
            ToolStatus::Text => RUN_TEXT,
        })
    }
}

fn ioctl(file: &File, cmd: u32, frame: Option<&mut [u8; FRAME]>) -> io::Result<i32> {
    let ptr = frame.map_or(std::ptr::null_mut(), |b| b.as_mut_ptr());
    // SAFETY: cmd describes either no argument or exactly FRAME initialized bytes. The buffer
    // lives through the syscall and the kernel copies it across the restricted FUSE ioctl ABI.
    let result = unsafe { libc::ioctl(file.as_raw_fd(), cmd as _, ptr) };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(result)
}

/// Send one JSON object over the script's own fd and read the complete result and status.
fn invoke(path: &Path, input: &[u8]) -> Result<(Vec<u8>, i32)> {
    let file = File::open(path).context("opening mounted tool")?;
    for chunk in input.chunks(PAYLOAD) {
        ioctl(&file, APPEND, Some(&mut frame(chunk))).context("appending ioctl arguments")?;
    }
    let status = ioctl(&file, RUN, None).context("invoking mounted tool")?;
    let mut bytes = Vec::new();
    loop {
        let mut buf = [0; FRAME];
        ioctl(&file, NEXT, Some(&mut buf)).context("reading ioctl result")?;
        let chunk = payload(&buf).map_err(io::Error::from_raw_os_error)?;
        if chunk.is_empty() {
            break;
        }
        bytes.extend_from_slice(chunk);
    }
    Ok((bytes, status))
}

pub fn invoke_cli(file: &Path, args: &[OsString]) -> Result<bool> {
    let (pretty, args) = match args {
        [flag, args @ ..] if flag == "--pretty" => (true, args),
        _ => (false, args),
    };
    let (bytes, status) = invoke(file, &mcpfs_vfs::tool_input(args)?)?;
    write_result(&bytes, pretty, status, io::stdout().lock())
}

fn write_result(bytes: &[u8], pretty: bool, status: i32, mut out: impl Write) -> Result<bool> {
    if status == RUN_TEXT {
        let text: String = serde_json::from_slice(bytes).context("invalid text tool result")?;
        out.write_all(text.as_bytes())?;
        return Ok(true);
    }
    let success = match status {
        RUN_SUCCEEDED => Some(true),
        RUN_FAILED => Some(false),
        _ => None,
    };
    if let (false, Some(success)) = (pretty, success) {
        // A daemon that reports status has already serialized compact JSON.
        out.write_all(bytes)?;
        out.write_all(b"\n")?;
        return Ok(success);
    }
    let result: Value = serde_json::from_slice(bytes).context("invalid tool result")?;
    if success.is_none() {
        ensure!(result.is_object(), "expected a result object");
    }
    if pretty {
        serde_json::to_writer_pretty(&mut out, &result)?;
    } else {
        serde_json::to_writer(&mut out, &result)?;
    }
    out.write_all(b"\n")?;
    Ok(success.unwrap_or_else(|| result["isError"] != true && result.get("error").is_none()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_and_pretty_json_preserve_newlines_inside_strings() {
        let input = br#"["one\ntwo\r\n","literal\\n"]"#;
        let cases: &[(bool, &[u8])] = &[
            (false, b"[\"one\\ntwo\\r\\n\",\"literal\\\\n\"]\n"),
            (true, b"[\n  \"one\\ntwo\\r\\n\",\n  \"literal\\\\n\"\n]\n"),
        ];
        for &(pretty, expected) in cases {
            let mut output = Vec::new();
            assert!(write_result(input, pretty, RUN_SUCCEEDED, &mut output).unwrap());
            assert_eq!(output, expected);
        }
    }

    #[test]
    fn compact_daemon_output_preserves_bytes_and_status() {
        let input = br#"{"resultType":"complete","content":[],"isError":true}"#;
        let mut output = Vec::new();
        assert!(!write_result(input, false, RUN_FAILED, &mut output).unwrap());
        assert_eq!(output.strip_suffix(b"\n"), Some(input.as_slice()));
    }

    #[test]
    fn frame_state_machine() {
        let budget = ByteBudget::default();
        let mut call = Call::Input(BufferedInput::default());
        assert!(matches!(call.next(), Err(libc::EAGAIN)));
        assert!(call.append(&[0xff; FRAME], &budget).is_err());
        call.append(&frame(b"{"), &budget).unwrap();
        call.append(&frame(b"}"), &budget).unwrap();
        assert_eq!(call.begin().unwrap().as_slice(), b"{}");
        assert!(matches!(call.begin(), Err(libc::EALREADY)));
        assert_eq!(call.append(&frame(b"x"), &budget), Err(libc::EALREADY));
        let expected = vec![0xab; FRAME * 3];
        call.finish(expected.clone(), &budget).unwrap();
        let mut bytes = Vec::new();
        loop {
            let buf = call.next().unwrap();
            let chunk = payload(&buf).unwrap();
            if chunk.is_empty() {
                break;
            }
            bytes.extend_from_slice(chunk);
        }
        assert_eq!(bytes, expected);
    }

    #[test]
    fn buffered_inputs_share_the_budget_across_handles_and_running_calls() {
        let budget = Ioctls::with_byte_limit(12).budget;
        let mut first = Call::Input(BufferedInput::default());
        let mut second = Call::Input(BufferedInput::default());
        first.append(&frame(b"one "), &budget).unwrap();
        second.append(&frame(b"other"), &budget).unwrap();
        assert_eq!(first.append(&frame(b"two"), &budget), Err(libc::ENOSPC));

        let running_input = second.begin().unwrap();
        drop(second);
        assert_eq!(first.append(&frame(b"two"), &budget), Err(libc::ENOSPC));
        drop(running_input);
        first.append(&frame(b"two"), &budget).unwrap();
        assert_eq!(first.begin().unwrap().as_slice(), b"one two");
    }

    #[test]
    fn last_output_frame_releases_the_budget_before_close() {
        let budget = Ioctls::with_byte_limit(PAYLOAD + 1).budget;
        let mut first = Call::Running;
        first.finish(vec![1; PAYLOAD + 1], &budget).unwrap();
        let mut second = Call::Input(BufferedInput::default());
        assert_eq!(second.append(&frame(b"x"), &budget), Err(libc::ENOSPC));
        assert_eq!(payload(&first.next().unwrap()).unwrap().len(), PAYLOAD);
        let mut completed_call = Call::Running;
        assert_eq!(completed_call.finish(vec![1], &budget), Err(libc::ENOSPC));
        assert!(matches!(completed_call.begin(), Err(libc::EALREADY)));

        assert_eq!(payload(&first.next().unwrap()).unwrap(), &[1]);
        second.append(&frame(b"x"), &budget).unwrap();
        assert!(payload(&first.next().unwrap()).unwrap().is_empty());
        assert!(matches!(first.begin(), Err(libc::EALREADY)));
    }

    #[tokio::test]
    async fn inspect_only_tools_and_call_budgets_enforce_eacces_and_drain_output() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let id = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let call_log = std::env::temp_dir().join(format!("mcpfs-ioctl-calls-{id}"));
        let gate = std::env::temp_dir().join(format!("mcpfs-ioctl-gate-{id}"));
        std::fs::create_dir_all(&gate).unwrap();
        let fixture = root.join("../tests/mcp_server.py");

        let args = [
            OsString::from("/mount"),
            "--server".into(),
            "alpha".into(),
            "stdio://".into(),
            "--no-exec-tool".into(),
            "lookup".into(),
            "--max-tool-calls".into(),
            "do_stuff=1".into(),
            "--max-tool-calls".into(),
            "fail=1".into(),
            "--command".into(),
            "python3".into(),
            fixture.clone().into(),
            "--fixture-name".into(),
            "alpha".into(),
            "--call-log".into(),
            call_log.clone().into(),
            "--hold-tool".into(),
            gate.clone().into(),
            "--server".into(),
            "beta".into(),
            "stdio://".into(),
            "--read-only-tools".into(),
            "--command".into(),
            "python3".into(),
            fixture.into(),
            "--fixture-name".into(),
            "beta".into(),
        ];
        let (_, servers) = mcpfs_vfs::parse_mount(&args).unwrap();
        let (vfs, sessions) = Vfs::connect(servers, Path::new("/bin/mcpfs"), None)
            .await
            .unwrap();
        let ioctls = Ioctls::default();

        let lookup_path = |parts: &[&str]| {
            parts.iter().fold(mcpfs_vfs::ROOT, |ino, part| {
                vfs.lookup(ino, std::ffi::OsStr::new(part)).unwrap().ino
            })
        };

        // Inspect-only via --no-exec-tool and --read-only-tools.
        let remaining_attr = std::ffi::OsStr::new("user.mcp.remaining_calls");
        for path in [
            &["tools", "alpha:lookup"][..],
            &["alpha", "tools", "lookup"][..],
            &["tools", "beta:do_stuff"][..],
        ] {
            let ino = lookup_path(path);
            assert_eq!(vfs.attr(ino, None).unwrap().perm, 0o400);
            assert_eq!(vfs.getxattr(ino, remaining_attr), Err(FsError::NoAttribute));
            assert!(
                !vfs.listxattr(ino)
                    .unwrap()
                    .contains(&"user.mcp.remaining_calls")
            );
            assert!(
                vfs.getxattr(ino, std::ffi::OsStr::new("user.mcp.input_schema"))
                    .is_ok()
            );
            let opened = vfs.open(ino).await.unwrap();
            assert!(
                vfs.read(ino, opened.fh, 0, 64)
                    .unwrap()
                    .as_ref()
                    .starts_with(b"#!/bin/bash\n")
            );
            assert_eq!(
                ioctls
                    .prepare(&vfs, ino, opened.fh, APPEND, &frame(b"{}"), 0)
                    .err(),
                Some(libc::EACCES)
            );
            assert_eq!(
                ioctls.prepare(&vfs, ino, opened.fh, RUN, &[], 0).err(),
                Some(libc::EACCES)
            );
            assert_eq!(
                ioctls.prepare(&vfs, ino, opened.fh, 0xffff, &[], 0).err(),
                Some(libc::ENOTTY)
            );
            ioctls.release(&vfs, ino, opened.fh);
        }

        // Unlimited tools omit user.mcp.remaining_calls; budgeted tools expose it dynamically.
        let unlimited = lookup_path(&["tools", "alpha:rpc_error"]);
        assert_eq!(
            vfs.getxattr(unlimited, remaining_attr),
            Err(FsError::NoAttribute)
        );
        assert!(
            !vfs.listxattr(unlimited)
                .unwrap()
                .contains(&"user.mcp.remaining_calls")
        );

        // Merged and server-scoped paths share the same budgeted inode.
        let do_stuff = lookup_path(&["tools", "alpha:do_stuff"]);
        let server_do_stuff = lookup_path(&["alpha", "tools", "do_stuff"]);
        assert_eq!(do_stuff, server_do_stuff);
        assert_eq!(vfs.attr(do_stuff, None).unwrap().perm, 0o500);
        assert_eq!(
            vfs.getxattr(do_stuff, remaining_attr).unwrap().as_ref(),
            b"1"
        );
        assert!(
            vfs.listxattr(do_stuff)
                .unwrap()
                .contains(&"user.mcp.remaining_calls")
        );

        // Malformed JSON returns EINVAL without consuming the single call slot.
        let bad = vfs.open(do_stuff).await.unwrap();
        ioctls
            .prepare(&vfs, do_stuff, bad.fh, APPEND, &frame(b"not-json"), 0)
            .unwrap();
        let Prepared::Run(bad_run) = ioctls.prepare(&vfs, do_stuff, bad.fh, RUN, &[], 0).unwrap()
        else {
            panic!("expected Run");
        };
        assert_eq!(bad_run.execute(&vfs).await, Err(libc::EINVAL));
        assert_eq!(vfs.attr(do_stuff, None).unwrap().perm, 0o500);
        assert_eq!(
            vfs.getxattr(do_stuff, remaining_attr).unwrap().as_ref(),
            b"1"
        );
        ioctls.release(&vfs, do_stuff, bad.fh);

        // Two handles prepare concurrently against remaining == 1; exactly one wins on execute.
        let first = vfs.open(do_stuff).await.unwrap();
        let second = vfs.open(do_stuff).await.unwrap();
        for fh in [first.fh, second.fh] {
            ioctls
                .prepare(&vfs, do_stuff, fh, APPEND, &frame(br#"{"foo":9}"#), 0)
                .unwrap();
        }
        let Prepared::Run(run1) = ioctls
            .prepare(&vfs, do_stuff, first.fh, RUN, &[], 0)
            .unwrap()
        else {
            panic!("expected Run");
        };
        let Prepared::Run(run2) = ioctls
            .prepare(&vfs, do_stuff, second.fh, RUN, &[], 0)
            .unwrap()
        else {
            panic!("expected Run");
        };
        let release_gate = async {
            while !gate.join("started").exists() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            // While the winning call is in flight, perm is already 0o400 and remaining_calls is 0.
            assert_eq!(vfs.attr(server_do_stuff, None).unwrap().perm, 0o400);
            assert_eq!(
                vfs.getxattr(server_do_stuff, remaining_attr)
                    .unwrap()
                    .as_ref(),
                b"0"
            );
            std::fs::File::create(gate.join("release")).unwrap();
        };
        let (r1, r2, ()) = tokio::join!(run1.execute(&vfs), run2.execute(&vfs), release_gate);
        let (winner_fh, results) = if r1.is_ok() {
            (first.fh, (r1, r2))
        } else {
            (second.fh, (r2, r1))
        };
        assert_eq!(results, (Ok(RUN_SUCCEEDED), Err(libc::EACCES)));
        assert_eq!(vfs.attr(do_stuff, None).unwrap().perm, 0o400);
        assert_eq!(
            vfs.getxattr(do_stuff, remaining_attr).unwrap().as_ref(),
            b"0"
        );
        assert!(
            vfs.listxattr(do_stuff)
                .unwrap()
                .contains(&"user.mcp.remaining_calls")
        );

        // NEXT still drains the N-th call's output after 0 calls remain.
        let Prepared::Reply(chunk) = ioctls
            .prepare(&vfs, do_stuff, winner_fh, NEXT, &[], FRAME as u32)
            .unwrap()
        else {
            panic!("expected Reply");
        };
        let value: Value = serde_json::from_slice(payload(&chunk).unwrap()).unwrap();
        assert_eq!(value["foo"], 9);
        let Prepared::Reply(eof) = ioctls
            .prepare(&vfs, do_stuff, winner_fh, NEXT, &[], FRAME as u32)
            .unwrap()
        else {
            panic!("expected EOF");
        };
        assert!(payload(&eof).unwrap().is_empty());
        ioctls.release(&vfs, do_stuff, first.fh);
        ioctls.release(&vfs, do_stuff, second.fh);

        // Subsequent opens remain readable for inspection but reject APPEND and RUN with EACCES.
        let after = vfs.open(do_stuff).await.unwrap();
        assert!(
            !vfs.read(do_stuff, after.fh, 0, 32)
                .unwrap()
                .as_ref()
                .is_empty()
        );
        assert_eq!(
            ioctls
                .prepare(&vfs, do_stuff, after.fh, APPEND, &frame(b"{}"), 0)
                .err(),
            Some(libc::EACCES)
        );
        assert_eq!(
            ioctls.prepare(&vfs, do_stuff, after.fh, RUN, &[], 0).err(),
            Some(libc::EACCES)
        );
        ioctls.release(&vfs, do_stuff, after.fh);

        // A tool returning isError: true also consumes its budget slot.
        let fail_ino = lookup_path(&["tools", "alpha:fail"]);
        assert_eq!(vfs.attr(fail_ino, None).unwrap().perm, 0o500);
        let fail_fh = vfs.open(fail_ino).await.unwrap();
        ioctls
            .prepare(&vfs, fail_ino, fail_fh.fh, APPEND, &frame(b"{}"), 0)
            .unwrap();
        let Prepared::Run(fail_run) = ioctls
            .prepare(&vfs, fail_ino, fail_fh.fh, RUN, &[], 0)
            .unwrap()
        else {
            panic!("expected Run");
        };
        assert_eq!(fail_run.execute(&vfs).await, Ok(RUN_FAILED));
        assert_eq!(vfs.attr(fail_ino, None).unwrap().perm, 0o400);
        ioctls.release(&vfs, fail_ino, fail_fh.fh);

        let calls = std::fs::read_to_string(&call_log).unwrap();
        let _ = std::fs::remove_file(&call_log);
        let _ = std::fs::remove_dir_all(&gate);
        assert_eq!(calls.lines().collect::<Vec<_>>(), ["do_stuff", "fail"]);
        sessions.shutdown().await.unwrap();
    }
}

#![cfg(target_os = "linux")]

use std::ffi::CString;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command};
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use fuse_backend_rs::abi::fuse_abi::{
    AccessIn, AttrOut, Dirent, EntryOut, GETATTR_FH, GetattrIn, GetxattrIn, InHeader, InitIn,
    InitOut, IoctlIn, IoctlOut, Opcode, OpenIn, OpenOut, OutHeader, ReadIn, ReleaseIn, SetattrIn,
};
use mcpfs_ioctl::{APPEND, FRAME, NEXT, RUN, RUN_SUCCEEDED};
use vhost::vhost_user::message::{
    VhostUserHeaderFlag, VhostUserProtocolFeatures, VhostUserVirtioFeatures,
};
use vhost::vhost_user::{Frontend, VhostUserFrontend};
use vhost::{VhostBackend, VhostUserMemoryRegionInfo, VringConfigData};
use virtio_bindings::bindings::virtio_config::VIRTIO_F_VERSION_1;
use virtio_bindings::bindings::virtio_ring::{VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};
use virtio_queue::desc::{RawDescriptor, split::Descriptor};
use vm_memory::{
    Address, ByteValued, Bytes, FileOffset, GuestAddress, GuestMemory, GuestMemoryMmap,
};
use vmm_sys_util::eventfd::{EFD_NONBLOCK, EventFd};

const MEMORY_BASE: GuestAddress = GuestAddress(0x100000);
const MEMORY_SIZE: usize = 0x44000;
const BUFFER_SIZE: usize = 0x2000;
const QUEUE_SIZE: u16 = 32;
const TIMEOUT: Duration = Duration::from_secs(10);
const ROOT: u64 = 1;
const HELPER: &str = "/usr/local/bin/mcpfs";

struct Daemon(Child);

impl Daemon {
    fn wait_for_socket(&mut self, socket: &Path) -> Result<()> {
        let deadline = Instant::now() + TIMEOUT;
        while !socket.try_exists()? {
            if let Some(status) = self.0.try_wait()? {
                bail!("virtio-fs daemon exited before listening: {status}");
            }
            ensure!(Instant::now() < deadline, "virtio-fs daemon did not listen");
            thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }

    fn connect(&mut self, socket: &Path) -> Result<UnixStream> {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            match UnixStream::connect(socket) {
                Ok(stream) => {
                    stream.set_read_timeout(Some(TIMEOUT))?;
                    stream.set_write_timeout(Some(TIMEOUT))?;
                    return Ok(stream);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                    ) && Instant::now() < deadline =>
                {
                    if let Some(status) = self.0.try_wait()? {
                        bail!("virtio-fs daemon exited before listening: {status}");
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => return Err(error).context("connecting to the virtio-fs daemon"),
            }
        }
    }

    fn wait_for_disconnect(&mut self) -> Result<()> {
        let status = self.wait_for_exit()?;
        ensure!(status.success(), "virtio-fs daemon failed: {status}");
        Ok(())
    }

    fn wait_for_exit(&mut self) -> Result<std::process::ExitStatus> {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            if let Some(status) = self.0.try_wait()? {
                return Ok(status);
            }
            ensure!(Instant::now() < deadline, "virtio-fs daemon did not exit");
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_daemon(socket: &Path, gate: &Path) -> Result<Daemon> {
    start_daemon_with(socket, gate, &[], false)
}

fn start_daemon_with(
    socket: &Path,
    gate: &Path,
    options: &[&str],
    pipe_stderr: bool,
) -> Result<Daemon> {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/mcp_server.py");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mcpfs-virtiofs"));
    cmd.args(["--guest-helper", HELPER, "stdio://"])
        .arg(socket)
        .args(options)
        .args(["--", "python3"])
        .arg(fixture)
        .arg("--hold-tool")
        .arg(gate)
        .arg("--large-resource");
    if pipe_stderr {
        cmd.stderr(std::process::Stdio::piped());
    }
    Ok(Daemon(
        cmd.spawn().context("starting the virtio-fs daemon")?,
    ))
}

fn input_address(slot: u16) -> GuestAddress {
    MEMORY_BASE.unchecked_add(0x4000 + u64::from(slot) * 2 * BUFFER_SIZE as u64)
}

struct Queue {
    desc: GuestAddress,
    avail: GuestAddress,
    used: GuestAddress,
    kick: EventFd,
    call: EventFd,
    next: u16,
    completed: u16,
}

impl Queue {
    fn configure(frontend: &mut Frontend, memory: &GuestMemoryMmap, index: usize) -> Result<Self> {
        let desc = MEMORY_BASE.unchecked_add((index as u64) * 0x1000);
        let avail = desc.unchecked_add(0x200);
        let used = desc.unchecked_add(0x300);
        let kick = EventFd::new(EFD_NONBLOCK)?;
        let call = EventFd::new(EFD_NONBLOCK)?;
        frontend.set_vring_num(index, QUEUE_SIZE)?;
        frontend.set_vring_addr(
            index,
            &VringConfigData {
                queue_max_size: QUEUE_SIZE,
                queue_size: QUEUE_SIZE,
                desc_table_addr: memory.get_host_address(desc)? as u64,
                avail_ring_addr: memory.get_host_address(avail)? as u64,
                used_ring_addr: memory.get_host_address(used)? as u64,
                ..Default::default()
            },
        )?;
        frontend.set_vring_base(index, 0)?;
        frontend.set_vring_call(index, &call)?;
        frontend.set_vring_kick(index, &kick)?;
        frontend.set_vring_enable(index, true)?;
        Ok(Self {
            desc,
            avail,
            used,
            kick,
            call,
            next: 0,
            completed: 0,
        })
    }

    fn submit(
        &mut self,
        memory: &GuestMemoryMmap,
        slot: u16,
        header: InHeader,
        body: &[u8],
    ) -> Result<()> {
        let input = input_address(slot);
        let output = input.unchecked_add(BUFFER_SIZE as u64);
        let head = 2 * slot;
        memory.write_obj(header, input)?;
        memory.write_slice(body, input.unchecked_add(size_of::<InHeader>() as u64))?;
        for (index, desc) in [
            (
                head,
                Descriptor::new(input.0, header.len, VRING_DESC_F_NEXT as u16, head + 1),
            ),
            (
                head + 1,
                Descriptor::new(output.0, BUFFER_SIZE as u32, VRING_DESC_F_WRITE as u16, 0),
            ),
        ] {
            memory.write_obj(
                RawDescriptor::from(desc),
                self.desc
                    .unchecked_add(u64::from(index) * size_of::<RawDescriptor>() as u64),
            )?;
        }

        let offset = u64::from(self.next % QUEUE_SIZE);
        memory.write_obj(head.to_le(), self.avail.unchecked_add(4 + 2 * offset))?;
        self.next = self.next.wrapping_add(1);
        memory.store(
            self.next.to_le(),
            self.avail.unchecked_add(2),
            Ordering::Release,
        )?;
        self.kick.write(1)?;
        Ok(())
    }

    fn receive(&mut self, memory: &GuestMemoryMmap) -> Result<(u16, Vec<u8>)> {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            let used: u16 = memory.load(self.used.unchecked_add(2), Ordering::Acquire)?;
            if u16::from_le(used) != self.completed {
                break;
            }
            ensure!(
                Instant::now() < deadline,
                "virtio-fs queue completion timed out"
            );
            match self.call.read() {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(1));
                }
                Err(error) => return Err(error).context("waiting for virtio-fs queue completion"),
            }
        }
        let offset = u64::from(self.completed % QUEUE_SIZE);
        self.completed = self.completed.wrapping_add(1);
        let used = self.used.unchecked_add(4 + 8 * offset);
        let head = u32::from_le(memory.read_obj(used)?);
        ensure!(
            head < u32::from(QUEUE_SIZE) && head % 2 == 0,
            "invalid used descriptor"
        );
        let slot = (head / 2) as u16;
        let len = u32::from_le(memory.read_obj(used.unchecked_add(4))?) as usize;
        ensure!(
            len <= BUFFER_SIZE,
            "reply larger than the writable descriptor"
        );
        let mut reply = vec![0; len];
        memory.read_slice(
            &mut reply,
            input_address(slot).unchecked_add(BUFFER_SIZE as u64),
        )?;
        Ok((slot, reply))
    }
}

struct Pending {
    slot: u16,
    op: Opcode,
    node: u64,
    unique: u64,
}

struct Guest {
    _frontend: Frontend,
    _hiprio: Queue,
    memory: GuestMemoryMmap,
    requests: Queue,
    unique: u64,
}

impl Guest {
    fn new(stream: UnixStream) -> Result<Self> {
        let mut frontend = Frontend::from_stream(stream, 2);
        frontend.set_owner()?;
        let features =
            (1 << VIRTIO_F_VERSION_1) | VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits();
        assert_eq!(frontend.get_features()? & features, features);
        frontend.set_features(features)?;
        let protocol = VhostUserProtocolFeatures::MQ | VhostUserProtocolFeatures::REPLY_ACK;
        assert!(frontend.get_protocol_features()?.contains(protocol));
        frontend.set_protocol_features(protocol)?;
        frontend.set_hdr_flags(VhostUserHeaderFlag::NEED_REPLY);
        assert_eq!(frontend.get_queue_num()?, 2);

        let memory_file = tempfile::tempfile()?;
        memory_file.set_len(MEMORY_SIZE as u64)?;
        let memory = GuestMemoryMmap::from_ranges_with_files([(
            MEMORY_BASE,
            MEMORY_SIZE,
            Some(FileOffset::new(memory_file, 0)),
        )])?;
        let region = memory
            .find_region(MEMORY_BASE)
            .context("missing test memory region")?;
        frontend.set_mem_table(&[VhostUserMemoryRegionInfo::from_guest_region(region)?])?;
        let hiprio = Queue::configure(&mut frontend, &memory, 0)?;
        let requests = Queue::configure(&mut frontend, &memory, 1)?;
        Ok(Self {
            _frontend: frontend,
            _hiprio: hiprio,
            memory,
            requests,
            unique: 0,
        })
    }

    fn submit(&mut self, slot: u16, op: Opcode, node: u64, input: &[u8]) -> Result<Pending> {
        self.unique += 1;
        let header = InHeader {
            len: (size_of::<InHeader>() + input.len()) as u32,
            opcode: op as u32,
            unique: self.unique,
            nodeid: node,
            pid: std::process::id(),
            ..Default::default()
        };
        self.requests.submit(&self.memory, slot, header, input)?;
        Ok(Pending {
            slot,
            op,
            node,
            unique: self.unique,
        })
    }

    fn init(&mut self) -> Result<()> {
        let init = InitIn {
            major: 7,
            minor: 31,
            ..Default::default()
        };
        let init: InitOut = decode(&self.send(Opcode::Init, 0, init.as_slice())?)?;
        assert_eq!(init.major, 7);
        Ok(())
    }

    fn receive(&mut self, pending: Pending) -> Result<Vec<u8>> {
        let (slot, reply) = self.requests.receive(&self.memory)?;
        Self::decode_reply(pending, slot, reply)
    }

    fn decode_reply(pending: Pending, returned_slot: u16, mut reply: Vec<u8>) -> Result<Vec<u8>> {
        let Pending {
            slot,
            op,
            node,
            unique,
        } = pending;
        assert_eq!(returned_slot, slot);
        let out = decode::<OutHeader>(&reply)?;
        assert_eq!(out.unique, unique);
        assert_eq!(out.len as usize, reply.len());
        if out.error != 0 {
            return Err(io::Error::from_raw_os_error(-out.error))
                .with_context(|| format!("virtio-fs {op:?} for inode {node}"));
        }
        Ok(reply.split_off(size_of::<OutHeader>()))
    }

    fn send(&mut self, op: Opcode, node: u64, input: &[u8]) -> Result<Vec<u8>> {
        let pending = self.submit(0, op, node, input)?;
        self.receive(pending)
    }

    fn lookup(&mut self, mut node: u64, path: &[&str]) -> Result<EntryOut> {
        let mut entry = EntryOut::default();
        for component in path {
            let name = CString::new(*component)?;
            entry = decode(&self.send(Opcode::Lookup, node, name.as_bytes_with_nul())?)?;
            node = entry.nodeid;
            ensure!(node != 0, "missing entry {component}");
        }
        Ok(entry)
    }

    fn open(&mut self, op: Opcode, node: u64) -> Result<u64> {
        Ok(decode::<OpenOut>(&self.send(op, node, OpenIn::default().as_slice())?)?.fh)
    }

    fn read(&mut self, op: Opcode, node: u64, fh: u64, offset: u64, size: u32) -> Result<Vec<u8>> {
        self.send(
            op,
            node,
            ReadIn {
                fh,
                offset,
                size,
                ..Default::default()
            }
            .as_slice(),
        )
    }

    fn release(&mut self, op: Opcode, node: u64, fh: u64) -> Result<()> {
        self.send(
            op,
            node,
            ReleaseIn {
                fh,
                ..Default::default()
            }
            .as_slice(),
        )?;
        Ok(())
    }

    fn ioctl(
        &mut self,
        node: u64,
        fh: u64,
        cmd: u32,
        input: &[u8],
        out_size: usize,
    ) -> Result<(i32, Vec<u8>)> {
        let mut request = IoctlIn {
            fh,
            cmd,
            in_size: input.len() as u32,
            out_size: out_size as u32,
            ..Default::default()
        }
        .as_slice()
        .to_vec();
        request.extend_from_slice(input);
        let reply = self.send(Opcode::Ioctl, node, &request)?;
        let header: IoctlOut = decode(&reply)?;
        assert_eq!(header.flags, 0);
        Ok((header.result, reply[size_of::<IoctlOut>()..].to_vec()))
    }
}

fn decode<T: ByteValued + Default>(bytes: &[u8]) -> Result<T> {
    let mut result = T::default();
    result.as_mut_slice().copy_from_slice(
        bytes
            .get(..size_of::<T>())
            .context("short virtio-fs reply")?,
    );
    Ok(result)
}

fn names(mut bytes: &[u8]) -> Result<Vec<&str>> {
    let mut names = Vec::new();
    while !bytes.is_empty() {
        let entry: Dirent = decode(bytes)?;
        let end = size_of::<Dirent>() + entry.namelen as usize;
        let name = bytes
            .get(size_of::<Dirent>()..end)
            .context("short directory name")?;
        names.push(std::str::from_utf8(name)?);
        bytes = bytes
            .get(end.next_multiple_of(8)..)
            .context("short directory padding")?;
    }
    Ok(names)
}

#[test]
fn virtiofs_removes_socket_when_signalled() -> Result<()> {
    let directory = tempfile::Builder::new()
        .prefix("mcpfs-vu-")
        .tempdir_in("/tmp")?;
    let socket = directory.path().join("device.sock");
    let mut daemon = start_daemon(&socket, directory.path())?;
    daemon.wait_for_socket(&socket)?;

    // SIGINT while waiting for a guest, then SIGTERM with an active connection.
    for signal in [libc::SIGINT, libc::SIGTERM] {
        let guest = if signal == libc::SIGTERM {
            let mut guest = Guest::new(daemon.connect(&socket)?)?;
            guest.init()?;
            Some(guest)
        } else {
            None
        };
        // SAFETY: the PID identifies the live child owned by this test.
        if unsafe { libc::kill(daemon.0.id() as libc::pid_t, signal) } != 0 {
            return Err(io::Error::last_os_error()).context("signalling virtio-fs daemon");
        }
        assert_eq!(daemon.wait_for_exit()?.code(), Some(128 + signal));
        assert!(!socket.try_exists()?);
        drop(guest);

        daemon = start_daemon(&socket, directory.path())?;
        daemon.wait_for_socket(&socket)?;
    }
    let mut guest = Guest::new(daemon.connect(&socket)?)?;
    guest.init()?;
    drop(guest);
    daemon.wait_for_disconnect()?;
    Ok(())
}

#[test]
fn virtiofs_serves_mcp_over_vhost_user() -> Result<()> {
    // Unix domain socket names must fit in sockaddr_un.sun_path.
    let directory = tempfile::Builder::new()
        .prefix("mcpfs-vu-")
        .tempdir_in("/tmp")?;
    let socket = directory.path().join("device.sock");
    let mut daemon = start_daemon_with(
        &socket,
        directory.path(),
        &["--no-exec-tool", "lookup", "--max-tool-calls", "fail=0"],
        false,
    )?;
    let stream = daemon.connect(&socket)?;
    assert_eq!(socket.metadata()?.permissions().mode() & 0o777, 0o600);
    let mut guest = Guest::new(stream)?;

    guest.init()?;

    let fh = guest.open(Opcode::Opendir, ROOT)?;
    let listing = guest.read(Opcode::Readdir, ROOT, fh, 0, 4096)?;
    assert_eq!(
        names(&listing)?,
        [".", "..", "resources", "search", "skills", "tools"]
    );
    guest.release(Opcode::Releasedir, ROOT, fh)?;

    let changing = guest
        .lookup(ROOT, &["resources", "cache", "fixture", "zero"])?
        .nodeid;
    let snapshot = guest.open(Opcode::Open, changing)?;
    let before = guest.lookup(ROOT, &["resources", "cache", "fixture", "zero"])?;
    let refreshed = guest.open(Opcode::Open, changing)?;
    let after = guest.lookup(ROOT, &["resources", "cache", "fixture", "zero"])?;
    let snapshot_attr: AttrOut = decode(
        &guest.send(
            Opcode::Getattr,
            changing,
            GetattrIn {
                flags: GETATTR_FH,
                fh: snapshot,
                ..Default::default()
            }
            .as_slice(),
        )?,
    )?;
    let initial_mtime = (before.attr.mtime, before.attr.mtimensec);
    assert_eq!(before.attr.size, after.attr.size);
    assert!(initial_mtime < (after.attr.mtime, after.attr.mtimensec));
    assert_eq!(
        initial_mtime,
        (snapshot_attr.attr.mtime, snapshot_attr.attr.mtimensec)
    );
    assert_eq!(guest.read(Opcode::Read, changing, snapshot, 0, 1)?, b"1");
    assert_eq!(guest.read(Opcode::Read, changing, refreshed, 0, 1)?, b"2");
    guest.release(Opcode::Release, changing, snapshot)?;
    guest.release(Opcode::Release, changing, refreshed)?;

    let resource = guest
        .lookup(ROOT, &["resources", "foo", "a", "b", "c"])?
        .nodeid;
    let resource_handle = guest.open(Opcode::Open, resource)?;
    for (op, input) in [
        (
            Opcode::Open,
            OpenIn {
                flags: libc::O_WRONLY as u32,
                ..Default::default()
            }
            .as_slice(),
        ),
        (Opcode::Setattr, SetattrIn::default().as_slice()),
    ] {
        let error = guest.send(op, resource, input).unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<io::Error>()
                .and_then(io::Error::raw_os_error),
            Some(libc::EROFS)
        );
    }
    let mut xattr = GetxattrIn {
        size: 128,
        ..Default::default()
    }
    .as_slice()
    .to_vec();
    xattr.extend_from_slice(b"user.mcp.uri\0");
    assert_eq!(
        guest.send(Opcode::Getxattr, resource, &xattr)?,
        b"foo://a/b/c"
    );

    let tool = guest.lookup(ROOT, &["tools", "do_stuff"])?;
    let fh = guest.open(Opcode::Open, tool.nodeid)?;
    let script = guest.read(Opcode::Read, tool.nodeid, fh, 0, 4096)?;
    assert!(script.starts_with(b"#!/bin/bash\n"));
    assert!(std::str::from_utf8(&script)?.contains(HELPER));

    let mut denied = Vec::new();
    for name in ["lookup", "fail"] {
        let ino = guest.lookup(ROOT, &["tools", name])?.nodeid;
        denied.push((ino, guest.open(Opcode::Open, ino)?));
    }

    let args = br#"{"foo":7}"#;
    let mut frame = [0; FRAME];
    frame[..4].copy_from_slice(&(args.len() as u32).to_le_bytes());
    frame[4..4 + args.len()].copy_from_slice(args);
    assert_eq!(guest.ioctl(tool.nodeid, fh, APPEND, &frame, 0)?.0, 0);
    let run = IoctlIn {
        fh,
        cmd: RUN,
        ..Default::default()
    };
    let mut held = vec![None];
    held.push(Some(guest.submit(
        1,
        Opcode::Ioctl,
        tool.nodeid,
        run.as_slice(),
    )?));
    for slot in 2..=8 {
        let handle = guest.open(Opcode::Open, tool.nodeid)?;
        guest.ioctl(tool.nodeid, handle, APPEND, &frame, 0)?;
        let request = IoctlIn { fh: handle, ..run };
        held.push(Some(guest.submit(
            slot,
            Opcode::Ioctl,
            tool.nodeid,
            request.as_slice(),
        )?));
    }
    let waiting = guest.open(Opcode::Open, tool.nodeid)?;
    guest.ioctl(tool.nodeid, waiting, APPEND, &frame, 0)?;
    let error = guest.ioctl(tool.nodeid, waiting, RUN, &[], 0).unwrap_err();
    assert_eq!(
        error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
        Some(libc::EAGAIN)
    );
    for (ino, fh) in denied {
        let error = guest.ioctl(ino, fh, RUN, &[], 0).unwrap_err();
        assert_eq!(
            error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
            Some(libc::EACCES)
        );
        guest.release(Opcode::Release, ino, fh)?;
    }
    let deadline = Instant::now() + TIMEOUT;
    while !directory.path().join("started").exists() {
        ensure!(
            Instant::now() < deadline,
            "tool did not reach the MCP fixture"
        );
        thread::sleep(Duration::from_millis(10));
    }
    // A saturated tool queue leaves room for a new resource open and other operations.
    assert_ne!(guest.lookup(ROOT, &["search"])?.nodeid, 0);
    let another_resource = guest.open(Opcode::Open, resource)?;
    guest.release(Opcode::Release, resource, another_resource)?;
    assert_eq!(
        guest.read(Opcode::Read, resource, resource_handle, 4, 20)?,
        b"//a/b/c\n"
    );
    guest.release(Opcode::Release, resource, resource_handle)?;
    std::fs::File::create(directory.path().join("release"))?;
    for _ in 1..held.len() {
        let (slot, reply) = guest.requests.receive(&guest.memory)?;
        let pending = held[usize::from(slot)]
            .take()
            .context("unexpected tool completion")?;
        let reply = Guest::decode_reply(pending, slot, reply)?;
        assert_eq!(decode::<IoctlOut>(&reply)?.result, RUN_SUCCEEDED);
    }
    assert_eq!(
        guest.ioctl(tool.nodeid, waiting, RUN, &[], 0)?.0,
        RUN_SUCCEEDED
    );
    let (status, frame) = guest.ioctl(tool.nodeid, fh, NEXT, &[], FRAME)?;
    assert_eq!(status, 0);
    assert_eq!(frame.len(), FRAME);
    let length = u32::from_le_bytes(frame[..4].try_into()?) as usize;
    assert_eq!(&frame[4..4 + length], args);
    let (_, end) = guest.ioctl(tool.nodeid, fh, NEXT, &[], FRAME)?;
    assert_eq!(&end[..4], [0; 4]);
    guest.release(Opcode::Release, tool.nodeid, fh)?;
    assert!(guest.send(Opcode::Destroy, 0, &[])?.is_empty());
    drop(guest);
    daemon.wait_for_disconnect()?;
    assert!(!socket.exists());
    Ok(())
}

#[test]
fn guest_open_capacity_recovers_after_release_and_destroy() -> Result<()> {
    let directory = tempfile::Builder::new()
        .prefix("mcpfs-vu-")
        .tempdir_in("/tmp")?;
    let socket = directory.path().join("device.sock");
    let mut daemon = start_daemon(&socket, directory.path())?;
    let mut guest = Guest::new(daemon.connect(&socket)?)?;
    guest.init()?;

    let resource = guest
        .lookup(ROOT, &["resources", "foo", "a", "large"])?
        .nodeid;
    let snapshots = (0..8)
        .map(|_| guest.open(Opcode::Open, resource))
        .collect::<Result<Vec<_>>>()?;
    let err = guest.open(Opcode::Open, resource).unwrap_err();
    assert_eq!(
        err.downcast_ref::<io::Error>().unwrap().raw_os_error(),
        Some(libc::ENOSPC)
    );
    assert_eq!(
        guest.read(Opcode::Read, resource, snapshots[0], 8 * 1024 * 1024 - 2, 8)?,
        b"xx"
    );
    guest.release(Opcode::Release, resource, snapshots[0])?;
    guest.open(Opcode::Open, resource)?;

    let script = guest.lookup(ROOT, &["search"])?.nodeid;
    let scripts = (8..1024)
        .map(|_| guest.open(Opcode::Open, script))
        .collect::<Result<Vec<_>>>()?;
    let err = guest.open(Opcode::Open, script).unwrap_err();
    assert_eq!(
        err.downcast_ref::<io::Error>().unwrap().raw_os_error(),
        Some(libc::EMFILE)
    );
    guest.release(Opcode::Release, script, scripts[0])?;
    guest.open(Opcode::Open, script)?;

    guest.send(Opcode::Destroy, 0, &[])?;
    guest.init()?;
    guest.open(Opcode::Open, resource)?;
    drop(guest);
    daemon.wait_for_disconnect()
}

#[test]
fn virtiofs_enforces_catalog_filters_inspect_only_tools_and_call_budgets() -> Result<()> {
    let directory = tempfile::Builder::new()
        .prefix("mcpfs-vu-")
        .tempdir_in("/tmp")?;
    let socket = directory.path().join("device.sock");
    std::fs::File::create(directory.path().join("release"))?;
    let mut daemon = start_daemon_with(
        &socket,
        directory.path(),
        &[
            "--allow-tool",
            "do_stuff",
            "--allow-tool",
            "lookup",
            "--allow-tool",
            "fail",
            "--deny-tool",
            "fail",
            "--no-exec-tool",
            "lookup",
            "--no-exec-tool",
            "delete_fil",
            "--max-tool-calls",
            "do_stuff=1",
            "--allow-resource",
            "foo://",
            "--allow-resource",
            "foo://a/blob",
            "--deny-resource",
            "foo://a/blob",
            "--allow-resource",
            "skill://live",
            "--deny-resource",
            "skill://live/refs",
            "--deny-resource",
            "skill://org/demo/ref/a.txt",
            "--resource",
            "param://explicit",
            "--deny-resource",
            "param://explicit",
            "--allow-resource",
            "missing://",
            "--deny-resource",
            "skill://live/reef",
        ],
        true,
    )?;
    let mut guest = Guest::new(daemon.connect(&socket)?)?;
    guest.init()?;

    // skill://live is allowed while skill://live/refs and its children are denied.
    let live_dir = guest.lookup(ROOT, &["skills", "live"])?.nodeid;
    let live_fh = guest.open(Opcode::Opendir, live_dir)?;
    let live_listing = guest.read(Opcode::Readdir, live_dir, live_fh, 0, 4096)?;
    assert_eq!(names(&live_listing)?, [".", "..", "SKILL.md"]);
    guest.release(Opcode::Releasedir, live_dir, live_fh)?;

    let tools_dir = guest.lookup(ROOT, &["tools"])?.nodeid;
    let tools_fh = guest.open(Opcode::Opendir, tools_dir)?;
    let tools_listing = guest.read(Opcode::Readdir, tools_dir, tools_fh, 0, 4096)?;
    assert_eq!(names(&tools_listing)?, [".", "..", "do_stuff", "lookup"]);
    guest.release(Opcode::Releasedir, tools_dir, tools_fh)?;

    for excluded in [
        &["tools", "fail"][..],
        &["tools", "bad%2Ftool"],
        &["resources", "foo", "a", "blob"],
        &["skills", "live", "refs"],
        &["skills", "org"],
    ] {
        let err = guest.lookup(ROOT, excluded).unwrap_err();
        assert_eq!(
            err.downcast_ref::<io::Error>()
                .and_then(io::Error::raw_os_error),
            Some(libc::ENOENT)
        );
    }

    let search = guest.lookup(ROOT, &["search"])?.nodeid;
    let search_fh = guest.open(Opcode::Open, search)?;
    let search_bytes = guest.read(Opcode::Read, search, search_fh, 0, 8192)?;
    let search_text = std::str::from_utf8(&search_bytes)?;
    assert!(search_text.contains("tools/do_stuff"));
    assert!(search_text.contains("tools/lookup"));
    assert!(search_text.contains("resources/foo/a/b/c"));
    assert!(search_text.contains("skills/live/SKILL.md"));
    for hidden in ["fail", "bad%2Ftool", "blob", "demo", "today"] {
        assert!(!search_text.contains(hidden), "search leaked {hidden}");
    }
    guest.release(Opcode::Release, search, search_fh)?;

    let mut remaining_xattr = GetxattrIn {
        size: 64,
        ..Default::default()
    }
    .as_slice()
    .to_vec();
    remaining_xattr.extend_from_slice(b"user.mcp.remaining_calls\0");

    // Inspect-only tool (0o400): readable + schema xattr, no remaining_calls xattr, X_OK and APPEND/RUN rejected.
    let inspect = guest.lookup(ROOT, &["tools", "lookup"])?;
    assert_eq!(inspect.attr.mode & 0o777, 0o400);
    let no_budget_err = guest
        .send(Opcode::Getxattr, inspect.nodeid, &remaining_xattr)
        .unwrap_err();
    assert_eq!(
        no_budget_err
            .downcast_ref::<io::Error>()
            .and_then(io::Error::raw_os_error),
        Some(libc::ENODATA)
    );
    guest.send(
        Opcode::Access,
        inspect.nodeid,
        AccessIn {
            mask: libc::R_OK as u32,
            ..Default::default()
        }
        .as_slice(),
    )?;
    let exec_err = guest
        .send(
            Opcode::Access,
            inspect.nodeid,
            AccessIn {
                mask: libc::X_OK as u32,
                ..Default::default()
            }
            .as_slice(),
        )
        .unwrap_err();
    assert_eq!(
        exec_err
            .downcast_ref::<io::Error>()
            .and_then(io::Error::raw_os_error),
        Some(libc::EACCES)
    );
    let inspect_fh = guest.open(Opcode::Open, inspect.nodeid)?;
    assert!(
        guest
            .read(Opcode::Read, inspect.nodeid, inspect_fh, 0, 64)?
            .starts_with(b"#!/bin/bash\n")
    );
    let mut schema_xattr = GetxattrIn {
        size: 1024,
        ..Default::default()
    }
    .as_slice()
    .to_vec();
    schema_xattr.extend_from_slice(b"user.mcp.input_schema\0");
    assert!(
        !guest
            .send(Opcode::Getxattr, inspect.nodeid, &schema_xattr)?
            .is_empty()
    );

    let args = br#"{"foo":3}"#;
    let mut frame = [0; FRAME];
    frame[..4].copy_from_slice(&(args.len() as u32).to_le_bytes());
    frame[4..4 + args.len()].copy_from_slice(args);
    for (cmd, payload) in [(APPEND, &frame[..]), (RUN, &[][..])] {
        let err = guest
            .ioctl(inspect.nodeid, inspect_fh, cmd, payload, 0)
            .unwrap_err();
        assert_eq!(
            err.downcast_ref::<io::Error>()
                .and_then(io::Error::raw_os_error),
            Some(libc::EACCES)
        );
    }
    guest.release(Opcode::Release, inspect.nodeid, inspect_fh)?;

    // Budgeted tool (N=1): starts 0o500 with remaining_calls=1, transitions to 0o400 and 0 after RUN.
    let budgeted = guest.lookup(ROOT, &["tools", "do_stuff"])?;
    assert_eq!(budgeted.attr.mode & 0o777, 0o500);
    assert_eq!(
        guest.send(Opcode::Getxattr, budgeted.nodeid, &remaining_xattr)?,
        b"1"
    );
    guest.send(
        Opcode::Access,
        budgeted.nodeid,
        AccessIn {
            mask: libc::X_OK as u32,
            ..Default::default()
        }
        .as_slice(),
    )?;
    let fh1 = guest.open(Opcode::Open, budgeted.nodeid)?;
    assert_eq!(guest.ioctl(budgeted.nodeid, fh1, APPEND, &frame, 0)?.0, 0);
    assert_eq!(
        guest.ioctl(budgeted.nodeid, fh1, RUN, &[], 0)?.0,
        RUN_SUCCEEDED
    );

    let after_attr: AttrOut = decode(&guest.send(
        Opcode::Getattr,
        budgeted.nodeid,
        GetattrIn::default().as_slice(),
    )?)?;
    assert_eq!(after_attr.attr.mode & 0o777, 0o400);
    assert_eq!(
        guest.send(Opcode::Getxattr, budgeted.nodeid, &remaining_xattr)?,
        b"0"
    );
    let exec_after = guest
        .send(
            Opcode::Access,
            budgeted.nodeid,
            AccessIn {
                mask: libc::X_OK as u32,
                ..Default::default()
            }
            .as_slice(),
        )
        .unwrap_err();
    assert_eq!(
        exec_after
            .downcast_ref::<io::Error>()
            .and_then(io::Error::raw_os_error),
        Some(libc::EACCES)
    );

    let (_, out_frame) = guest.ioctl(budgeted.nodeid, fh1, NEXT, &[], FRAME)?;
    let out_len = u32::from_le_bytes(out_frame[..4].try_into()?) as usize;
    assert_eq!(&out_frame[4..4 + out_len], args);
    let (_, eof_frame) = guest.ioctl(budgeted.nodeid, fh1, NEXT, &[], FRAME)?;
    assert_eq!(&eof_frame[..4], [0; 4]);
    guest.release(Opcode::Release, budgeted.nodeid, fh1)?;

    let fh2 = guest.open(Opcode::Open, budgeted.nodeid)?;
    for (cmd, payload) in [(APPEND, &frame[..]), (RUN, &[][..])] {
        let err = guest
            .ioctl(budgeted.nodeid, fh2, cmd, payload, 0)
            .unwrap_err();
        assert_eq!(
            err.downcast_ref::<io::Error>()
                .and_then(io::Error::raw_os_error),
            Some(libc::EACCES)
        );
    }
    guest.release(Opcode::Release, budgeted.nodeid, fh2)?;

    drop(guest);
    daemon.wait_for_disconnect()?;
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut daemon.0.stderr.take().unwrap(), &mut stderr)?;
    for warning in [
        "--no-exec-tool 'delete_fil' matched no advertised tool",
        "--allow-resource 'missing://' matched no discovered resource URI",
        "--deny-resource 'skill://live/reef' matched no discovered resource URI",
    ] {
        assert!(
            stderr.contains(warning),
            "missing {warning} in stderr: {stderr}"
        );
    }
    assert_eq!(
        stderr.matches("matched no discovered resource URI").count(),
        2
    );
    Ok(())
}

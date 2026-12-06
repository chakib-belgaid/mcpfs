use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};

use anyhow::{Result, anyhow};
use fuse_backend_rs::abi::fuse_abi::{
    BatchForgetIn, ForgetOne, InHeader, IoctlIn, IoctlOut, Opcode, OpenIn, OpenOut, OutHeader,
};
use fuse_backend_rs::api::filesystem::FileSystem;
use fuse_backend_rs::api::server::{MAX_BUFFER_SIZE, Server};
use fuse_backend_rs::transport::{FuseBuf, Reader, VirtioFsWriter, Writer};
use mcpfs_ioctl::{FRAME, Prepared, RUN, Run};
use mcpfs_vfs::FsError;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use vhost::vhost_user::message::{VhostUserProtocolFeatures, VhostUserVirtioFeatures};
use vhost::vhost_user::{Error as VhostError, Listener};
use vhost_user_backend::{
    Error as DaemonError, VhostUserBackend, VhostUserDaemon, VringMutex, VringT,
};
use virtio_bindings::bindings::virtio_config::VIRTIO_F_VERSION_1;
use virtio_bindings::bindings::virtio_ring::VIRTIO_RING_F_INDIRECT_DESC;
use virtio_queue::{DescriptorChain, QueueOwnedT, QueueState, QueueT};
use vm_memory::{
    ByteValued, GuestAddressSpace, GuestMemoryAtomic, GuestMemoryLoadGuard, GuestMemoryMmap,
};
use vmm_sys_util::epoll::EventSet;
use vmm_sys_util::event::{
    EventConsumer, EventFlag, EventNotifier, new_event_consumer_and_notifier,
};

use crate::fs::GuestFs;

// The high priority queue and a single normal request queue.
const QUEUES: usize = 2;
const QUEUE_SIZE: usize = 1024;
const IN_FLIGHT_OPENS: usize = 8;
const IN_FLIGHT_CALLS: usize = 8;
// Match the Linux fuse-backend decoder's maximum payload plus its header allowance.
const MAX_REQUEST_BYTES: usize = MAX_BUFFER_SIZE as usize + 4096;
type Memory = GuestMemoryAtomic<GuestMemoryMmap>;
type Ring = VringMutex<Memory>;
type Chain = DescriptorChain<GuestMemoryLoadGuard<GuestMemoryMmap>>;

struct Backend {
    fs: Arc<GuestFs>,
    server: Server<Arc<GuestFs>>,
    memory: Memory,
    exit: Mutex<Option<(EventConsumer, EventNotifier)>>,
    opens: Arc<Semaphore>,
    calls: Arc<Semaphore>,
}

struct Job {
    ring: Ring,
    queue: QueueState,
    chain: Chain,
    memory: Memory,
}

enum Action {
    Open(u64),
    Invoke(Run),
}

enum Dispatch {
    Done(usize),
    Deferred(u64, OwnedSemaphorePermit, Action),
}

impl Job {
    fn reader(&self) -> io::Result<Reader<'_>> {
        Reader::from_descriptor_chain(self.chain.memory(), self.chain.clone())
            .map_err(io::Error::other)
    }

    fn writer(&self) -> io::Result<VirtioFsWriter<'_>> {
        VirtioFsWriter::new(self.chain.memory(), self.chain.clone()).map_err(io::Error::other)
    }

    fn reply<T: ByteValued>(
        &self,
        unique: u64,
        result: Result<(T, &[u8]), i32>,
    ) -> io::Result<usize> {
        let mut writer = self.writer()?;
        match result {
            Ok((body, bytes)) => {
                let len = size_of::<OutHeader>() + size_of::<T>() + bytes.len();
                if len > writer.available_bytes() {
                    return Err(io::Error::from(io::ErrorKind::WriteZero));
                }
                writer.write_obj(OutHeader {
                    len: len as u32,
                    error: 0,
                    unique,
                })?;
                writer.write_obj(body)?;
                writer.write_all(bytes)?;
                Ok(len)
            }
            Err(error) => {
                writer.write_obj(OutHeader {
                    len: size_of::<OutHeader>() as u32,
                    error: -error,
                    unique,
                })?;
                Ok(size_of::<OutHeader>())
            }
        }
    }

    fn error(&self, header: &InHeader, errno: i32) -> io::Result<Dispatch> {
        self.reply::<u8>(header.unique, Err(errno))
            .map(Dispatch::Done)
    }

    fn finish(&self, send: impl FnOnce() -> io::Result<usize>) -> bool {
        let mut ring = self.ring.get_mut();
        let queue = ring.get_queue().state();
        if !queue.ready
            || queue.desc_table != self.queue.desc_table
            || queue.avail_ring != self.queue.avail_ring
            || queue.used_ring != self.queue.used_ring
            || queue.size != self.queue.size
            || !std::ptr::eq(self.chain.memory(), &*self.memory.memory())
        {
            return false;
        }
        let len = send().unwrap_or_else(|error| {
            eprintln!("mcpfs-virtiofs: sending guest response: {error}");
            0
        });
        if let Err(error) =
            ring.get_queue_mut()
                .add_used(self.chain.memory(), self.chain.head_index(), len as u32)
        {
            eprintln!("mcpfs-virtiofs: returning guest descriptor: {error}");
            return false;
        }
        if let Err(error) = ring.signal_used_queue() {
            eprintln!("mcpfs-virtiofs: notifying guest: {error}");
        }
        len != 0
    }
}

// The fixed header has already been read once from the guest. Bound the allocation
// by that header, the remaining readable bytes and the server's own frame limit.
fn copy_request(header: &InHeader, guest: &mut Reader<'_>, limit: usize) -> io::Result<Vec<u8>> {
    let len = header.len as usize;
    let header_len = size_of::<InHeader>();
    let limit = if header.opcode == Opcode::Ioctl as u32 {
        limit.min(header_len + size_of::<IoctlIn>() + FRAME)
    } else if header.opcode == Opcode::Open as u32 {
        limit.min(header_len + size_of::<OpenIn>())
    } else if header.opcode == Opcode::Destroy as u32 {
        limit.min(header_len)
    } else {
        limit
    };
    if len < header_len || len > limit || len - header_len > guest.available_bytes() {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    let mut frame = Vec::new();
    frame
        .try_reserve_exact(len)
        .map_err(|_| io::Error::from_raw_os_error(libc::ENOMEM))?;
    frame.extend_from_slice(header.as_slice());
    frame.resize(len, 0);
    guest.read_exact(&mut frame[header_len..])?;
    Ok(frame)
}

fn batch_forget_fits(mut body: Reader<'_>) -> io::Result<bool> {
    let batch: BatchForgetIn = body.read_obj()?;
    // The generic decoder reserves a vector with one entry per advertised item.
    Ok(batch.count as usize <= body.available_bytes() / size_of::<ForgetOne>())
}

impl Backend {
    fn dispatch(&self, job: &Job) -> io::Result<Dispatch> {
        let mut guest = job.reader()?;
        let header: InHeader = guest.read_obj()?;
        let mut frame = match copy_request(&header, &mut guest, MAX_REQUEST_BYTES) {
            Ok(frame) => frame,
            Err(error) => return job.error(&header, error.raw_os_error().unwrap_or(libc::EINVAL)),
        };
        self.dispatch_frame(job, &mut frame)
    }

    // Both the checks here and the generic decoder read the same private frame.
    fn dispatch_frame(&self, job: &Job, frame: &mut [u8]) -> io::Result<Dispatch> {
        let len = frame.len();
        let reader =
            Reader::<()>::from_fuse_buffer(FuseBuf::new(frame)).map_err(io::Error::other)?;
        let mut body = reader.clone();
        let header: InHeader = body.read_obj()?;
        if header.opcode == Opcode::Destroy as u32 {
            if len != size_of::<InHeader>() {
                return job.error(&header, libc::EINVAL);
            }
            // The generic server writes a DESTROY header but reports a zero
            // length. The guest needs the actual length in the used ring.
            self.fs.destroy();
            return job
                .reply(header.unique, Ok(([0u8; 0], &[])))
                .map(Dispatch::Done);
        }
        let writer = job.writer()?;
        let available = writer.available_bytes();
        if header.opcode == Opcode::Open as u32 {
            if len != size_of::<InHeader>() + size_of::<OpenIn>()
                || available < size_of::<OutHeader>() + size_of::<OpenOut>()
            {
                return job.error(&header, libc::EINVAL);
            }
            let request: OpenIn = body.read_obj()?;
            if let Err(error) = self.fs.check_open(&header, request.flags) {
                return job.error(&header, error);
            }
            let Ok(slot) = self.opens.clone().try_acquire_owned() else {
                return job.error(&header, libc::EAGAIN);
            };
            return Ok(Dispatch::Deferred(
                header.unique,
                slot,
                Action::Open(header.nodeid),
            ));
        }
        if header.opcode == Opcode::Ioctl as u32 {
            if len < size_of::<InHeader>() + size_of::<IoctlIn>() {
                return job.error(&header, libc::EINVAL);
            }
            let request: IoctlIn = body.read_obj()?;
            let in_size = request.in_size as usize;
            let out_size = request.out_size as usize;
            if request.flags != 0
                || in_size > FRAME
                || out_size > FRAME
                || len != size_of::<InHeader>() + size_of::<IoctlIn>() + in_size
                || available < size_of::<OutHeader>() + size_of::<IoctlOut>() + out_size
            {
                return job.error(&header, libc::EINVAL);
            }
            let mut input = [0; FRAME];
            body.read_exact(&mut input[..in_size])?;
            // Take capacity before RUN seals the input so EAGAIN can be retried.
            let slot = if request.cmd == RUN && in_size == 0 && out_size == 0 {
                let Ok(slot) = self.calls.clone().try_acquire_owned() else {
                    // Report policy denials even when no work slot is available.
                    let error = match self.fs.vfs.check_tool_exec(header.nodeid, request.fh) {
                        Err(FsError::PermissionDenied) => libc::EACCES,
                        _ => libc::EAGAIN,
                    };
                    return job.error(&header, error);
                };
                Some(slot)
            } else {
                None
            };
            return match self.fs.ioctls.prepare(
                &self.fs.vfs,
                header.nodeid,
                request.fh,
                request.cmd,
                &input[..in_size],
                request.out_size,
            ) {
                Ok(Prepared::Run(run)) => Ok(Dispatch::Deferred(
                    header.unique,
                    slot.expect("RUN has an execution slot"),
                    Action::Invoke(run),
                )),
                Ok(Prepared::Reply(bytes)) => job
                    .reply(header.unique, Ok((IoctlOut::default(), bytes.as_slice())))
                    .map(Dispatch::Done),
                Err(error) => job.error(&header, error),
            };
        }
        if [
            Opcode::Setattr,
            Opcode::Symlink,
            Opcode::Mknod,
            Opcode::Mkdir,
            Opcode::Unlink,
            Opcode::Rmdir,
            Opcode::Rename,
            Opcode::Rename2,
            Opcode::Link,
            Opcode::Write,
            Opcode::Setxattr,
            Opcode::Removexattr,
            Opcode::Create,
            Opcode::Fallocate,
            Opcode::CopyFileRange,
        ]
        .iter()
        .any(|opcode| *opcode as u32 == header.opcode)
        {
            return job.error(&header, libc::EROFS);
        }
        // Only delegate supported request codes. The ABI library's opcode
        // conversion assumes a valid discriminant when tracing is enabled.
        if ![
            Opcode::Lookup,
            Opcode::Forget,
            Opcode::Getattr,
            Opcode::Read,
            Opcode::Statfs,
            Opcode::Release,
            Opcode::Fsync,
            Opcode::Getxattr,
            Opcode::Listxattr,
            Opcode::Flush,
            Opcode::Init,
            Opcode::Opendir,
            Opcode::Readdir,
            Opcode::Releasedir,
            Opcode::Fsyncdir,
            Opcode::Access,
            Opcode::Interrupt,
            Opcode::BatchForget,
        ]
        .iter()
        .any(|opcode| *opcode as u32 == header.opcode)
        {
            return job.error(&header, libc::ENOSYS);
        }
        if header.opcode == Opcode::BatchForget as u32 && !batch_forget_fits(body)? {
            // FUSE_BATCH_FORGET completes the descriptor without a reply.
            return Ok(Dispatch::Done(0));
        }
        match self
            .server
            .handle_message(reader, Writer::VirtioFs(writer), None, None)
        {
            Ok(len) => Ok(Dispatch::Done(len)),
            Err(error) => {
                eprintln!("mcpfs-virtiofs: handling guest request: {error}");
                job.error(&header, libc::EINVAL)
            }
        }
    }

    fn dispatch_job(&self, job: Job) {
        match self.dispatch(&job) {
            Ok(Dispatch::Done(len)) => {
                job.finish(|| Ok(len));
            }
            Err(error) => {
                job.finish(|| Err(error));
            }
            Ok(Dispatch::Deferred(unique, slot, action)) => {
                let fs = self.fs.clone();
                let epoch = *fs.epoch.lock().unwrap();
                self.fs.runtime.spawn(async move {
                    let _slot = slot;
                    match action {
                        Action::Open(inode) => {
                            let result = fs.open_file(inode).await;
                            let current = fs.epoch.lock().unwrap();
                            let sent = *current == epoch
                                && job.finish(|| {
                                    job.reply(unique, result.map(|open| (open, &[][..])))
                                });
                            if !sent && let Ok(open) = result {
                                fs.ioctls.release(&fs.vfs, inode, open.fh);
                            }
                        }
                        Action::Invoke(run) => {
                            let result = run.execute(&fs.vfs).await;
                            let current = fs.epoch.lock().unwrap();
                            if *current == epoch {
                                job.finish(|| {
                                    job.reply(
                                        unique,
                                        result.map(|result| {
                                            (
                                                IoctlOut {
                                                    result,
                                                    ..Default::default()
                                                },
                                                &[][..],
                                            )
                                        }),
                                    )
                                });
                            }
                        }
                    }
                });
            }
        }
    }
}

impl VhostUserBackend for Backend {
    type Bitmap = ();
    type Vring = Ring;

    fn num_queues(&self) -> usize {
        QUEUES
    }

    fn max_queue_size(&self) -> usize {
        QUEUE_SIZE
    }

    fn features(&self) -> u64 {
        (1 << VIRTIO_F_VERSION_1)
            | (1 << VIRTIO_RING_F_INDIRECT_DESC)
            | VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits()
    }

    fn protocol_features(&self) -> VhostUserProtocolFeatures {
        VhostUserProtocolFeatures::MQ | VhostUserProtocolFeatures::REPLY_ACK
    }

    fn set_event_idx(&self, _: bool) {}

    fn update_memory(&self, _: Memory) -> io::Result<()> {
        // All vrings share the atomic memory object supplied to the daemon.
        Ok(())
    }

    fn exit_event(&self, _: usize) -> Option<(EventConsumer, EventNotifier)> {
        self.exit.lock().unwrap().take()
    }

    fn handle_event(
        &self,
        event: u16,
        events: EventSet,
        rings: &[Ring],
        _: usize,
    ) -> io::Result<()> {
        let ring = rings
            .get(event as usize)
            .filter(|_| events.contains(EventSet::IN))
            .ok_or(io::ErrorKind::InvalidInput)?;
        let (queue, chains) = {
            let mut state = ring.get_mut();
            let queue = state.get_queue_mut();
            let config = queue.state();
            let available = match queue.iter(self.memory.memory()) {
                Ok(available) => available,
                Err(error) => {
                    // A malformed guest index must not stop the epoll worker.
                    eprintln!("mcpfs-virtiofs: reading guest queue: {error}");
                    return Ok(());
                }
            };
            let chains = available.collect::<Vec<_>>();
            (config, chains)
        };
        for chain in chains {
            self.dispatch_job(Job {
                ring: ring.clone(),
                queue,
                chain,
                memory: self.memory.clone(),
            });
        }
        Ok(())
    }
}

pub(crate) fn serve(fs: GuestFs, listener: &mut Listener) -> Result<()> {
    let fs = Arc::new(fs);
    let memory = Memory::new(GuestMemoryMmap::new());
    let backend = Arc::new(Backend {
        server: Server::new(fs.clone()),
        fs,
        memory: memory.clone(),
        exit: Mutex::new(Some(new_event_consumer_and_notifier(EventFlag::NONBLOCK)?)),
        opens: Arc::new(Semaphore::new(IN_FLIGHT_OPENS)),
        calls: Arc::new(Semaphore::new(IN_FLIGHT_CALLS)),
    });
    let mut daemon = VhostUserDaemon::new("mcpfs-virtiofs".into(), backend, memory)
        .map_err(|error| anyhow!("creating vhost-user daemon: {error}"))?;
    daemon
        .start(listener)
        .map_err(|error| anyhow!("starting vhost-user daemon: {error}"))?;
    match daemon.wait() {
        Ok(())
        | Err(DaemonError::HandleRequest(VhostError::Disconnected | VhostError::PartialMessage)) => {
            Ok(())
        }
        Err(error) => Err(anyhow!("serving vhost-user connection: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reader(bytes: &mut [u8]) -> Reader<'_> {
        Reader::from_fuse_buffer(FuseBuf::new(bytes)).unwrap()
    }

    #[test]
    fn private_frame_contains_only_the_submitted_request() {
        let name = b"docs\0";
        let len = size_of::<InHeader>() + name.len();
        let header = InHeader {
            len: len as u32,
            opcode: Opcode::Lookup as u32,
            unique: 12,
            ..Default::default()
        };
        let mut source = [header.as_slice(), name, b"padding"].concat();
        let mut frame = {
            let mut input = reader(&mut source);
            let header: InHeader = input.read_obj().unwrap();
            let copy = copy_request(&header, &mut input, len).unwrap();
            assert_eq!(input.available_bytes(), b"padding".len());
            copy
        };

        source.fill(0);
        let mut stable = reader(&mut frame);
        let stable_header: InHeader = stable.read_obj().unwrap();
        assert_eq!(stable_header.unique, header.unique);
        assert_eq!(stable_header.opcode, header.opcode);
        assert_eq!(stable_header.len as usize, len);
        let mut body = Vec::new();
        stable.read_to_end(&mut body).unwrap();
        assert_eq!(body, name);
    }

    #[test]
    fn frame_lengths_are_checked_before_consuming_the_body() {
        let mut name = *b"docs\0";
        let len = size_of::<InHeader>() + name.len();
        let header = InHeader {
            len: len as u32,
            opcode: Opcode::Lookup as u32,
            ..Default::default()
        };
        let mut input = reader(&mut name);
        assert_eq!(
            copy_request(&header, &mut input, len - 1)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EINVAL)
        );
        assert_eq!(input.bytes_read(), 0);
        let mut short = reader(&mut name[..2]);
        assert_eq!(
            copy_request(&header, &mut short, len)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EINVAL)
        );
        assert_eq!(short.bytes_read(), 0);

        // Exercise the production IOCTL cap independently of the generic frame ceiling.
        let mut ioctl = [0u8; size_of::<IoctlIn>() + FRAME + 1];
        let mut header = InHeader {
            len: (size_of::<InHeader>() + size_of::<IoctlIn>() + FRAME) as u32,
            opcode: Opcode::Ioctl as u32,
            ..Default::default()
        };
        let mut input = reader(&mut ioctl);
        assert_eq!(
            copy_request(&header, &mut input, MAX_REQUEST_BYTES)
                .unwrap()
                .len(),
            header.len as usize
        );
        assert_eq!(input.available_bytes(), 1);
        header.len += 1;
        let mut input = reader(&mut ioctl);
        assert_eq!(
            copy_request(&header, &mut input, MAX_REQUEST_BYTES)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EINVAL)
        );
        assert_eq!(input.bytes_read(), 0);
    }

    #[test]
    fn batch_forget_count_fits_complete_entries() {
        let batch = BatchForgetIn {
            count: 1,
            ..Default::default()
        };
        let item = ForgetOne {
            nodeid: 2,
            nlookup: 1,
        };
        let mut bytes = [batch.as_slice(), item.as_slice()].concat();
        assert!(batch_forget_fits(reader(&mut bytes)).unwrap());
        bytes.pop();
        assert!(!batch_forget_fits(reader(&mut bytes)).unwrap());
    }
}

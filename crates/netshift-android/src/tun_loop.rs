#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io::Write;
use std::sync::Arc;
#[cfg(unix)]
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

use netshift_core::dns_engine::server::LocalDnsServer;
#[cfg(unix)]
use netshift_core::tun_dns::{build_udp_dns_reply, extract_udp_dns_packet};

#[cfg(unix)]
mod posix {
    use std::os::raw::{c_int, c_short, c_ulong, c_void};

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct PollFd {
        pub fd: c_int,
        pub events: c_short,
        pub revents: c_short,
    }

    pub const POLLIN: c_short = 0x0001;

    unsafe extern "C" {
        pub fn dup(oldfd: c_int) -> c_int;
        pub fn pipe(fds: *mut c_int) -> c_int;
        pub fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
        pub fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
        pub fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
        pub fn close(fd: c_int) -> c_int;
    }
}

pub struct TunWorker {
    stop: Arc<AtomicBool>,
    #[cfg(unix)]
    wake_write_fd: i32,
    #[cfg(unix)]
    tun_writer: Arc<Mutex<Option<File>>>,
    handle: Option<JoinHandle<()>>,
}

impl TunWorker {
    #[cfg(unix)]
    pub fn start(tun_fd: i32, server: Arc<LocalDnsServer>) -> Result<Self, String> {
        use std::os::unix::io::FromRawFd;

        let duped_tun = unsafe { posix::dup(tun_fd) };
        if duped_tun < 0 {
            return Err("Failed to duplicate Android TUN file descriptor".into());
        }
        let mut pipe_fds = [-1i32; 2];
        if unsafe { posix::pipe(pipe_fds.as_mut_ptr()) } != 0 {
            unsafe { posix::close(duped_tun) };
            return Err("Failed to create TUN wakeup pipe".into());
        }
        let (wake_read_fd, wake_write_fd) = (pipe_fds[0], pipe_fds[1]);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();

        // SAFETY: duped_tun is owned solely by `tun_writer` and closed deterministically on Drop.
        let tun_writer = Arc::new(Mutex::new(Some(unsafe { File::from_raw_fd(duped_tun) })));
        let writer_bg = tun_writer.clone();

        let handle = std::thread::spawn(move || {
            let mut buf = vec![0u8; 4096];
            let mut pfds = [
                posix::PollFd {
                    fd: duped_tun,
                    events: posix::POLLIN,
                    revents: 0,
                },
                posix::PollFd {
                    fd: wake_read_fd,
                    events: posix::POLLIN,
                    revents: 0,
                },
            ];

            while !stop_bg.load(Ordering::Relaxed) {
                pfds[0].revents = 0;
                pfds[1].revents = 0;
                let rc = unsafe { posix::poll(pfds.as_mut_ptr(), 2, -1) };
                if rc < 0 {
                    if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if rc == 0
                    || (pfds[1].revents & posix::POLLIN) != 0
                    || stop_bg.load(Ordering::Relaxed)
                {
                    break;
                }
                if (pfds[0].revents & posix::POLLIN) == 0 {
                    continue;
                }

                let n = unsafe { posix::read(duped_tun, buf.as_mut_ptr().cast(), buf.len()) };
                if n <= 0 {
                    if n < 0 {
                        let err = std::io::Error::last_os_error();
                        if err.kind() == std::io::ErrorKind::Interrupted {
                            continue;
                        }
                    }
                    break;
                }
                let pkt = buf[..n as usize].to_vec();
                let Some(dns_query) = extract_udp_dns_packet(&pkt, 53).map(|s| s.to_vec()) else {
                    continue;
                };

                let srv = server.clone();
                let writer = writer_bg.clone();
                server.spawn_on_runtime(async move {
                    let dns_resp = srv.resolve_packet_async(dns_query).await;
                    if let Some(reply_ip) = build_udp_dns_reply(&pkt, &dns_resp)
                        && let Ok(mut guard) = writer.lock()
                        && let Some(file) = guard.as_mut()
                    {
                        let _ = file.write_all(&reply_ip);
                    }
                });
            }

            unsafe {
                posix::close(wake_read_fd);
            }
        });

        Ok(Self {
            stop,
            wake_write_fd,
            tun_writer,
            handle: Some(handle),
        })
    }

    #[cfg(not(unix))]
    pub fn start(_tun_fd: i32, _server: Arc<LocalDnsServer>) -> Result<Self, String> {
        Err("TUN FD worker requires Unix/Android".into())
    }
}

impl Drop for TunWorker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        #[cfg(unix)]
        if self.wake_write_fd >= 0 {
            let byte = [1u8; 1];
            unsafe {
                posix::write(self.wake_write_fd, byte.as_ptr().cast(), 1);
                posix::close(self.wake_write_fd);
            }
            self.wake_write_fd = -1;
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        #[cfg(unix)]
        if let Ok(mut guard) = self.tun_writer.lock() {
            // Deterministically closes duped TUN FD immediately so Android drops VPN icon at once
            *guard = None;
        }
    }
}

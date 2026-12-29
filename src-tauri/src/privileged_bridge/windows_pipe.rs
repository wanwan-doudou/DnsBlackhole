use std::{
    ffi::{OsStr, c_void},
    io::{self, Read, Write},
    os::windows::ffi::OsStrExt,
    ptr,
    time::{Duration, Instant},
};

use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_BROKEN_PIPE, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL,
        INVALID_HANDLE_VALUE, LocalFree,
    },
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_GENERIC_READ, FILE_WRITE_ATTRIBUTES,
        FILE_WRITE_DATA, FlushFileBuffers, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
    },
    System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
        WaitNamedPipeW,
    },
};

pub(crate) const WINDOWS_PIPE_PATH: &str = r"\\.\pipe\dnsblackhole-service";
const PIPE_BUFFER_SIZE: u32 = 512 * 1024;
const PIPE_CONNECT_TIMEOUT_MS: u32 = 5_000;
// SYSTEM 和管理员拥有完全控制权；本机交互式用户仅能读写，远程客户端会被管道模式拒绝。
const PIPE_CLIENT_ACCESS: u32 = FILE_GENERIC_READ | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES;

pub(crate) struct WindowsPipeStream {
    handle: HANDLE,
    server_end: bool,
    timeout_ms: u32,
}

pub(crate) struct WindowsPipeListener {
    handle: HANDLE,
}

unsafe impl Send for WindowsPipeStream {}

impl WindowsPipeStream {
    pub(crate) fn connect() -> Result<Self, String> {
        Self::connect_with_timeout(PIPE_CONNECT_TIMEOUT_MS)
    }

    pub(crate) fn connect_with_timeout(timeout_ms: u32) -> Result<Self, String> {
        Self::connect_to(WINDOWS_PIPE_PATH, timeout_ms)
    }

    fn connect_to(path: &str, timeout_ms: u32) -> Result<Self, String> {
        let pipe_name = wide(path);
        let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms));
        loop {
            let handle = unsafe {
                CreateFileW(
                    pipe_name.as_ptr(),
                    PIPE_CLIENT_ACCESS,
                    0,
                    ptr::null(),
                    OPEN_EXISTING,
                    windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED,
                    ptr::null_mut(),
                )
            };
            if handle != INVALID_HANDLE_VALUE {
                return Ok(Self {
                    handle,
                    server_end: false,
                    timeout_ms: timeout_ms.max(1),
                });
            }
            let error = io::Error::last_os_error();
            // 仅对并发抢占同一命名管道实例产生的 ERROR_PIPE_BUSY 在剩余超时预算内重试；
            // 管道不存在或权限错误等立即失败，避免无谓等待。
            if error.raw_os_error() != Some(ERROR_PIPE_BUSY as i32) {
                return Err(format!("无法连接 Windows DNS 后台服务：{error}"));
            }
            let remaining_ms = deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(u128::from(u32::MAX)) as u32;
            if remaining_ms == 0 {
                return Err(format!("Windows DNS 后台服务尚未就绪：{error}"));
            }
            if unsafe { WaitNamedPipeW(pipe_name.as_ptr(), remaining_ms) } == 0 {
                let wait_error = io::Error::last_os_error();
                if wait_error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32)
                    && Instant::now() < deadline
                {
                    continue;
                }
                return Err(format!("Windows DNS 后台服务尚未就绪：{wait_error}"));
            }
        }
    }

    pub(crate) fn set_timeout(&mut self, timeout: std::time::Duration) {
        self.timeout_ms = timeout.as_millis().min(u128::from(u32::MAX - 1)) as u32;
    }

    fn transfer(
        &self,
        start: impl FnOnce(*mut u32, *mut windows_sys::Win32::System::IO::OVERLAPPED) -> i32,
    ) -> io::Result<usize> {
        use windows_sys::Win32::{
            Foundation::{ERROR_IO_PENDING, WAIT_TIMEOUT},
            System::IO::{CancelIoEx, GetOverlappedResult, GetOverlappedResultEx, OVERLAPPED},
        };
        let mut count = 0;
        let mut op = OVERLAPPED::default();
        let pointer = if self.server_end {
            ptr::null_mut()
        } else {
            &mut op
        };
        if start(&mut count, pointer) != 0 {
            return Ok(count as usize);
        }
        let mut error = io::Error::last_os_error();
        if !self.server_end && error.raw_os_error() == Some(ERROR_IO_PENDING as i32) {
            if unsafe { GetOverlappedResultEx(self.handle, &op, &mut count, self.timeout_ms, 0) }
                != 0
            {
                return Ok(count as usize);
            }
            error = io::Error::last_os_error();
            // 取消后等待完成，确保内核放弃对栈上 OVERLAPPED 和调用方缓冲区的引用。
            unsafe {
                CancelIoEx(self.handle, &op);
                GetOverlappedResult(self.handle, &op, &mut count, 1);
            }
            if error.raw_os_error() == Some(WAIT_TIMEOUT as i32) {
                return Err(io::ErrorKind::TimedOut.into());
            }
        }
        Err(error)
    }

    pub(crate) fn wake_server() {
        let _ = Self::connect();
    }
}

fn pipe_open_mode(first: bool) -> u32 {
    if first {
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE
    } else {
        PIPE_ACCESS_DUPLEX
    }
}

impl WindowsPipeListener {
    /// 先创建可连接的管道实例，再由 Windows 服务报告 Running。
    /// 这样 GUI 看到 Running 时，IPC 端点已经真实存在。
    pub(crate) fn bind(first: bool) -> Result<Self, String> {
        Self::bind_at(
            WINDOWS_PIPE_PATH,
            first,
            &SecurityDescriptor::service_pipe()?,
        )
    }

    fn bind_at(
        path: &str,
        first: bool,
        security_descriptor: &SecurityDescriptor,
    ) -> Result<Self, String> {
        let pipe_name = wide(path);
        let security_attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: security_descriptor.as_ptr(),
            bInheritHandle: 0,
        };
        let handle = unsafe {
            CreateNamedPipeW(
                pipe_name.as_ptr(),
                pipe_open_mode(first),
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                PIPE_BUFFER_SIZE,
                PIPE_BUFFER_SIZE,
                0,
                &security_attributes,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(format!(
                "创建 Windows 后台服务命名管道失败：{}",
                io::Error::last_os_error()
            ));
        }

        Ok(Self { handle })
    }

    pub(crate) fn accept(mut self) -> Result<WindowsPipeStream, String> {
        let connected = unsafe { ConnectNamedPipe(self.handle, ptr::null_mut()) };
        if connected == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_PIPE_CONNECTED as i32) {
                return Err(format!("等待 Windows 后台服务客户端失败：{error}"));
            }
        }
        let handle = std::mem::replace(&mut self.handle, INVALID_HANDLE_VALUE);
        Ok(WindowsPipeStream {
            handle,
            server_end: true,
            timeout_ms: 30_000,
        })
    }
}

impl Read for WindowsPipeStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let requested = buffer.len().min(u32::MAX as usize) as u32;
        match self.transfer(|count, op| unsafe {
            ReadFile(self.handle, buffer.as_mut_ptr(), requested, count, op)
        }) {
            Err(e) if e.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) => Ok(0),
            result => result,
        }
    }
}

impl Write for WindowsPipeStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let requested = buffer.len().min(u32::MAX as usize) as u32;
        self.transfer(|count, op| unsafe {
            WriteFile(self.handle, buffer.as_ptr(), requested, count, op)
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        // 客户端在每次 WriteFile 完成后返回，没有额外的用户态缓冲。
        if !self.server_end {
            return Ok(());
        }
        if unsafe { FlushFileBuffers(self.handle) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

impl Drop for WindowsPipeStream {
    fn drop(&mut self) {
        unsafe {
            if self.server_end {
                DisconnectNamedPipe(self.handle);
            }
            CloseHandle(self.handle);
        }
    }
}

impl Drop for WindowsPipeListener {
    fn drop(&mut self) {
        if self.handle != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl SecurityDescriptor {
    fn service_pipe() -> Result<Self, String> {
        Self::new(&format!(
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x{PIPE_CLIENT_ACCESS:08x};;;IU)"
        ))
    }

    fn new(sddl: &str) -> Result<Self, String> {
        let sddl = wide(sddl);
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let result = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        if result == 0 {
            Err(format!(
                "创建 Windows 命名管道安全描述符失败：{}",
                io::Error::last_os_error()
            ))
        } else {
            Ok(Self(descriptor))
        }
    }

    fn as_ptr(&self) -> *mut c_void {
        self.0
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0 as HLOCAL);
        }
    }
}

fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    value
        .as_ref()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_dacl_grants_interactive_users_only_client_pipe_rights() {
        use windows_sys::Win32::Security::{
            ACCESS_ALLOWED_ACE, GetAce, GetSecurityDescriptorDacl, IsWellKnownSid,
            WinInteractiveSid,
        };
        let descriptor = SecurityDescriptor::service_pipe().unwrap();
        let mut dacl = ptr::null_mut();
        let (mut present, mut defaulted) = (0, 0);
        assert_ne!(
            unsafe {
                GetSecurityDescriptorDacl(
                    descriptor.as_ptr(),
                    &mut present,
                    &mut dacl,
                    &mut defaulted,
                )
            },
            0
        );
        assert_ne!(present, 0);
        assert!(!dacl.is_null());
        let mut masks = Vec::new();
        for index in 0..unsafe { (*dacl).AceCount } {
            let mut ace = ptr::null_mut();
            assert_ne!(unsafe { GetAce(dacl, u32::from(index), &mut ace) }, 0);
            let ace = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
            let sid = ptr::addr_of!(ace.SidStart).cast_mut().cast();
            if unsafe { IsWellKnownSid(sid, WinInteractiveSid) } != 0 {
                masks.push(ace.Mask);
            }
        }
        assert_eq!(
            masks,
            [FILE_GENERIC_READ | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES]
        );
    }

    #[test]
    fn pipe_minimal_client_access_and_exclusive_first_instance_support_rpc() {
        use std::{sync::mpsc, thread};
        use windows_sys::Win32::Storage::FileSystem::FILE_APPEND_DATA;
        assert_eq!(pipe_open_mode(false), PIPE_ACCESS_DUPLEX);
        assert_eq!(
            pipe_open_mode(true) & FILE_FLAG_FIRST_PIPE_INSTANCE,
            FILE_FLAG_FIRST_PIPE_INSTANCE
        );
        assert_eq!(PIPE_CLIENT_ACCESS & FILE_APPEND_DATA, 0);
        assert_eq!(PIPE_CLIENT_ACCESS & FILE_WRITE_DATA, FILE_WRITE_DATA);
        let unique = tempfile::tempdir().unwrap();
        let path = format!(
            r"\\.\pipe\dnsblackhole-test-{}-{}",
            std::process::id(),
            unique.path().file_name().unwrap().to_string_lossy()
        );
        let name = path.clone();
        let (ready, bound) = mpsc::channel();
        let server = thread::spawn(move || {
            // 测试管道仅向创建者授权，受限令牌也能实测与服务相同的客户端读写掩码。
            let descriptor =
                SecurityDescriptor::new(&format!("D:P(A;;0x{PIPE_CLIENT_ACCESS:08x};;;OW)"))
                    .unwrap();
            let listener = WindowsPipeListener::bind_at(&name, true, &descriptor).unwrap();
            assert!(WindowsPipeListener::bind_at(&name, true, &descriptor).is_err());
            ready.send(()).unwrap();
            let mut stream = listener.accept().unwrap();
            let mut data = [0; 4];
            stream.read_exact(&mut data).unwrap();
            assert_eq!(&data, b"ping");
            stream.write_all(b"pong").unwrap();
            stream.flush().unwrap();
        });
        bound.recv().unwrap();
        let mut client = WindowsPipeStream::connect_to(&path, 3000).unwrap();
        client.write_all(b"ping").unwrap();
        client.flush().unwrap();
        let mut data = [0; 4];
        client.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"pong");
        server.join().unwrap();
    }

    #[test]
    fn concurrent_clients_retry_pipe_busy_until_server_binds_next_instance() {
        use std::{
            sync::{Arc, Barrier, mpsc},
            thread,
        };
        const CLIENTS: usize = 8;
        let unique = tempfile::tempdir().unwrap();
        let path = format!(
            r"\\.\pipe\dnsblackhole-concurrent-{}-{}",
            std::process::id(),
            unique.path().file_name().unwrap().to_string_lossy()
        );
        let server_path = path.clone();
        let (ready_tx, ready_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            // 生产环境由 SYSTEM 持有 GA 权限创建后续管道实例；测试中授予当前用户 OW 的 GA 以支持多实例绑定。
            let descriptor = SecurityDescriptor::new("D:P(A;;GA;;;OW)").unwrap();
            let mut listener =
                Some(WindowsPipeListener::bind_at(&server_path, true, &descriptor).unwrap());
            ready_tx.send(()).unwrap();
            let mut workers = Vec::with_capacity(CLIENTS);
            for index in 0..CLIENTS {
                let mut stream = listener.take().unwrap().accept().unwrap();
                // 故意短暂停顿再绑定下一实例，放大多客户端同时抢连时的 ERROR_PIPE_BUSY 窗口。
                if index + 1 < CLIENTS {
                    thread::sleep(Duration::from_millis(5));
                    listener = Some(
                        WindowsPipeListener::bind_at(&server_path, false, &descriptor).unwrap(),
                    );
                }
                workers.push(thread::spawn(move || {
                    let mut buf = [0u8; 4];
                    stream.read_exact(&mut buf).unwrap();
                    assert_eq!(&buf, b"ping");
                    stream.write_all(b"pong").unwrap();
                    stream.flush().unwrap();
                }));
            }
            for worker in workers {
                worker.join().unwrap();
            }
        });
        ready_rx.recv().unwrap();
        let barrier = Arc::new(Barrier::new(CLIENTS));
        let clients: Vec<_> = (0..CLIENTS)
            .map(|_| {
                let path = path.clone();
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    let mut client = WindowsPipeStream::connect_to(&path, 5000).unwrap();
                    client.write_all(b"ping").unwrap();
                    client.flush().unwrap();
                    let mut reply = [0u8; 4];
                    client.read_exact(&mut reply).unwrap();
                    assert_eq!(&reply, b"pong");
                })
            })
            .collect();
        for client in clients {
            client.join().unwrap();
        }
        server.join().unwrap();
    }
}

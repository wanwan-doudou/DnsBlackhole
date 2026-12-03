use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

const MAX_CONNECTIONS: usize = 64;

pub(super) struct ConnectionSlot(Arc<AtomicUsize>);

impl ConnectionSlot {
    pub(super) fn acquire(active: &Arc<AtomicUsize>) -> Option<Self> {
        active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_CONNECTIONS).then_some(n + 1)
            })
            .ok()
            .map(|_| Self(Arc::clone(active)))
    }
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn check_base_directory(is_dir: bool, uid: u32, mode: u32, owner: u32) -> Result<(), String> {
    // 基础运行目录属于操作系统而非本服务：macOS 的 /var/run 固定为 root:daemon 0775，
    // 不能按“仅所有者可写”要求，否则 daemon 永远建不了 socket。这里校验它是目录、
    // 属于服务账户且不可全局写入（拒绝 o+w），真正的严格防护落在下面服务专属子目录的检查上。
    if !is_dir || uid != owner || mode & 0o002 != 0 {
        return Err("IPC 运行目录必须存在、由服务账户拥有且不可全局写入".into());
    }
    Ok(())
}

fn check_directory(is_dir: bool, uid: u32, mode: u32, owner: u32) -> Result<(), String> {
    if !is_dir || uid != owner || mode & 0o022 != 0 {
        return Err("IPC 目录必须由服务账户拥有，且只有所有者可写".into());
    }
    Ok(())
}

fn check_socket(is_socket: bool, uid: u32, owner: u32) -> Result<(), String> {
    if !is_socket || uid != owner {
        return Err("拒绝替换非服务账户所有的 Unix socket 或其他文件".into());
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn prepare_socket(path: &std::path::Path, owner: u32) -> Result<(), String> {
    use std::{
        fs, io,
        os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt},
    };
    let dir = path.parent().ok_or("IPC 路径缺少父目录")?;
    let base = dir.parent().ok_or("IPC 路径缺少运行目录")?;
    let verify_base = |p| {
        let meta = fs::symlink_metadata(p).map_err(|e| format!("读取 IPC 运行目录失败：{e}"))?;
        check_base_directory(meta.is_dir(), meta.uid(), meta.mode(), owner)
    };
    let verify_dir = |p| {
        let meta = fs::symlink_metadata(p).map_err(|e| format!("读取 IPC 目录失败：{e}"))?;
        check_directory(meta.is_dir(), meta.uid(), meta.mode(), owner)
    };
    verify_base(base)?;
    match fs::DirBuilder::new().mode(0o755).create(dir) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
            return Err(format!("创建 IPC 目录失败：{e}"));
        }
        _ => {}
    }
    verify_dir(dir)?;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            check_socket(meta.file_type().is_socket(), meta.uid(), owner)?;
            fs::remove_file(path).map_err(|e| format!("清理旧 IPC socket 失败：{e}"))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("检查旧 IPC socket 失败：{e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_slots_limit_active_connections_and_reuse_capacity() {
        let active = Arc::new(AtomicUsize::new(0));
        let mut slots: Vec<_> = (0..64)
            .map(|_| ConnectionSlot::acquire(&active).unwrap())
            .collect();
        assert!(ConnectionSlot::acquire(&active).is_none());
        slots.pop();
        assert!(ConnectionSlot::acquire(&active).is_some());
        drop(slots);
        assert_eq!(active.load(Ordering::Acquire), 0);
    }

    #[test]
    fn socket_nodes_require_expected_type_owner_and_directory_mode() {
        // macOS 的 /var/run 是 root:daemon 0775，基础目录允许组可写但仍拒绝全局可写
        assert!(check_base_directory(true, 0, 0o755, 0).is_ok());
        assert!(check_base_directory(true, 0, 0o775, 0).is_ok());
        for (dir, uid, mode) in [
            (false, 0, 0o775),
            (true, 501, 0o755),
            (true, 0, 0o777),
            (true, 0, 0o757),
        ] {
            assert!(check_base_directory(dir, uid, mode, 0).is_err());
        }
        assert!(check_directory(true, 0, 0o755, 0).is_ok());
        for (dir, uid, mode) in [
            (false, 0, 0o755),
            (true, 501, 0o700),
            (true, 0, 0o775),
            (true, 0, 0o757),
        ] {
            assert!(check_directory(dir, uid, mode, 0).is_err());
        }
        assert!(check_socket(true, 0, 0).is_ok());
        assert!(check_socket(false, 0, 0).is_err());
        assert!(check_socket(true, 501, 0).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn socket_setup_accepts_group_writable_system_runtime_directory() {
        use std::fs;
        use std::os::unix::fs::MetadataExt;
        let temp = tempfile::tempdir().unwrap();
        let owner = fs::metadata(temp.path()).unwrap().uid();
        // macOS 的 /var/run 是 root:daemon 0775，基础目录不能按“只有所有者可写”拒绝
        let base = temp.path().join("run");
        fs::create_dir(&base).unwrap();
        fs::set_permissions(&base, std::os::unix::fs::PermissionsExt::from_mode(0o775)).unwrap();
        prepare_socket(&base.join("dnsblackhole").join("service.sock"), owner).unwrap();
        assert!(base.join("dnsblackhole").is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn socket_setup_preserves_symlinks_and_only_removes_owned_sockets() {
        use std::{
            fs,
            os::unix::{
                fs::{MetadataExt, symlink},
                net::UnixListener,
            },
        };
        let temp = tempfile::tempdir().unwrap();
        let owner = fs::metadata(temp.path()).unwrap().uid();
        let dir = temp.path().join("service");
        let path = dir.join("rpc");
        prepare_socket(&path, owner).unwrap();
        drop(UnixListener::bind(&path).unwrap());
        prepare_socket(&path, owner).unwrap();
        let target = temp.path().join("keep");
        fs::write(&target, "keep").unwrap();
        symlink(&target, &path).unwrap();
        assert!(prepare_socket(&path, owner).is_err());
        assert!(fs::symlink_metadata(&path).unwrap().is_symlink());
        let alias = temp.path().join("alias");
        symlink(&dir, &alias).unwrap();
        assert!(prepare_socket(&alias.join("rpc"), owner).is_err());
        assert_eq!(fs::read_to_string(target).unwrap(), "keep");
    }
}

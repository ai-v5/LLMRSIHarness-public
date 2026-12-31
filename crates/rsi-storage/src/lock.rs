use rsi_core::RsiError;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Global recovery excludes task kernels. Independent tasks can run together.
/// Catalog commands serialize with the global kernel but never perform recovery.
pub struct DataDirLock {
    _file: File,
    lock_path: PathBuf,
    cleanup_on_drop: bool,
    // Keep this handle alive until the instance lock is released.
    _recovery_gate: Option<File>,
    task_id: Option<String>,
}

impl DataDirLock {
    pub fn acquire(data_dir: &Path) -> Result<Self, RsiError> {
        let mut lock = Self::acquire_catalog(data_dir)?;
        lock._recovery_gate = Some(Self::recovery_gate(data_dir, true)?);
        Ok(lock)
    }

    fn recovery_gate(data_dir: &Path, global: bool) -> Result<File, RsiError> {
        let gate = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(data_dir.join(".recovery.lock"))
            .map_err(|e| RsiError::LockUnavailable(format!("open recovery gate: {e}")))?;
        let result = if global {
            gate.try_lock()
        } else {
            gate.try_lock_shared()
        };
        result.map_err(|e| {
            RsiError::LockUnavailable(format!(
                "global recovery and task runtimes cannot overlap: {e}"
            ))
        })?;
        Ok(gate)
    }

    pub fn acquire_catalog(data_dir: &Path) -> Result<Self, RsiError> {
        std::fs::create_dir_all(data_dir)
            .map_err(|e| RsiError::LockUnavailable(format!("create data_dir: {e}")))?;
        Self::acquire_at(
            &data_dir.join(".runtime.lock"),
            &data_dir.display().to_string(),
        )
    }

    pub fn acquire_for_task(data_dir: &Path, task_id: &str) -> Result<Self, RsiError> {
        let locks_dir = data_dir.join("locks");
        std::fs::create_dir_all(&locks_dir)
            .map_err(|e| RsiError::LockUnavailable(format!("create locks dir: {e}")))?;
        let safe: String = task_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let gate = Self::recovery_gate(data_dir, false)?;
        let mut lock = Self::acquire_at(
            &locks_dir.join(format!("{safe}.lock")),
            &format!("{} (task {})", data_dir.display(), task_id),
        )?;
        lock._recovery_gate = Some(gate);
        lock.task_id = Some(task_id.to_owned());
        Ok(lock)
    }

    /// Only a global lock authorizes unscoped recovery.
    pub fn recovery_scope(&self) -> Result<Option<&str>, RsiError> {
        if self._recovery_gate.is_none() {
            return Err(RsiError::PermissionDenied(
                "catalog handles cannot recover running jobs".into(),
            ));
        }
        Ok(self.task_id.as_deref())
    }

    fn acquire_at(lock_path: &Path, label: &str) -> Result<Self, RsiError> {
        let lock_path = lock_path.to_path_buf();

        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let mut file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&lock_path)
                .map_err(|e| {
                    RsiError::LockUnavailable(format!(
                        "runtime data_dir '{label}' is already locked by another instance: {e}",
                    ))
                })?;
            let _ = file.set_len(0);
            let _ = writeln!(file, "pid={}", std::process::id());
            Ok(Self {
                _file: file,
                lock_path,
                cleanup_on_drop: false,
                _recovery_gate: None,
                task_id: None,
            })
        }

        #[cfg(not(windows))]
        {
            let mut file = match OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .open(&lock_path)
            {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if is_stale_unix_lock(&lock_path) {
                        let _ = std::fs::remove_file(&lock_path);
                        OpenOptions::new()
                            .create_new(true)
                            .read(true)
                            .write(true)
                            .open(&lock_path)
                            .map_err(|err| {
                                RsiError::LockUnavailable(format!(
                                    "runtime data_dir '{label}' is already locked: {err}",
                                ))
                            })?
                    } else {
                        return Err(RsiError::LockUnavailable(format!(
                            "runtime data_dir '{label}' is already locked: {e}",
                        )));
                    }
                }
                Err(e) => {
                    return Err(RsiError::LockUnavailable(format!(
                        "runtime data_dir '{label}' is already locked: {e}",
                    )));
                }
            };
            let _ = writeln!(file, "pid={}", std::process::id());
            Ok(Self {
                _file: file,
                lock_path,
                cleanup_on_drop: true,
                _recovery_gate: None,
                task_id: None,
            })
        }
    }

    pub fn path(&self) -> &Path {
        &self.lock_path
    }
}

#[cfg(not(windows))]
fn is_stale_unix_lock(lock_path: &Path) -> bool {
    let Ok(contents) = std::fs::read_to_string(lock_path) else {
        return false;
    };
    let Some(pid) = contents
        .lines()
        .find_map(|line| line.strip_prefix("pid="))
        .and_then(|s| s.trim().parse::<u32>().ok())
    else {
        return false;
    };
    if pid == 0 {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        !Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        matches!(
            std::process::Command::new("kill")
                .args(["-0", &pid.to_string()])
                .status(),
            Ok(status) if !status.success()
        )
    }
}

impl Drop for DataDirLock {
    fn drop(&mut self) {
        if self.cleanup_on_drop {
            let _ = std::fs::remove_file(&self.lock_path);
        }
    }
}

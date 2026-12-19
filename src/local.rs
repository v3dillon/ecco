//! Small local-runtime primitives: private atomic files, file locking, SQLite
//! setup, bounded reads, and a bounded child process. No shell interpretation
//! of agent input.

use rusqlite::Connection;
use std::os::{
    fd::AsRawFd,
    unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

const SQLITE_LOCK_RETRY_DELAY: Duration = Duration::from_millis(10);

static CANCELLED: AtomicBool = AtomicBool::new(false);

pub fn cancelled() -> bool {
    CANCELLED.load(Ordering::Relaxed)
}

extern "C" fn cancel(_: libc::c_int) {
    CANCELLED.store(true, Ordering::Relaxed);
}

/// Install SIGINT/SIGTERM handlers without SA_RESTART so blocking I/O can
/// observe shutdown promptly.
pub fn install_signals() {
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = cancel as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut action.sa_mask);
        action.sa_flags = 0;
        libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut());
        libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut());
    }
}

pub fn ensure_private_dir(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|e| e.to_string())?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    Ok(())
}

pub fn write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path.parent().ok_or("file needs a parent directory")?;
    ensure_private_dir(parent)?;
    let temporary = parent.join(format!(
        ".ecco-{}-{}.tmp",
        std::process::id(),
        rand::random::<u64>()
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|e| e.to_string())?;
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|e| e.to_string())?;
        fs::rename(&temporary, path).map_err(|e| e.to_string())?;
        File::open(parent)
            .and_then(|f| f.sync_all())
            .map_err(|e| e.to_string())
    })();
    let _ = fs::remove_file(&temporary);
    result
}

pub fn read_optional(path: &Path, maximum: usize) -> Result<Option<String>, String> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    if !file.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("expected a regular file".into());
    }
    let bytes = read_bounded(&mut file, maximum, &path.display().to_string())?;
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| "file is not UTF-8".into())
}

pub fn read(path: &Path, maximum: usize) -> Result<String, String> {
    read_optional(path, maximum)?.ok_or_else(|| format!("{}: not found", path.display()))
}

pub fn read_bounded(reader: &mut dyn Read, maximum: usize, label: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    reader
        .take(maximum as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > maximum {
        return Err(format!("{label} exceeds {maximum} bytes"));
    }
    Ok(bytes)
}

pub fn with_file_lock<T>(
    lock_path: &Path,
    f: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    if let Some(parent) = lock_path.parent() {
        ensure_private_dir(parent)?;
    }
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(lock_path)
        .map_err(|e| e.to_string())?;
    loop {
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } == 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != ErrorKind::Interrupted {
            return Err(format!("could not lock {}: {err}", lock_path.display()));
        }
    }
    let result = f();
    unsafe {
        libc::flock(lock.as_raw_fd(), libc::LOCK_UN);
    }
    result
}

pub fn open_sqlite(path: &Path, private: bool, timeout: Duration) -> Result<Connection, String> {
    if let Some(parent) = path.parent() {
        if private {
            ensure_private_dir(parent)?;
        } else {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    if private {
        let _ = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(path);
    }
    let deadline = Instant::now() + timeout;
    loop {
        let result = (|| {
            let db = Connection::open(path).map_err(|e| e.to_string())?;
            if private {
                fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                    .map_err(|e| e.to_string())?;
            }
            db.busy_timeout(timeout).map_err(|e| e.to_string())?;
            db.pragma_update(None, "journal_mode", "WAL")
                .map_err(|e| e.to_string())?;
            db.pragma_update(None, "synchronous", "NORMAL")
                .map_err(|e| e.to_string())?;
            db.pragma_update(None, "foreign_keys", "ON")
                .map_err(|e| e.to_string())?;
            Ok::<_, String>(db)
        })();
        match result {
            Ok(db) => return Ok(db),
            Err(error) if error.contains("database is locked") && Instant::now() < deadline => {
                std::thread::sleep(SQLITE_LOCK_RETRY_DELAY);
            }
            Err(error) => return Err(error),
        }
    }
}

pub fn executable(value: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(value)
        .canonicalize()
        .map_err(|e| e.to_string())?;
    let info = fs::metadata(&path).map_err(|e| e.to_string())?;
    let uid = unsafe { libc::geteuid() };
    if !info.is_file()
        || info.mode() & 0o111 == 0
        || info.mode() & 0o022 != 0
        || (info.uid() != 0 && info.uid() != uid)
    {
        return Err(format!("unsafe executable: {}", path.display()));
    }
    Ok(path)
}

pub fn environment(keys: &[String]) -> BTreeMap<String, String> {
    keys.iter()
        .filter_map(|key| std::env::var(key).ok().map(|v| (key.clone(), v)))
        .collect()
}

pub enum ProcessError {
    Cancelled,
    Failed(String),
}

fn drain_bounded<R: Read + Send + 'static>(
    mut stream: R,
    maximum: usize,
    exceeded: Arc<AtomicBool>,
) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut block = [0; 4096];
        while let Ok(n) = stream.read(&mut block) {
            if n == 0 {
                break;
            }
            if out.len() + n > maximum {
                exceeded.store(true, Ordering::SeqCst);
                break;
            }
            out.extend_from_slice(&block[..n]);
        }
        out
    })
}

/// The child gets its own session so its whole process group can be killed.
pub fn process(
    argv: &[String],
    input: Option<&str>,
    cwd: &Path,
    env: &BTreeMap<String, String>,
    timeout: Duration,
    maximum: usize,
) -> Result<String, ProcessError> {
    let mut command = Command::new(
        argv.first()
            .ok_or_else(|| ProcessError::Failed("empty command".into()))?,
    );
    command
        .args(&argv[1..])
        .current_dir(cwd)
        .env_clear()
        .envs(env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command
        .spawn()
        .map_err(|e| ProcessError::Failed(e.to_string()))?;
    let pid = child.id() as libc::pid_t;
    let input = input.unwrap_or("").as_bytes().to_vec();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let exceeded = Arc::new(AtomicBool::new(false));
    let stdout = drain_bounded(child.stdout.take().unwrap(), maximum, Arc::clone(&exceeded));
    let stderr = drain_bounded(child.stderr.take().unwrap(), maximum, Arc::clone(&exceeded));
    let start = Instant::now();
    let outcome = loop {
        if cancelled() {
            break Err(ProcessError::Cancelled);
        }
        if exceeded.load(Ordering::SeqCst) {
            break Err(ProcessError::Failed("handler output exceeded limit".into()));
        }
        if start.elapsed() >= timeout {
            break Err(ProcessError::Failed("handler command timed out".into()));
        }
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => break Err(ProcessError::Failed(e.to_string())),
        }
    };
    // Close inherited pipes as well as the direct child; no detached handler work.
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }
    let _ = child.wait();
    let _ = writer.join();
    let out = stdout
        .join()
        .map_err(|_| ProcessError::Failed("stdout reader failed".into()))?;
    let err = stderr
        .join()
        .map_err(|_| ProcessError::Failed("stderr reader failed".into()))?;
    let status = outcome?;
    if !status.success() {
        return Err(ProcessError::Failed(format!(
            "handler exited {status}: {}",
            String::from_utf8_lossy(&err)
        )));
    }
    if exceeded.load(Ordering::SeqCst) {
        return Err(ProcessError::Failed("handler output exceeded limit".into()));
    }
    String::from_utf8(out).map_err(|_| ProcessError::Failed("handler output is not UTF-8".into()))
}

#[cfg(test)]
pub(crate) struct TempDir(pub PathBuf);

#[cfg(test)]
impl TempDir {
    pub fn new(tag: &str) -> Self {
        Self(std::env::temp_dir().join(format!(
            "ecco-{tag}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        )))
    }
}

#[cfg(test)]
impl std::ops::Deref for TempDir {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(test)]
impl AsRef<Path> for TempDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

#[cfg(test)]
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_bounds_output_time_and_inherited_pipes() {
        let env = BTreeMap::new();
        let run = |script: &str, timeout, maximum| {
            process(
                &["/bin/sh".into(), "-c".into(), script.into()],
                None,
                Path::new("/tmp"),
                &env,
                timeout,
                maximum,
            )
            .map_err(|e| match e {
                ProcessError::Cancelled => "cancelled".into(),
                ProcessError::Failed(m) => m,
            })
        };
        assert_eq!(run("printf ok", Duration::from_secs(1), 32).unwrap(), "ok");
        assert!(run("printf 123456789", Duration::from_secs(1), 4).is_err());
        assert!(run("exit 3", Duration::from_secs(1), 32).is_err());
        let start = Instant::now();
        assert!(run("sleep 5", Duration::from_millis(100), 32)
            .unwrap_err()
            .contains("timed out"));
        assert!(start.elapsed() < Duration::from_secs(2));
        let start = Instant::now();
        assert_eq!(
            run("sleep 5 & printf ok", Duration::from_secs(1), 32).unwrap(),
            "ok"
        );
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn files_are_private_bounded_and_reject_symlinks() {
        let root = TempDir::new("local");
        let path = root.join("data");
        write(&path, b"test").unwrap();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&*root).unwrap().mode() & 0o777, 0o700);
        assert_eq!(read(&path, 4).unwrap(), "test");
        assert!(read(&path, 3).is_err());
        std::os::unix::fs::symlink(&path, root.join("link")).unwrap();
        assert!(read(&root.join("link"), 4).is_err());
    }
}

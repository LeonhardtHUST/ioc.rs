use serde::Deserialize;
use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use thiserror::Error;
pub const LOCK_WAIT_CAP: Duration = Duration::from_secs(90);
pub const LOCK_DIR: &str = ".iocmcp";
pub const LOCK_NAME: &str = "cubemx.lock";
#[derive(Debug, Error)]
pub enum LockError {
    #[error("project lock occupied: {path}")]
    Busy { path: PathBuf },
    #[error("lock IO at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}
fn err(path: &Path, source: io::Error) -> LockError {
    LockError::Io {
        path: path.into(),
        source,
    }
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "ordinary absolute local directory without links required",
    )
}
pub(crate) fn no_link(m: &Metadata) -> io::Result<()> {
    if m.file_type().is_symlink() {
        return Err(invalid());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if m.file_attributes() & 0x400 != 0 {
            return Err(invalid());
        }
    }
    Ok(())
}
pub(crate) fn chain(root: &Path) -> io::Result<()> {
    if !root.is_absolute() || root.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(invalid());
    }
    #[cfg(windows)]
    if !matches!(root.components().next(),Some(Component::Prefix(p))if matches!(p.kind(),std::path::Prefix::Disk(_)))
    {
        return Err(invalid());
    }
    let mut p = PathBuf::new();
    for c in root.components() {
        p.push(c.as_os_str());
        if matches!(c, Component::Prefix(_)) {
            continue;
        }
        let m = fs::symlink_metadata(&p)?;
        no_link(&m)?;
        if !m.is_dir() {
            return Err(invalid());
        }
    }
    Ok(())
}
fn leaf_check(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) => {
            no_link(&m)?;
            if !m.is_file() {
                return Err(invalid());
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}
#[derive(Debug, PartialEq, Eq)]
pub enum ReleaseOutcome {
    Removed,
    Missing,
    NotOwned,
}
#[derive(Debug)]
pub struct LockGuard {
    root: PathBuf,
    path: PathBuf,
    token: Option<String>,
}
impl LockGuard {
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn release(mut self) -> Result<ReleaseOutcome, LockError> {
        self.release_inner()
    }
    fn release_inner(&mut self) -> Result<ReleaseOutcome, LockError> {
        let Some(token) = self.token.take() else {
            return Ok(ReleaseOutcome::NotOwned);
        };
        match self.owns_leaf(&token)? {
            None => return Ok(ReleaseOutcome::Missing),
            Some(false) => return Ok(ReleaseOutcome::NotOwned),
            Some(true) => {}
        }
        chain(&self.root.join(LOCK_DIR))
            .and_then(|_| leaf_check(&self.path))
            .map_err(|e| err(&self.path, e))?;
        // Matching read -> unlink assumes cooperating peers do not replace the name.
        fs::remove_file(&self.path).map_err(|e| err(&self.path, e))?;
        Ok(ReleaseOutcome::Removed)
    }

    pub(crate) fn check_owner_for(&self, project: &Path) -> Result<(), LockError> {
        if project == self.root && let Some(token) = &self.token {
            if self.owns_leaf(token)? == Some(true) {
                return Ok(());
            }
        }
        Err(err(&self.path, io::Error::new(io::ErrorKind::PermissionDenied, "project lock ownership not verified")))
    }

    fn owns_leaf(&self, token: &str) -> Result<Option<bool>, LockError> {
        chain(&self.root)
            .and_then(|_| chain(&self.root.join(LOCK_DIR)))
            .map_err(|e| err(&self.path, e))?;
        match fs::symlink_metadata(&self.path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(err(&self.path, e)),
            Ok(m) => {
                no_link(&m).map_err(|e| err(&self.path, e))?;
                if !m.is_file() {
                    return Ok(Some(false));
                }
            }
        }
        let f = File::open(&self.path).map_err(|e| err(&self.path, e))?;
        let m = f.metadata().map_err(|e| err(&self.path, e))?;
        no_link(&m).map_err(|e| err(&self.path, e))?;
        if !m.is_file() {
            return Ok(Some(false));
        }
        let mut bytes = Vec::new();
        f.take(4097)
            .read_to_end(&mut bytes)
            .map_err(|e| err(&self.path, e))?;
        if bytes.len() > 4096 {
            return Ok(Some(false));
        }
        // Struct deserialization rejects duplicate token fields; ignored diagnostics
        // cannot establish ownership. The token is not an authentication credential.
        #[derive(Deserialize)]
        struct Owner {
            token: String,
        }
        Ok(Some(matches!(serde_json::from_slice::<Owner>(&bytes),Ok(o)if o.token==token)))
    }
}
impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = self.release_inner();
    }
}
/// Caller already performed S1/S2. `request_deadline` is the final request
/// budget, not an additional wait allowance. Zero wait attempts exactly once.
pub fn acquire_lock(
    root: &Path,
    wait: Duration,
    request_deadline: Instant,
) -> Result<LockGuard, LockError> {
    let path = root.join(LOCK_DIR).join(LOCK_NAME);
    let start = Instant::now();
    let deadline = start
        .checked_add(wait.min(LOCK_WAIT_CAP))
        .unwrap_or(request_deadline)
        .min(request_deadline);
    chain(root).map_err(|e| err(&path, e))?;
    let token = token().map_err(|e| err(&path, e))?;
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| err(&path, io::Error::other(e)))?
        .as_secs();
    let mut data=serde_json::to_vec(&serde_json::json!({"acquired_at":utc(seconds),"host":std::env::var("COMPUTERNAME").or_else(|_|std::env::var("HOSTNAME")).unwrap_or_else(|_|"<unknown>".into()),"pid":std::process::id(),"tool":"ioc.txn.lock","token":token})).map_err(|e|err(&path,io::Error::other(e)))?;
    data.push(b'\n');
    if data.len() > 4096 {
        return Err(err(&path, invalid()));
    }
    if Instant::now() >= request_deadline {
        return Err(LockError::Busy { path });
    }
    let dir = root.join(LOCK_DIR);
    match fs::create_dir(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(err(&path, e)),
    };
    let mut file = attempt_loop(
        &path,
        deadline,
        request_deadline,
        Instant::now,
        std::thread::sleep,
        || {
            chain(root)
                .and_then(|_| chain(&dir))
                .and_then(|_| leaf_check(&path))
        },
        || OpenOptions::new().write(true).create_new(true).open(&path),
    )?;
    write_payload(&mut file, &data).map_err(|e| err(&path, e))?;
    Ok(LockGuard {
        root: root.into(),
        path,
        token: Some(token),
    })
}
fn attempt_loop<T>(
    path: &Path,
    deadline: Instant,
    request_deadline: Instant,
    mut now: impl FnMut() -> Instant,
    mut sleep: impl FnMut(Duration),
    mut check: impl FnMut() -> io::Result<()>,
    mut create: impl FnMut() -> io::Result<T>,
) -> Result<T, LockError> {
    let mut first = true;
    loop {
        if !first && now() >= deadline {
            return Err(LockError::Busy { path: path.into() });
        }
        let initial_attempt = first;
        first = false;
        check().map_err(|e| err(path, e))?;
        if now()
            >= if initial_attempt {
                request_deadline
            } else {
                deadline
            }
        {
            return Err(LockError::Busy { path: path.into() });
        }
        match create() {
            Ok(value) => return Ok(value),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(err(&path, e)),
        }
        let current = now();
        if current >= deadline {
            return Err(LockError::Busy { path: path.into() });
        }
        sleep(Duration::from_millis(500).min(deadline - current));
    }
}
fn write_payload(w: &mut impl Write, data: &[u8]) -> io::Result<()> {
    w.write_all(data)
}
#[cfg(all(windows, target_arch = "x86_64"))]
fn token() -> io::Result<String> {
    use std::ffi::c_void;
    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptGenRandom(h: *mut c_void, b: *mut u8, n: u32, flags: u32) -> i32;
    }
    let mut bytes = [0u8; 16];
    // SAFETY: initialized writable 16-byte buffer, NULL algorithm required by 0x2.
    let status = unsafe { BCryptGenRandom(std::ptr::null_mut(), bytes.as_mut_ptr(), 16, 2) };
    if status != 0 {
        return Err(io::Error::other(format!(
            "BCrypt NTSTATUS={:08x}",
            status as u32
        )));
    }
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
#[cfg(not(all(windows, target_arch = "x86_64")))]
fn token() -> io::Result<String> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "OS random backend not verified for this target",
    ))
}
fn utc(seconds: u64) -> String {
    let days = (seconds / 86400) as i64;
    let z = days + 719468;
    let era = z / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    y += i64::from(m <= 2);
    let s = seconds % 86400;
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}+00:00",
        s / 3600,
        s % 3600 / 60,
        s % 60
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retry_stage_deadline() {
        use std::cell::Cell;
        let start = Instant::now();
        let clock = Cell::new(start);
        let checks = Cell::new(0);
        let creates = Cell::new(0);
        let result = attempt_loop(
            Path::new("synthetic"),
            start + Duration::from_secs(2),
            start + Duration::from_secs(10),
            || clock.get(),
            |d| clock.set(clock.get() + d),
            || {
                checks.set(checks.get() + 1);
                if checks.get() == 2 {
                    clock.set(start + Duration::from_secs(2));
                }
                Ok(())
            },
            || {
                creates.set(creates.get() + 1);
                if creates.get() == 1 {
                    Err(io::ErrorKind::AlreadyExists.into())
                } else {
                    Ok(())
                }
            },
        );
        assert!(
            matches!(result, Err(LockError::Busy { .. })),
            "retry crossed min deadline during check"
        );
        assert_eq!(creates.get(), 1);
    }
    #[test]
    fn first_probe_deadline_rules() {
        use std::cell::Cell;
        for wait in [Duration::ZERO, Duration::from_millis(1)] {
            let start = Instant::now();
            let clock = Cell::new(start);
            assert!(
                attempt_loop(
                    Path::new("synthetic"),
                    start + wait,
                    start + Duration::from_secs(1),
                    || clock.get(),
                    |_| panic!("no sleep"),
                    || {
                        clock.set(start + Duration::from_millis(2));
                        Ok(())
                    },
                    || Ok(())
                )
                .is_ok()
            );
        }
        let start = Instant::now();
        let clock = Cell::new(start);
        assert!(matches!(
            attempt_loop(
                Path::new("synthetic"),
                start,
                start + Duration::from_secs(1),
                || clock.get(),
                |_| panic!("no sleep"),
                || {
                    clock.set(start + Duration::from_secs(1));
                    Ok(())
                },
                || -> io::Result<()> { panic!("request expired before create") }
            ),
            Err(LockError::Busy { .. })
        ));
    }
    #[test]
    fn utc_boundaries() {
        assert_eq!(utc(0), "1970-01-01T00:00:00+00:00");
        assert_eq!(utc(951782400), "2000-02-29T00:00:00+00:00");
    }
    #[test]
    fn write_failure_propagates() {
        struct Bad;
        impl Write for Bad {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::other("injected"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        assert!(write_payload(&mut Bad, b"payload").is_err());
    }
}

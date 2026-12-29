//! Opt-in one-shot local checkpoint retirement, Unix only.
//!
//! The trusted supervisor provisions a private 0700 directory outside the
//! service restore domain holding a preexisting regular, single-link, 0600
//! [`FILE`] with exactly the two `input::read_checkpoint` lines and EOF. The
//! CLI never creates, truncates, unlinks, rewrites or resets it. It holds an
//! exclusive nonblocking lock on the open file through completion, requires
//! both on-demand answers of the checkpoint protocol to equal the freshly
//! reread file, and only then appends [`DIRTY`] and syncs. Any trailing byte,
//! including a partial suffix left by a failed append, refuses every later
//! run. Neither stdin nor the file proves writer drain or latest authority;
//! see `docs/design/store.md`.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, Cursor, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use drbd_csi::wonton::Transport;
use drbd_csi::wonton::bootstrap::{Checkpoint, Refused, verify_checkpoint};

use super::input;

/// Checkpoint file name inside the provisioned directory.
pub const FILE: &str = "wonton.checkpoint";
/// Fixed line appended on retirement.
pub const DIRTY: &[u8] = b"dirty\n";
/// Largest acceptable file: both line caps.
const MAX_FILE: u64 = (input::MAX_CHECKPOINT_LINE + input::MAX_MANIFEST_LINE) as u64;

/// The locked checkpoint file and the identity it was opened with.
struct Locked {
    file: File,
    path: PathBuf,
    dev: u64,
    ino: u64,
    uid: u32,
}

fn check_dir(dir: &Path) -> Result<u32, Refused> {
    let meta = fs::symlink_metadata(dir).map_err(|_| Refused)?;
    if !meta.file_type().is_dir() || meta.mode() & 0o7777 != 0o700 {
        return Err(Refused);
    }
    Ok(meta.uid())
}

fn check_file(meta: &fs::Metadata, uid: u32) -> Result<(), Refused> {
    let ft = meta.file_type();
    if !ft.is_file()
        || ft.is_symlink()
        || ft.is_fifo()
        || meta.mode() & 0o7777 != 0o600
        || meta.nlink() != 1
        || meta.uid() != uid
    {
        return Err(Refused);
    }
    Ok(())
}

impl Locked {
    /// Opens the preexisting file read+append, never creating it, and takes
    /// the exclusive lock without waiting.
    fn open(dir: &Path) -> Result<Self, Refused> {
        let uid = check_dir(dir)?;
        let path = dir.join(FILE);
        // Refuse symlinks and special files before opening.
        let initial = fs::symlink_metadata(&path).map_err(|_| Refused)?;
        check_file(&initial, uid)?;
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .open(&path)
            .map_err(|_| Refused)?;
        let meta = file.metadata().map_err(|_| Refused)?;
        check_file(&meta, uid)?;
        file.try_lock().map_err(|_| Refused)?;
        let locked = Locked {
            file,
            path,
            dev: initial.dev(),
            ino: initial.ino(),
            uid,
        };
        locked.check_identity()?;
        Ok(locked)
    }

    /// The path still names the locked file, with unchanged mode and links.
    fn check_identity(&self) -> Result<(), Refused> {
        let dir = self.path.parent().ok_or(Refused)?;
        if check_dir(dir)? != self.uid {
            return Err(Refused);
        }
        let fd = self.file.metadata().map_err(|_| Refused)?;
        let at = fs::symlink_metadata(&self.path).map_err(|_| Refused)?;
        check_file(&fd, self.uid)?;
        check_file(&at, self.uid)?;
        if (fd.dev(), fd.ino()) != (self.dev, self.ino)
            || (at.dev(), at.ino()) != (self.dev, self.ino)
        {
            return Err(Refused);
        }
        Ok(())
    }

    /// Fresh full reread: exactly one checkpoint, then EOF.
    fn read(&mut self) -> Result<Checkpoint, Refused> {
        self.check_identity()?;
        self.file.seek(SeekFrom::Start(0)).map_err(|_| Refused)?;
        let mut bytes = Vec::new();
        (&self.file)
            .take(MAX_FILE + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Refused)?;
        if bytes.len() as u64 > MAX_FILE {
            return Err(Refused);
        }
        let mut cursor = Cursor::new(bytes);
        let checkpoint = input::read_checkpoint(&mut cursor)?;
        if !cursor.fill_buf().map_err(|_| Refused)?.is_empty() {
            return Err(Refused);
        }
        Ok(checkpoint)
    }

    /// Appends the fixed dirty line and syncs. Never truncates or rewrites.
    fn retire(&mut self) -> Result<(), Refused> {
        self.check_identity()?;
        self.file.write_all(DIRTY).map_err(|_| Refused)?;
        self.file.flush().map_err(|_| Refused)?;
        self.file.sync_all().map_err(|_| Refused)?;
        self.check_identity()
    }
}

fn same(a: &Checkpoint, b: &Checkpoint) -> bool {
    a.id == b.id && a.hold == b.hold && a.manifest == b.manifest
}

/// Runs the checkpoint protocol of `run_checkpoint` against `dir/FILE`,
/// requiring each answer, including id and hold, to equal the locked file
/// reread fresh at that moment, then retires the file. The lock is held
/// until return. The caller prints `retired` only on `Ok`.
pub fn run_retire(
    selection: &str,
    transport: &impl Transport,
    dir: &Path,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<(), Refused> {
    let mut locked = Locked::open(dir)?;
    let pinned = locked.read()?;
    let manifest = input::read_manifest(input)?;
    verify_checkpoint(selection, transport, &manifest, || {
        output
            .write_all(b"checkpoint\n")
            .and_then(|()| output.flush())
            .map_err(|_| Refused)?;
        let answer = input::read_checkpoint(input)?;
        let fresh = locked.read()?;
        if same(&answer, &fresh) && same(&fresh, &pinned) {
            Ok(answer)
        } else {
            Err(Refused)
        }
    })?;
    if !same(&locked.read()?, &pinned) {
        return Err(Refused);
    }
    locked.retire()
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::fs::Permissions;
    use std::io::Cursor;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU32, Ordering};

    use drbd_csi::wonton::bootstrap::BACKEND_SELECTION;
    use drbd_csi::wonton::{Reply, Request, TransportFailure};

    use super::*;

    const NS: &str = "boot-ns";
    const EPOCH: [u8; 16] = [7; 16];
    const ID: [u8; 16] = [0xab; 16];
    const HOLD: [u8; 16] = [0x22; 16];

    fn hex(b: &[u8]) -> String {
        b.iter().map(|c| format!("{c:02x}")).collect()
    }

    /// Scripted fake transport: answers in order, counts requests.
    #[derive(Default)]
    struct Fake {
        replies: RefCell<VecDeque<Reply>>,
        sent: RefCell<usize>,
    }

    impl Transport for Fake {
        fn send(&self, _request: &Request) -> Result<Reply, TransportFailure> {
            *self.sent.borrow_mut() += 1;
            self.replies
                .borrow_mut()
                .pop_front()
                .ok_or(TransportFailure)
        }
    }

    fn var(key: &str, c: u64, m: u64, record: &[u8]) -> Reply {
        let body = format!(
            r#"{{"Namespace":"{NS}","Path":"drbd-csi/{key}","CreateIndex":{c},"ModifyIndex":{m},"Items":{{"record":"{}"}}}}"#,
            hex(record)
        );
        Reply::new(200, body.into_bytes())
    }

    fn fake(record: &[u8]) -> Fake {
        let f = Fake::default();
        *f.replies.borrow_mut() = vec![
            var("meta/epoch", 5, 5, &EPOCH),
            var("a", 1, 2, record),
            var("meta/epoch", 5, 5, &EPOCH),
        ]
        .into();
        f
    }

    fn man(modified: u64, record: &[u8]) -> String {
        format!(
            "{{\"generation\":{{\"namespace\":\"{NS}\",\"epoch\":\"{}\"}},\"epoch_index\":5,\"slots\":[{{\"key\":\"a\",\"created\":1,\"modified\":{modified},\"record\":\"{}\"}}]}}\n",
            hex(&EPOCH),
            hex(record)
        )
    }

    fn att(id: &[u8], hold: &[u8]) -> String {
        format!(
            "{{\"id\":\"{}\",\"hold\":\"{}\",\"clean\":true,\"exclusive\":true,\"drained\":true}}\n",
            hex(id),
            hex(hold)
        )
    }

    fn good_file() -> String {
        format!("{}{}", att(&ID, &HOLD), man(2, b"x"))
    }

    fn good_stdin() -> String {
        let m = man(2, b"x");
        let a = att(&ID, &HOLD);
        format!("{m}{a}{m}{a}{m}")
    }

    /// Isolated private directory; the process cwd is never changed.
    struct Dir(PathBuf);

    impl Dir {
        fn new(contents: Option<&[u8]>) -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let p = std::env::temp_dir().join(format!(
                "retire-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
            fs::set_permissions(&p, Permissions::from_mode(0o700)).unwrap();
            if let Some(c) = contents {
                let f = p.join(FILE);
                fs::write(&f, c).unwrap();
                fs::set_permissions(&f, Permissions::from_mode(0o600)).unwrap();
            }
            Dir(p)
        }
        fn file(&self) -> PathBuf {
            self.0.join(FILE)
        }
        fn bytes(&self) -> Vec<u8> {
            fs::read(self.file()).unwrap()
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn go(dir: &Path, t: &Fake, stdin: &str) -> (Result<(), Refused>, String) {
        let mut input = Cursor::new(stdin.as_bytes().to_vec());
        let mut out = Vec::new();
        let r = run_retire(BACKEND_SELECTION, t, dir, &mut input, &mut out);
        (r, String::from_utf8(out).unwrap())
    }

    #[test]
    fn retires_once_then_refuses_after_restart() {
        let d = Dir::new(Some(good_file().as_bytes()));
        let t = fake(b"x");
        let (r, out) = go(&d.0, &t, &good_stdin());
        assert_eq!(r, Ok(()));
        assert_eq!(out, "checkpoint\ncheckpoint\n");
        assert_eq!(*t.sent.borrow(), 3);
        let mut want = good_file().into_bytes();
        want.extend_from_slice(DIRTY);
        assert_eq!(d.bytes(), want);
        // Restart: retired file refuses before any GET.
        let t2 = fake(b"x");
        assert_eq!(go(&d.0, &t2, &good_stdin()).0, Err(Refused));
        assert_eq!(*t2.sent.borrow(), 0);
        assert_eq!(d.bytes(), want);
    }

    #[test]
    fn partial_or_trailing_suffix_refuses() {
        for suffix in [&b"d"[..], b"dirt", b"\n", b" ", b"dirty\n"] {
            let mut c = good_file().into_bytes();
            c.extend_from_slice(suffix);
            let d = Dir::new(Some(&c));
            let t = fake(b"x");
            assert_eq!(go(&d.0, &t, &good_stdin()).0, Err(Refused));
            assert_eq!(*t.sent.borrow(), 0);
            assert_eq!(d.bytes(), c);
        }
    }

    #[test]
    fn missing_malformed_or_bad_metadata_refuses() {
        let unchanged = |d: &Dir, want: &[u8]| assert_eq!(d.bytes(), want);
        let d = Dir::new(None);
        assert_eq!(go(&d.0, &fake(b"x"), &good_stdin()).0, Err(Refused));
        assert!(!d.file().exists(), "never created");

        let d = Dir::new(Some(b"{}\n"));
        assert_eq!(go(&d.0, &fake(b"x"), &good_stdin()).0, Err(Refused));
        unchanged(&d, b"{}\n");

        let g = good_file();
        let d = Dir::new(Some(g.as_bytes()));
        fs::set_permissions(d.file(), Permissions::from_mode(0o644)).unwrap();
        assert_eq!(go(&d.0, &fake(b"x"), &good_stdin()).0, Err(Refused));
        unchanged(&d, g.as_bytes());

        let d = Dir::new(Some(g.as_bytes()));
        fs::set_permissions(&d.0, Permissions::from_mode(0o750)).unwrap();
        assert_eq!(go(&d.0, &fake(b"x"), &good_stdin()).0, Err(Refused));
        fs::set_permissions(&d.0, Permissions::from_mode(0o700)).unwrap();
        unchanged(&d, g.as_bytes());

        let d = Dir::new(Some(g.as_bytes()));
        fs::hard_link(d.file(), d.0.join("other")).unwrap();
        assert_eq!(go(&d.0, &fake(b"x"), &good_stdin()).0, Err(Refused));
        unchanged(&d, g.as_bytes());

        let d = Dir::new(None);
        let real = d.0.join("real");
        fs::write(&real, g.as_bytes()).unwrap();
        fs::set_permissions(&real, Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&real, d.file()).unwrap();
        assert_eq!(go(&d.0, &fake(b"x"), &good_stdin()).0, Err(Refused));
        assert_eq!(fs::read(&real).unwrap(), g.as_bytes());
    }

    #[test]
    fn busy_file_refuses_without_io() {
        let g = good_file();
        let d = Dir::new(Some(g.as_bytes()));
        let holder = File::open(d.file()).unwrap();
        holder.lock().unwrap();
        let t = fake(b"x");
        let (r, out) = go(&d.0, &t, &good_stdin());
        assert_eq!(r, Err(Refused));
        assert_eq!(out, "");
        assert_eq!(*t.sent.borrow(), 0);
        drop(holder);
        assert_eq!(d.bytes(), g.as_bytes());
    }

    #[test]
    fn stale_answers_hold_id_or_live_refuse() {
        let m = man(2, b"x");
        let good = att(&ID, &HOLD);
        let other_hold = att(&ID, &[0x33; 16]);
        let other_id = att(&[0xcd; 16], &HOLD);
        let stale = man(3, b"y");
        let cases = [
            format!("{m}{other_hold}{m}{good}{m}"),
            format!("{m}{good}{m}{other_hold}{m}"),
            format!("{m}{other_id}{m}{good}{m}"),
            format!("{m}{good}{m}{other_id}{m}"),
            format!("{stale}{good}{stale}{good}{stale}"),
        ];
        for stdin in cases {
            let g = good_file();
            let d = Dir::new(Some(g.as_bytes()));
            assert_eq!(go(&d.0, &fake(b"x"), &stdin).0, Err(Refused));
            assert_eq!(d.bytes(), g.as_bytes());
        }
        // Stale file: protocol agrees with itself, file holds another hold.
        let f = format!("{other_hold}{m}");
        let d = Dir::new(Some(f.as_bytes()));
        assert_eq!(go(&d.0, &fake(b"x"), &good_stdin()).0, Err(Refused));
        assert_eq!(d.bytes(), f.as_bytes());
        // Stale live service.
        let g = good_file();
        let d = Dir::new(Some(g.as_bytes()));
        assert_eq!(go(&d.0, &fake(b"z"), &good_stdin()).0, Err(Refused));
        assert_eq!(d.bytes(), g.as_bytes());
    }

    #[test]
    fn file_swapped_or_edited_mid_run_refuses() {
        let g = good_file();
        let m = man(2, b"x");
        let a = att(&ID, &HOLD);
        // Swap the path to a fresh identical file between the answers.
        struct Swap<'a>(Cursor<Vec<u8>>, &'a Path, usize, bool);
        impl Read for Swap<'_> {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                self.0.read(b)
            }
        }
        impl BufRead for Swap<'_> {
            fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
                if !self.3 && self.0.position() as usize >= self.2 {
                    self.3 = true;
                    let tmp = self.1.with_file_name("new");
                    let old = fs::read(self.1).unwrap();
                    fs::write(&tmp, old).unwrap();
                    fs::set_permissions(&tmp, Permissions::from_mode(0o600)).unwrap();
                    fs::rename(&tmp, self.1).unwrap();
                }
                self.0.fill_buf()
            }
            fn consume(&mut self, n: usize) {
                self.0.consume(n)
            }
        }
        let stdin = format!("{m}{a}{m}{a}{m}");
        let at = m.len() + a.len() + m.len();
        let d = Dir::new(Some(g.as_bytes()));
        let file = d.file();
        let mut input = Swap(Cursor::new(stdin.into_bytes()), &file, at, false);
        let mut out = Vec::new();
        let r = run_retire(BACKEND_SELECTION, &fake(b"x"), &d.0, &mut input, &mut out);
        assert_eq!(r, Err(Refused));
        assert_eq!(d.bytes(), g.as_bytes());
    }
}

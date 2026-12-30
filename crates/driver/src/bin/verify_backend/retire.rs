//! Opt-in one-shot local checkpoint retirement, Unix only.
//!
//! The trusted supervisor provisions a private 0700 directory outside the
//! service restore domain holding a preexisting regular, single-link, 0600
//! [`FILE`] with exactly the two `input::read_checkpoint` lines and EOF
//! ([`Profile::Legacy`]), or one original seed manifest line followed by
//! those two lines and EOF ([`Profile::Seeded`]). The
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
use drbd_csi::wonton::bootstrap::{
    Checkpoint, Manifest, Refused, verify_checkpoint, verify_seed_checkpoint,
};

use super::input;

/// Checkpoint file name inside the provisioned directory.
pub const FILE: &str = "wonton.checkpoint";
/// Fixed line appended on retirement.
pub const DIRTY: &[u8] = b"dirty\n";
/// Largest acceptable legacy file: both checkpoint line caps.
const MAX_FILE: u64 = (input::MAX_CHECKPOINT_LINE + input::MAX_MANIFEST_LINE) as u64;
/// Largest acceptable seeded file: the seed line plus a legacy file.
const MAX_SEEDED_FILE: u64 = MAX_FILE + input::MAX_MANIFEST_LINE as u64;

/// Strictly disjoint file formats, selected only by the exact CLI flag.
/// There is no detection or fallback between them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    /// Exactly the two checkpoint lines, then EOF.
    Legacy,
    /// Exactly one original seed manifest line, the two checkpoint lines,
    /// then EOF.
    Seeded,
}

/// One parsed file: optional seeds (present exactly for [`Profile::Seeded`])
/// and the checkpoint.
struct Pinned {
    seeds: Option<Manifest>,
    checkpoint: Checkpoint,
}

impl Pinned {
    fn same(&self, other: &Pinned) -> bool {
        self.seeds == other.seeds && same(&self.checkpoint, &other.checkpoint)
    }
}

/// The locked checkpoint file and the identity it was opened with.
struct Locked {
    profile: Profile,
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
    fn open(dir: &Path, profile: Profile) -> Result<Self, Refused> {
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
            profile,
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

    /// Fresh full reread in the selected profile: for `Seeded` exactly one
    /// seed manifest first; then exactly one checkpoint, then EOF.
    fn read(&mut self) -> Result<Pinned, Refused> {
        self.check_identity()?;
        let max = match self.profile {
            Profile::Legacy => MAX_FILE,
            Profile::Seeded => MAX_SEEDED_FILE,
        };
        self.file.seek(SeekFrom::Start(0)).map_err(|_| Refused)?;
        let mut bytes = Vec::new();
        (&self.file)
            .take(max + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Refused)?;
        if bytes.len() as u64 > max {
            return Err(Refused);
        }
        let mut cursor = Cursor::new(bytes);
        let seeds = match self.profile {
            Profile::Legacy => None,
            Profile::Seeded => Some(input::read_manifest(&mut cursor)?),
        };
        let checkpoint = input::read_checkpoint(&mut cursor)?;
        if !cursor.fill_buf().map_err(|_| Refused)?.is_empty() {
            return Err(Refused);
        }
        Ok(Pinned { seeds, checkpoint })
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
///
/// With [`Profile::Seeded`] the retained original seed manifest from the
/// locked file is mandatory: `verify_seed_checkpoint` refuses any coverage
/// mismatch with the current manifest before any prompt or request, and the
/// parsed seeds must also stay equal across every locked reread.
pub fn run_retire(
    profile: Profile,
    selection: &str,
    transport: &impl Transport,
    dir: &Path,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<(), Refused> {
    let mut locked = Locked::open(dir, profile)?;
    let pinned = locked.read()?;
    let manifest = input::read_manifest(input)?;
    let mut current = || {
        output
            .write_all(b"checkpoint\n")
            .and_then(|()| output.flush())
            .map_err(|_| Refused)?;
        let answer = input::read_checkpoint(input)?;
        let fresh = locked.read()?;
        if same(&answer, &fresh.checkpoint) && fresh.same(&pinned) {
            Ok(answer)
        } else {
            Err(Refused)
        }
    };
    match (profile, &pinned.seeds) {
        (Profile::Legacy, None) => verify_checkpoint(selection, transport, &manifest, current)?,
        (Profile::Seeded, Some(seeds)) => {
            verify_seed_checkpoint(selection, transport, seeds, &manifest, &mut current)?
        }
        _ => return Err(Refused),
    }
    if !locked.read()?.same(&pinned) {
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
            var("a", 6, 8, record),
            var("meta/epoch", 5, 5, &EPOCH),
        ]
        .into();
        f
    }

    fn man(modified: u64, record: &[u8]) -> String {
        format!(
            "{{\"generation\":{{\"namespace\":\"{NS}\",\"epoch\":\"{}\"}},\"epoch_index\":5,\"slots\":[{{\"key\":\"a\",\"created\":6,\"modified\":{modified},\"record\":\"{}\"}}]}}\n",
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
        format!("{}{}", att(&ID, &HOLD), man(8, b"x"))
    }

    fn good_stdin() -> String {
        let m = man(8, b"x");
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
        let r = run_retire(
            Profile::Legacy,
            BACKEND_SELECTION,
            t,
            dir,
            &mut input,
            &mut out,
        );
        (r, String::from_utf8(out).unwrap())
    }

    fn go_seeded(dir: &Path, t: &Fake, stdin: &str) -> (Result<(), Refused>, String) {
        let mut input = Cursor::new(stdin.as_bytes().to_vec());
        let mut out = Vec::new();
        let r = run_retire(
            Profile::Seeded,
            BACKEND_SELECTION,
            t,
            dir,
            &mut input,
            &mut out,
        );
        (r, String::from_utf8(out).unwrap())
    }

    fn seeds2() -> String {
        man(6, b"").replace(
            "]}",
            r#",{"key":"b","created":7,"modified":7,"record":""}]}"#,
        )
    }

    fn seeded_file(seeds: &str) -> String {
        format!("{seeds}{}", good_file())
    }

    #[test]
    fn seeded_flag_selects_only_the_wonton_profile() {
        let args = [
            "--backend=wonton",
            "--port=4646",
            "--retire-seeded-checkpoint",
        ]
        .map(str::to_owned);
        assert_eq!(
            crate::parse_retire(&args),
            Some(Ok((Profile::Seeded, BACKEND_SELECTION, 4646)))
        );
        let mut wrong = args.clone();
        wrong[0] = "--backend=consul".to_owned();
        assert_eq!(crate::parse_retire(&wrong), Some(Err(Refused)));
        let mut swapped = args;
        swapped.swap(1, 2);
        assert_eq!(crate::parse_retire(&swapped), None);
    }

    #[test]
    fn seeded_retires_once_then_refuses_replay() {
        let d = Dir::new(Some(seeded_file(&man(6, b"")).as_bytes()));
        let t = fake(b"x");
        let (r, out) = go_seeded(&d.0, &t, &good_stdin());
        assert_eq!(r, Ok(()));
        assert_eq!(out, "checkpoint\ncheckpoint\n");
        assert_eq!(*t.sent.borrow(), 3);
        let mut want = seeded_file(&man(6, b"")).into_bytes();
        want.extend_from_slice(DIRTY);
        assert_eq!(d.bytes(), want);
        let t2 = fake(b"x");
        assert_eq!(go_seeded(&d.0, &t2, &good_stdin()).0, Err(Refused));
        assert_eq!(*t2.sent.borrow(), 0);
        assert_eq!(d.bytes(), want);
    }

    #[test]
    fn cross_profile_files_refuse_without_io() {
        // Legacy invocation on a seeded three-line file.
        let c = seeded_file(&man(6, b""));
        let d = Dir::new(Some(c.as_bytes()));
        let t = fake(b"x");
        assert_eq!(go(&d.0, &t, &good_stdin()), (Err(Refused), String::new()));
        assert_eq!(*t.sent.borrow(), 0);
        assert_eq!(d.bytes(), c.as_bytes());
        // Seeded invocation on a legacy two-line file.
        let d = Dir::new(Some(good_file().as_bytes()));
        let t = fake(b"x");
        assert_eq!(
            go_seeded(&d.0, &t, &good_stdin()),
            (Err(Refused), String::new())
        );
        assert_eq!(*t.sent.borrow(), 0);
        assert_eq!(d.bytes(), good_file().as_bytes());
    }

    #[test]
    fn seeded_truncated_coverage_refuses_before_io() {
        // The current manifest and every answer omit `b`; the retained
        // original receipts on disk still list it.
        let c = seeded_file(&seeds2());
        let d = Dir::new(Some(c.as_bytes()));
        let t = fake(b"x");
        assert_eq!(
            go_seeded(&d.0, &t, &good_stdin()),
            (Err(Refused), String::new())
        );
        assert_eq!(*t.sent.borrow(), 0);
        assert_eq!(d.bytes(), c.as_bytes());
        // Substituted seed record.
        let c = seeded_file(&man(6, b"z"));
        let d = Dir::new(Some(c.as_bytes()));
        let t = fake(b"x");
        assert_eq!(
            go_seeded(&d.0, &t, &good_stdin()),
            (Err(Refused), String::new())
        );
        assert_eq!(*t.sent.borrow(), 0);
        assert_eq!(d.bytes(), c.as_bytes());
    }

    #[test]
    fn seeded_malformed_trailing_or_oversize_refuses() {
        let good = seeded_file(&man(6, b""));
        let mut cases: Vec<Vec<u8>> = vec![
            format!("{good}d").into_bytes(),
            format!("{good}\n").into_bytes(),
            format!("{}{good}", man(8, b"x")).into_bytes(),
            good.as_bytes()[..good.len() - 1].to_vec(),
        ];
        let mut big = good.clone().into_bytes();
        big.resize(MAX_SEEDED_FILE as usize + 1, b' ');
        cases.push(big);
        for c in cases {
            let d = Dir::new(Some(&c));
            let t = fake(b"x");
            assert_eq!(go_seeded(&d.0, &t, &good_stdin()).0, Err(Refused));
            assert_eq!(*t.sent.borrow(), 0);
            assert_eq!(d.bytes(), c);
        }
    }

    #[test]
    fn seeded_stale_answer_or_fault_refuses_without_append() {
        let c = seeded_file(&man(6, b""));
        // Wrong hold in the second answer.
        let m = man(8, b"x");
        let a = att(&ID, &HOLD);
        let bad = att(&ID, &[0x33; 16]);
        let d = Dir::new(Some(c.as_bytes()));
        let t = fake(b"x");
        assert_eq!(
            go_seeded(&d.0, &t, &format!("{m}{a}{m}{bad}{m}")).0,
            Err(Refused)
        );
        assert_eq!(d.bytes(), c.as_bytes());
        // Lost access after the first GET.
        let d = Dir::new(Some(c.as_bytes()));
        let t = fake(b"x");
        t.replies.borrow_mut().truncate(1);
        assert_eq!(go_seeded(&d.0, &t, &good_stdin()).0, Err(Refused));
        assert_eq!(d.bytes(), c.as_bytes());
    }

    #[test]
    fn seeded_seed_only_drift_mid_run_refuses() {
        // Rewrite only the seed line in place (same inode) on each callback.
        for at in [1usize, 2] {
            let c = seeded_file(&man(6, b""));
            let d = Dir::new(Some(c.as_bytes()));
            let drift = seeded_file(&man(6, b"").replace("\"a\"", "\"b\""));
            assert_eq!(drift.len(), c.len());
            struct Drift<'a>(Cursor<Vec<u8>>, &'a Path, usize, usize, &'a str);
            impl Read for Drift<'_> {
                fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                    self.0.read(b)
                }
            }
            impl BufRead for Drift<'_> {
                fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
                    self.0.fill_buf()
                }
                fn consume(&mut self, n: usize) {
                    let before = self.0.get_ref()[..self.0.position() as usize]
                        .iter()
                        .filter(|&&b| b == b'\n')
                        .count();
                    self.0.consume(n);
                    let after = self.0.get_ref()[..self.0.position() as usize]
                        .iter()
                        .filter(|&&b| b == b'\n')
                        .count();
                    // Line 2k+1 completes answer k (manifest line 0 first).
                    if before < 1 + 2 * self.2 && after > 2 * self.2 && self.3 == 0 {
                        self.3 = 1;
                        let mut f = OpenOptions::new().write(true).open(self.1).unwrap();
                        f.write_all(self.4.as_bytes()).unwrap();
                    }
                }
            }
            let file = d.file();
            let mut input = Drift(Cursor::new(good_stdin().into_bytes()), &file, at, 0, &drift);
            let mut out = Vec::new();
            let t = fake(b"x");
            let r = run_retire(
                Profile::Seeded,
                BACKEND_SELECTION,
                &t,
                &d.0,
                &mut input,
                &mut out,
            );
            assert_eq!(r, Err(Refused));
            assert_eq!(*t.sent.borrow(), if at == 1 { 0 } else { 3 });
            assert_eq!(d.bytes(), drift.as_bytes());
        }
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
        let m = man(8, b"x");
        let good = att(&ID, &HOLD);
        let other_hold = att(&ID, &[0x33; 16]);
        let other_id = att(&[0xcd; 16], &HOLD);
        let stale = man(9, b"y");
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
        let m = man(8, b"x");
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
        let r = run_retire(
            Profile::Legacy,
            BACKEND_SELECTION,
            &fake(b"x"),
            &d.0,
            &mut input,
            &mut out,
        );
        assert_eq!(r, Err(Refused));
        assert_eq!(d.bytes(), g.as_bytes());
    }
}

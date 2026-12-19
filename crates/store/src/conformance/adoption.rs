//! Concurrent takeover adoption versus orphan recycling of one slot.

use super::{
    SlotProbeFailed, TAKEOVER_MINOR, TAKEOVER_PORT, TAKEOVER_PORT_FREE, TAKEOVER_VOLUME, advance,
    contend, expect, takeover_hold, takeover_prefix, takeover_volume,
};
use crate::{Lookup, Revision, StateStore, WriteError};

/// Which contender won [`adoption_race`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdoptionOutcome {
    /// Attempt 2 adopted the port and published ready2 once.
    Adopted,
    /// The sweeper freed the port; pending2 and the held2 minor are left
    /// stranded with no further writes.
    Swept,
}

/// Attempt 2's port adoption races a sweeper's orphan recycle of the same
/// port from the same held1 revision; exactly one may win.
///
/// Same scratch assumptions, fixed keys, records and closure contracts as
/// [`super::pair_takeover`], whose steps run unchanged up to attempt 2
/// adopting the minor; use a fresh exclusive never-deleted namespace (the
/// two probes share keys). Then the sweeper observes the old held1 port and
/// pending2, which it treats as an orphan (timeout simulated, no timer).
/// Both CAS the port from the held1 revision on two scoped threads released
/// together: held2 versus free. Exactly one fresh success and one exact
/// `Conflict` are required. All three keys are then read back exactly.
/// Only if adoption won is ready2 published once from pending2 and every key
/// read back again. If the sweep won, nothing more is written.
///
/// Fails closed with no further writes, retries or cleanup on an ambiguous
/// result, two or zero successes, a panicking or unspawned contender, or any
/// mismatched readback. Both threads are always joined. The error carries no
/// records or revisions; revisions of different keys are never compared.
pub fn adoption_race<C, U, G>(
    create: C,
    update: U,
    get: G,
) -> Result<AdoptionOutcome, SlotProbeFailed>
where
    C: Fn(&str, &[u8]) -> Result<Revision, WriteError>,
    U: Fn(&str, &[u8], &Revision) -> Result<Revision, WriteError> + Sync,
    G: Fn(&str) -> Option<(Vec<u8>, Revision)>,
{
    let prefix = takeover_prefix(&create, &update, &get)?;
    let pending2 = takeover_volume(2, "pending");
    let minor2 = takeover_hold("minor", 2);
    let port1 = takeover_hold("port", 1);
    let port2 = takeover_hold("port", 2);

    // Sweeper observes the old port, then pending2: an apparent orphan.
    expect(&get, TAKEOVER_PORT, &port1, &prefix.port1_rev)?;
    expect(&get, TAKEOVER_VOLUME, &pending2, &prefix.pending2_rev)?;

    // Contender 0 adopts, contender 1 sweeps, both from held1.
    let records: [&[u8]; 2] = [&port2, TAKEOVER_PORT_FREE];
    let results = contend(2, |i| update(TAKEOVER_PORT, records[i], &prefix.port1_rev))
        .ok_or(SlotProbeFailed)?;
    let mut winner = None;
    let mut conflicts = 0;
    for (i, result) in results.into_iter().enumerate() {
        match result {
            Ok(revision) if winner.is_none() && revision != prefix.port1_rev => {
                winner = Some((i, revision));
            }
            Err(WriteError::Conflict) => conflicts += 1,
            _ => return Err(SlotProbeFailed),
        }
    }
    let (w, port_rev) = winner.ok_or(SlotProbeFailed)?;
    if conflicts != 1 {
        return Err(SlotProbeFailed);
    }

    expect(&get, TAKEOVER_VOLUME, &pending2, &prefix.pending2_rev)?;
    expect(&get, TAKEOVER_MINOR, &minor2, &prefix.minor2_rev)?;
    expect(&get, TAKEOVER_PORT, records[w], &port_rev)?;
    if w == 1 {
        return Ok(AdoptionOutcome::Swept);
    }

    let ready2 = takeover_volume(2, "ready");
    let ready2_rev = advance(&update, TAKEOVER_VOLUME, &ready2, &prefix.pending2_rev)?;
    expect(&get, TAKEOVER_VOLUME, &ready2, &ready2_rev)?;
    expect(&get, TAKEOVER_MINOR, &minor2, &prefix.minor2_rev)?;
    expect(&get, TAKEOVER_PORT, &port2, &port_rev)?;
    Ok(AdoptionOutcome::Adopted)
}

/// Runs [`adoption_race`] through `s` on its fixed keys. Any lookup other
/// than `Found` fails a read; a reused key fails its create.
pub fn concurrent_adoption<S: StateStore + Sync>(
    s: &S,
) -> Result<AdoptionOutcome, SlotProbeFailed> {
    adoption_race(
        |key, record| s.create(key, record),
        |key, record, expected| s.update(key, record, expected),
        |key| match s.get(key) {
            Ok(Lookup::Found { record, revision }) => Some((record, revision)),
            _ => None,
        },
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    use super::*;
    use crate::memory::MemoryStore;

    const KEYS: [&str; 3] = [TAKEOVER_VOLUME, TAKEOVER_MINOR, TAKEOVER_PORT];

    fn read(s: &MemoryStore, key: &str) -> (Vec<u8>, Revision) {
        match s.get(key) {
            Ok(Lookup::Found { record, revision }) => (record, revision),
            other => panic!("unexpected {other:?}"),
        }
    }

    fn snapshot(s: &MemoryStore) -> Vec<(Vec<u8>, Revision)> {
        KEYS.iter().map(|k| read(s, k)).collect()
    }

    /// Runs the probe with `hook` wrapping each update and `stale` able to
    /// corrupt reads once the race has been sent; records sent payloads.
    fn run(
        s: &MemoryStore,
        hook: impl Fn(&str, &[u8], &Revision) -> Result<Revision, WriteError> + Sync,
        stale: impl Fn(&str) -> bool,
    ) -> (Result<AdoptionOutcome, SlotProbeFailed>, Vec<Vec<u8>>) {
        let sent = Mutex::new(Vec::new());
        let port2 = takeover_hold("port", 2);
        let result = adoption_race(
            |k, r| s.create(k, r),
            |k, r, e| {
                sent.lock().unwrap().push(r.to_vec());
                hook(k, r, e)
            },
            |k| match s.get(k) {
                Ok(Lookup::Found { record, revision }) => {
                    let raced = sent.lock().unwrap().contains(&port2);
                    if raced && stale(k) {
                        Some((record, Revision::from_bytes(vec![0xAB])))
                    } else {
                        Some((record, revision))
                    }
                }
                _ => None,
            },
        );
        (result, sent.into_inner().unwrap())
    }

    /// Forces `first` to apply before the other racer is attempted.
    fn ordered<'a>(
        s: &'a MemoryStore,
        first: &'a [u8],
        done: &'a AtomicBool,
    ) -> impl Fn(&str, &[u8], &Revision) -> Result<Revision, WriteError> + Sync + 'a {
        move |k, r, e| {
            let racing = k == TAKEOVER_PORT && sent_port_race(r);
            if racing && r != first {
                while !done.load(Ordering::SeqCst) {
                    thread::yield_now();
                }
            }
            let result = s.update(k, r, e);
            if racing && r == first {
                done.store(true, Ordering::SeqCst);
            }
            result
        }
    }

    fn sent_port_race(r: &[u8]) -> bool {
        r == takeover_hold("port", 2).as_slice() || r == TAKEOVER_PORT_FREE
    }

    #[test]
    fn memory_store_adopts_or_sweeps_then_refuses_reuse() {
        let s = MemoryStore::default();
        let outcome = concurrent_adoption(&s).expect("clean race");
        let port = read(&s, TAKEOVER_PORT).0;
        match outcome {
            AdoptionOutcome::Adopted => {
                assert_eq!(read(&s, TAKEOVER_VOLUME).0, takeover_volume(2, "ready"));
                assert_eq!(port, takeover_hold("port", 2));
            }
            AdoptionOutcome::Swept => {
                assert_eq!(read(&s, TAKEOVER_VOLUME).0, takeover_volume(2, "pending"));
                assert_eq!(port, TAKEOVER_PORT_FREE);
            }
        }
        assert_eq!(read(&s, TAKEOVER_MINOR).0, takeover_hold("minor", 2));
        let before = snapshot(&s);
        let creates = Mutex::new(0usize);
        let result = adoption_race(
            |k, r| {
                *creates.lock().unwrap() += 1;
                s.create(k, r)
            },
            |_, _, _| panic!("no update after refused create"),
            |_| panic!("no read after refused create"),
        );
        assert_eq!(result, Err(SlotProbeFailed));
        assert_eq!(*creates.lock().unwrap(), 1);
        assert_eq!(before, snapshot(&s));
    }

    #[test]
    fn forced_adoption_wins_and_publishes_once() {
        let s = MemoryStore::default();
        let done = AtomicBool::new(false);
        let port2 = takeover_hold("port", 2);
        let (result, sent) = run(&s, ordered(&s, &port2, &done), |_| false);
        assert_eq!(result, Ok(AdoptionOutcome::Adopted));
        let ready2 = takeover_volume(2, "ready");
        assert_eq!(sent.iter().filter(|r| **r == ready2).count(), 1);
        assert_eq!(sent.last().unwrap(), &ready2);
        assert_eq!(read(&s, TAKEOVER_VOLUME).0, ready2);
        assert_eq!(read(&s, TAKEOVER_PORT).0, port2);
    }

    #[test]
    fn forced_sweep_wins_and_strands_without_writes() {
        let s = MemoryStore::default();
        let done = AtomicBool::new(false);
        let (result, sent) = run(&s, ordered(&s, TAKEOVER_PORT_FREE, &done), |_| false);
        assert_eq!(result, Ok(AdoptionOutcome::Swept));
        assert!(!sent.contains(&takeover_volume(2, "ready")));
        // The two racers were the final writes.
        assert!(sent[sent.len() - 2..].iter().all(|r| sent_port_race(r)));
        assert_eq!(read(&s, TAKEOVER_VOLUME).0, takeover_volume(2, "pending"));
        assert_eq!(read(&s, TAKEOVER_MINOR).0, takeover_hold("minor", 2));
        assert_eq!(read(&s, TAKEOVER_PORT).0, TAKEOVER_PORT_FREE);
    }

    #[test]
    fn ambiguous_applied_adoption_fails_without_publication() {
        let s = MemoryStore::default();
        let done = AtomicBool::new(false);
        let port2 = takeover_hold("port", 2);
        let inner = ordered(&s, &port2, &done);
        let (result, sent) = run(
            &s,
            |k, r, e| {
                let applied = inner(k, r, e);
                if r == port2.as_slice() {
                    assert!(applied.is_ok());
                    return Err(WriteError::Ambiguous);
                }
                applied
            },
            |_| false,
        );
        assert_eq!(result, Err(SlotProbeFailed));
        assert!(!sent.contains(&takeover_volume(2, "ready")));
        assert_eq!(read(&s, TAKEOVER_PORT).0, port2);
        assert_eq!(read(&s, TAKEOVER_VOLUME).0, takeover_volume(2, "pending"));
    }

    #[test]
    fn two_successes_fail_without_publication() {
        let s = MemoryStore::default();
        let (result, sent) = run(
            &s,
            |k, r, e| {
                if r == TAKEOVER_PORT_FREE {
                    return Ok(Revision::from_bytes(vec![0xCD]));
                }
                s.update(k, r, e)
            },
            |_| false,
        );
        assert_eq!(result, Err(SlotProbeFailed));
        assert!(!sent.contains(&takeover_volume(2, "ready")));
        assert_eq!(read(&s, TAKEOVER_VOLUME).0, takeover_volume(2, "pending"));
    }

    #[test]
    fn panicking_sender_is_joined_and_fails() {
        let s = MemoryStore::default();
        let (result, sent) = run(
            &s,
            |k, r, e| {
                if r == TAKEOVER_PORT_FREE {
                    panic!("sender failure");
                }
                s.update(k, r, e)
            },
            |_| false,
        );
        assert_eq!(result, Err(SlotProbeFailed));
        assert!(!sent.contains(&takeover_volume(2, "ready")));
        assert_eq!(read(&s, TAKEOVER_VOLUME).0, takeover_volume(2, "pending"));
    }

    #[test]
    fn stale_readback_after_adoption_blocks_publication() {
        let s = MemoryStore::default();
        let done = AtomicBool::new(false);
        let port2 = takeover_hold("port", 2);
        let (result, sent) = run(&s, ordered(&s, &port2, &done), |k| k == TAKEOVER_VOLUME);
        assert_eq!(result, Err(SlotProbeFailed));
        assert!(!sent.contains(&takeover_volume(2, "ready")));
        assert_eq!(read(&s, TAKEOVER_PORT).0, port2);
        assert_eq!(read(&s, TAKEOVER_VOLUME).0, takeover_volume(2, "pending"));
    }

    #[test]
    fn stale_readback_after_sweep_fails() {
        let s = MemoryStore::default();
        let done = AtomicBool::new(false);
        let (result, sent) = run(&s, ordered(&s, TAKEOVER_PORT_FREE, &done), |k| {
            k == TAKEOVER_MINOR
        });
        assert_eq!(result, Err(SlotProbeFailed));
        assert!(!sent.contains(&takeover_volume(2, "ready")));
        assert_eq!(read(&s, TAKEOVER_PORT).0, TAKEOVER_PORT_FREE);
    }
}

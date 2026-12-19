//! Resumed `StateStore::list` pages are rechecked against fresh pinned reads
//! before any cached bytes are served.

use drbd_csi_store::{Cursor, ListError, Page, StateStore, WriteError};

use super::super::super::hex_encode;
use super::{EPOCH_KEY, Fake, FixtureStore, full, store};

const TARGET: &str = "p/k0700";

/// 1001 written keys: pages of 500, 500 and 1. `TARGET` is on page two.
fn listed() -> (
    FixtureStore<'static, Fake>,
    &'static Fake,
    Vec<String>,
    Page,
) {
    let keys: Vec<String> = (0..1001).map(|i| format!("p/k{i:04}")).collect();
    let refs: Vec<&str> = keys.iter().map(String::as_str).collect();
    let (s, fake) = store(&refs);
    for key in &keys {
        s.create(key, key.as_bytes()).unwrap();
    }
    let first = s.list("p/", None).unwrap();
    assert_eq!(first.items.len(), 500);
    (s, fake, keys, first)
}

fn puts(fake: &Fake) -> usize {
    fake.0.lock().unwrap().puts.len()
}

fn gets(fake: &Fake, key: &str) -> usize {
    fake.0
        .lock()
        .unwrap()
        .gets
        .get(&full(key))
        .copied()
        .unwrap_or(0)
}

/// A legitimate later write by a fenced peer: new index, given bytes.
fn bump(fake: &Fake, key: &str, bytes: &[u8]) {
    let mut s = fake.0.lock().unwrap();
    s.index += 1;
    let index = s.index;
    let v = s.vars.get_mut(&full(key)).unwrap();
    v.modify = index;
    v.hex = hex_encode(bytes);
}

fn assert_poisoned(s: &FixtureStore<'static, Fake>, fake: &Fake, cursor: &Cursor, before: usize) {
    fake.0.lock().unwrap().deny.clear();
    fake.0.lock().unwrap().status = None;
    assert_eq!(s.list("p/", Some(cursor)), Err(ListError::Unavailable));
    assert_eq!(s.list("p/", None), Err(ListError::Unavailable));
    assert_eq!(s.create("p/k0000", b"x"), Err(WriteError::Ambiguous));
    let rev = s.list("p/", None).err();
    assert_eq!(rev, Some(ListError::Unavailable));
    assert!(s.checkpoint().is_err());
    assert_eq!(puts(fake), before, "no write after poison");
}

#[test]
fn normal_continuation_rereads_each_served_item() {
    let (s, fake, keys, first) = listed();
    let before = puts(fake);
    let target_gets = gets(fake, TARGET);
    let mut served = first.items.len();
    let mut cursor = first.next;
    while let Some(c) = cursor {
        let page = s.list("p/", Some(&c)).unwrap();
        for item in &page.items {
            assert_eq!(item.record, item.key.as_bytes());
        }
        served += page.items.len();
        cursor = page.next;
    }
    assert_eq!(served, keys.len());
    assert_eq!(gets(fake, TARGET), target_gets + 1);
    assert_eq!(puts(fake), before);
    assert!(s.checkpoint().is_ok());
}

#[test]
fn targeted_denial_after_first_page_poisons() {
    for status in [403, 404] {
        let (s, fake, _, first) = listed();
        let before = puts(fake);
        let cursor = first.next.unwrap();
        fake.0.lock().unwrap().deny.insert(full(TARGET), status);
        // Epoch and every other slot still read fine.
        assert_eq!(s.list("p/", Some(&cursor)), Err(ListError::Unavailable));
        assert!(gets(fake, TARGET) > 0);
        assert_poisoned(&s, fake, &cursor, before);
    }
}

#[test]
fn deleted_recreated_substituted_and_rolled_back_items_poison() {
    let edits: [fn(&Fake); 5] = [
        |f| {
            f.0.lock().unwrap().vars.remove(&full(TARGET));
        },
        |f| f.with(TARGET, |v| v.create += 5000),
        // Same revision, different bytes.
        |f| f.with(TARGET, |v| v.hex = hex_encode(b"swapped")),
        |f| f.with(TARGET, |v| v.modify -= 1),
        // Rolled back to its empty seed.
        |f| {
            f.with(TARGET, |v| {
                v.modify = v.create;
                v.hex = String::new();
            })
        },
    ];
    for edit in edits {
        let (s, fake, _, first) = listed();
        let before = puts(fake);
        let cursor = first.next.unwrap();
        edit(fake);
        assert_eq!(s.list("p/", Some(&cursor)), Err(ListError::Unavailable));
        assert_poisoned(&s, fake, &cursor, before);
    }
}

#[test]
fn epoch_drift_on_resume_poisons() {
    let (s, fake, _, first) = listed();
    let before = puts(fake);
    let cursor = first.next.unwrap();
    fake.with(EPOCH_KEY, |v| v.modify += 10_000);
    assert_eq!(s.list("p/", Some(&cursor)), Err(ListError::Unavailable));
    fake.with(EPOCH_KEY, |v| v.modify -= 10_000);
    assert_poisoned(&s, fake, &cursor, before);
}

#[test]
fn legitimate_later_revision_expires_without_poison() {
    for bytes in [b"changed".as_slice(), TARGET.as_bytes()] {
        let (s, fake, keys, first) = listed();
        let before = puts(fake);
        let cursor = first.next.unwrap();
        bump(fake, TARGET, bytes);
        assert_eq!(s.list("p/", Some(&cursor)), Err(ListError::Expired));
        // The page is gone: no partial result, no further IO on retry.
        let target_gets = gets(fake, TARGET);
        assert_eq!(s.list("p/", Some(&cursor)), Err(ListError::Expired));
        assert_eq!(gets(fake, TARGET), target_gets);
        // Fresh relist sees the new value and continues normally.
        let mut page = s.list("p/", None).unwrap();
        let mut served = page.items.len();
        let mut seen = false;
        while let Some(c) = page.next.clone() {
            page = s.list("p/", Some(&c)).unwrap();
            served += page.items.len();
            seen |= page
                .items
                .iter()
                .any(|i| i.key == TARGET && i.record == bytes);
        }
        assert!(seen);
        assert_eq!(served, keys.len());
        assert_eq!(puts(fake), before);
        assert!(s.checkpoint().is_ok());
    }
}

#[test]
fn invalid_or_foreign_cursor_sends_nothing() {
    let (s, fake, _, first) = listed();
    let cursor = first.next.unwrap();
    let total = |f: &Fake| f.0.lock().unwrap().gets.values().sum::<usize>();
    let before = total(fake);
    let mut foreign = cursor.as_bytes().to_vec();
    foreign[5] ^= 1;
    for bad in [
        Cursor::from_bytes(b"junk".to_vec()),
        Cursor::from_bytes(foreign),
    ] {
        assert_eq!(s.list("p/", Some(&bad)), Err(ListError::Expired));
    }
    assert_eq!(s.list("q/", Some(&cursor)), Err(ListError::Expired));
    assert_eq!(total(fake), before);
    assert!(s.list("p/", Some(&cursor)).is_ok());
}

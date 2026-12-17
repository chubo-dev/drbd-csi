//! Coalesce watch hints. Callers must read authoritative state on dequeue.

use crate::{MAX_VOLUMES, VolumeId};

/// Fixed FIFO of volume IDs, at most one pending hint per ID.
#[derive(Clone, Debug)]
pub struct Queue {
    ids: [Option<VolumeId>; MAX_VOLUMES],
    head: usize,
    len: usize,
}

impl Default for Queue {
    fn default() -> Self {
        Self {
            ids: [None; MAX_VOLUMES],
            head: 0,
            len: 0,
        }
    }
}

impl Queue {
    /// Returns false on overflow. The caller must relist after draining.
    #[must_use]
    pub fn enqueue(&mut self, id: VolumeId) -> bool {
        if self.ids.contains(&Some(id)) {
            return true;
        }
        if self.len == MAX_VOLUMES {
            return false;
        }
        self.ids[(self.head + self.len) % MAX_VOLUMES] = Some(id);
        self.len += 1;
        true
    }

    /// Take the oldest distinct hint, if any.
    pub fn pop(&mut self) -> Option<VolumeId> {
        let id = self.ids[self.head].take()?;
        self.head = (self.head + 1) % MAX_VOLUMES;
        self.len -= 1;
        Some(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fifo_wrap_and_overflow() {
        let mut q = Queue::default();
        for n in 0..MAX_VOLUMES as u32 {
            assert!(q.enqueue(VolumeId::new(n).unwrap()));
        }
        let extra = VolumeId::new(MAX_VOLUMES as u32).unwrap();
        assert!(!q.enqueue(extra));
        assert!(q.enqueue(VolumeId::new(0).unwrap()));
        assert_eq!(q.pop(), VolumeId::new(0));
        assert!(q.enqueue(extra));
        for n in 1..=MAX_VOLUMES as u32 {
            assert_eq!(q.pop(), VolumeId::new(n));
        }
        assert_eq!(q.pop(), None);
    }
}

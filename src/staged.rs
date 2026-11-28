//! Messages a call produced, held until it returns.
//!
//! [`Sessions`](crate::Sessions)' methods hand their outputs to a
//! synchronous `emit` callback, so a shell can't wait there for room in its
//! socket or link queue. Instead it puts each [`Out::Send`](crate::Out::Send)
//! in a [`Staged`] and, once the call has returned, sends them one by one,
//! waiting for room each time: nothing is dropped for want of space.
//! ([`Out::Deliver`](crate::Out::Deliver) and
//! [`Out::Stalled`](crate::Out::Stalled) are the shell's to handle in the
//! callback as before.)
//!
//! Messages are stored back to back at their real length. One event (a
//! `send`, `receive` or `poll`) and the `poll` after it emit at most
//! [`worst_items`]`(peers)` messages, and only one of them can be a full
//! data message: the rest are handshakes (at most [`HANDSHAKE_LEN`] bytes)
//! and keepalives. [`worst_bytes`] is sized for that.
//!
//! ```
//! use wg_session::staged::{Staged, worst_bytes, worst_items};
//! use wg_session::{Out, message_len};
//!
//! const PEERS: usize = 3;
//! const OUT: usize = message_len(1280);
//! let mut staged = Staged::<u8, { worst_bytes(PEERS, OUT) }, { worst_items(PEERS) }>::new();
//! // In the callback:
//! let mut emit = |o: Out<u8>| match o {
//!     Out::Send { to, data } => {
//!         staged.push(to, data);
//!     }
//!     _ => { /* deliver, or react to a stall */ }
//! };
//! emit(Out::Send { to: 7, data: &[1, 2, 3] });
//! // After the call: send each one, awaiting room, then clear.
//! for (to, message) in staged.iter() {
//!     assert_eq!((to, message), (7, &[1, 2, 3][..]));
//! }
//! staged.clear();
//! ```

/// The largest handshake message (an initiation).
pub const HANDSHAKE_LEN: usize = wirefeather::messages::initiation::LEN;

/// The most messages one event and the `poll` after it emit with this many
/// peers: the event's own, then a handshake and a timer message per peer.
pub const fn worst_items(peers: usize) -> usize {
    1 + 2 * peers
}

/// The bytes those messages take at most: one full data message (`out`,
/// the [`Sessions`](crate::Sessions) `OUT` size), the rest handshakes.
pub const fn worst_bytes(peers: usize, out: usize) -> usize {
    out + 2 * peers * HANDSHAKE_LEN
}

/// Up to `ITEMS` messages for endpoints `E`, `BYTES` in all (at most 64 KiB).
pub struct Staged<E, const BYTES: usize, const ITEMS: usize> {
    bytes: heapless::Vec<u8, BYTES>,
    items: heapless::Vec<(E, u16, u16), ITEMS>,
    /// Messages that didn't fit (stays 0 when sized with [`worst_bytes`] and
    /// [`worst_items`]).
    pub overflowed: u32,
}

impl<E: Copy, const BYTES: usize, const ITEMS: usize> Default for Staged<E, BYTES, ITEMS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<E: Copy, const BYTES: usize, const ITEMS: usize> Staged<E, BYTES, ITEMS> {
    pub const fn new() -> Self {
        const { assert!(BYTES <= u16::MAX as usize + 1, "offsets are 16-bit") };
        Staged {
            bytes: heapless::Vec::new(),
            items: heapless::Vec::new(),
            overflowed: 0,
        }
    }

    /// Keeps a message for `to`; false (and counted) if it doesn't fit.
    pub fn push(&mut self, to: E, message: &[u8]) -> bool {
        let start = self.bytes.len();
        if self.items.is_full() || self.bytes.extend_from_slice(message).is_err() {
            self.bytes.truncate(start);
            self.overflowed += 1;
            return false;
        }
        let _ = self.items.push((to, start as u16, message.len() as u16));
        true
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// The `i`th message kept, and where it goes.
    pub fn get(&self, i: usize) -> Option<(E, &[u8])> {
        let &(to, start, len) = self.items.get(i)?;
        let (start, len) = (start as usize, len as usize);
        Some((to, &self.bytes[start..start + len]))
    }

    /// The messages kept, in order.
    pub fn iter(&self) -> impl Iterator<Item = (E, &[u8])> {
        (0..self.len()).filter_map(|i| self.get(i))
    }

    pub fn clear(&mut self) {
        self.items.clear();
        self.bytes.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message_len;

    const PEERS: usize = 31;
    const OUT: usize = message_len(1280);
    type Worst = Staged<u32, { worst_bytes(PEERS, OUT) }, { worst_items(PEERS) }>;

    #[test]
    fn the_worst_burst_with_31_peers_fits() {
        let mut s = Worst::new();
        assert!(s.push(1, &[0xAA; OUT]));
        for i in 0..2 * PEERS as u32 {
            assert!(s.push(2 + i, &[i as u8; HANDSHAKE_LEN]), "message {i}");
        }
        assert_eq!(s.len(), worst_items(PEERS));
        assert_eq!(s.overflowed, 0);
        assert_eq!(s.get(0).unwrap().1.len(), OUT);
        assert_eq!(s.get(5), Some((6, &[4u8; HANDSHAKE_LEN][..])));
        assert_eq!(s.iter().count(), worst_items(PEERS));
    }

    #[test]
    fn one_more_is_refused_and_counted_and_clear_makes_room() {
        let mut s = Staged::<u32, 64, 2>::new();
        assert!(s.push(1, &[1; 40]));
        assert!(!s.push(2, &[2; 40]), "too many bytes");
        assert!(s.push(3, &[3; 20]));
        assert!(!s.push(4, &[4; 1]), "too many items");
        assert_eq!(s.overflowed, 2);
        assert_eq!(s.get(1), Some((3, &[3u8; 20][..])));
        s.clear();
        assert!(s.is_empty());
        assert!(s.push(5, &[5; 64]));
    }
}

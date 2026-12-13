/// Bytes (1 to 4) needed to encode `full` so the peer can recover it given that the largest
/// packet number it has acknowledged is `largest_acked` (RFC 9000 appendix A.2).
///
/// The encoding must cover at least twice the number of packets in flight.
pub fn packet_number_len(full: u64, largest_acked: Option<u64>) -> usize {
    let unacked = match largest_acked {
        Some(acked) => full.saturating_sub(acked),
        None => full.saturating_add(1),
    };
    let range = unacked.saturating_mul(2);
    // Bits needed to represent `range`; one more bit is needed for the sign window.
    let bits = 64 - range.leading_zeros() as usize;
    bits.div_ceil(8).clamp(1, 4)
}

/// Recover a full packet number from its `truncated` low `len` bytes, given the largest
/// packet number received so far in this space (RFC 9000 appendix A.3).
pub fn decode_packet_number(largest_received: Option<u64>, truncated: u64, len: usize) -> u64 {
    debug_assert!((1..=4).contains(&len));
    let bits = (len * 8) as u32;
    let expected = largest_received.map_or(0, |l| l + 1);
    let win = 1u64 << bits;
    let hwin = win / 2;
    let mask = win - 1;
    let candidate = (expected & !mask) | truncated;
    if candidate + hwin <= expected && candidate < (1u64 << 62) - win {
        candidate + win
    } else if candidate > expected + hwin && candidate >= win {
        candidate - win
    } else {
        candidate
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 9000 appendix A.3 worked example.
    #[test]
    fn rfc9000_appendix_a3_example() {
        assert_eq!(
            decode_packet_number(Some(0xa82f30ea), 0x9b32, 2),
            0xa82f9b32
        );
    }

    #[test]
    fn rfc9000_appendix_a2_lengths() {
        // Sending 0xac5c02 with 0xabe8b3 acked: range 0xac5c02 - 0xabe8b3 = 0x73 4f -> 2 bytes.
        assert_eq!(packet_number_len(0xac5c02, Some(0xabe8b3)), 2);
        // 0xace8fe with 0xabe8b3 acked needs 3 bytes.
        assert_eq!(packet_number_len(0xace8fe, Some(0xabe8b3)), 3);
        assert_eq!(packet_number_len(0, None), 1);
    }

    #[test]
    fn decode_recovers_values_near_the_window_edges() {
        for len in 1..=4usize {
            let win = 1u64 << (len * 8);
            for largest in [0u64, 1, 255, 65_535, 1 << 20, 1 << 33] {
                // every packet number within half a window of the expected one must round-trip
                for delta in [0i64, 1, 2, (win / 2 - 1) as i64, -((win / 2 - 1) as i64)] {
                    let full = (largest as i64 + 1 + delta).max(0) as u64;
                    let truncated = full & (win - 1);
                    assert_eq!(
                        decode_packet_number(Some(largest), truncated, len),
                        full,
                        "len {len} largest {largest} delta {delta}"
                    );
                }
            }
        }
    }

    #[test]
    fn encode_then_decode_always_round_trips() {
        let mut x: u64 = 88172645463325252;
        for _ in 0..20_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let acked = x % (1 << 40);
            let in_flight = (x >> 40) % 5_000;
            let full = acked + 1 + in_flight;
            let len = packet_number_len(full, Some(acked));
            let truncated = full & ((1u64 << (len * 8)) - 1);
            // the receiver's largest received is somewhere between acked and full - 1
            let largest = acked + (x >> 20) % (in_flight + 1);
            if largest < full {
                assert_eq!(decode_packet_number(Some(largest), truncated, len), full);
            }
        }
    }
}

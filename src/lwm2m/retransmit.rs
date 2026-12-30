// SPDX-FileCopyrightText: GARDENA GmbH
//
// SPDX-License-Identifier: GPL-3.0-or-later

//! CoAP retransmission timing for confirmable messages (RFC 7252 §4.2).

use std::time::Duration;

use getrandom::SysRng;
use rand_core::{Rng, UnwrapErr};

/// RFC 7252 ACK_TIMEOUT, also used by Wakaama.
pub const ACK_TIMEOUT: Duration = Duration::from_secs(2);

/// RFC 7252 ACK_RANDOM_FACTOR, also used by Wakaama.
const ACK_RANDOM_FACTOR: f64 = 1.5;

/// ACK timeouts for one confirmable message sent with up to
/// `max_retransmit` retransmissions. The first is random between
/// ACK_TIMEOUT and ACK_TIMEOUT * ACK_RANDOM_FACTOR, so devices that lost
/// their link do not retransmit in sync; each next one doubles.
pub fn ack_timeouts(max_retransmit: u32) -> impl Iterator<Item = Duration> {
    let spread = ACK_TIMEOUT.mul_f64(ACK_RANDOM_FACTOR - 1.0);
    let initial = ACK_TIMEOUT + spread.mul_f64(random_fraction());
    (0..=max_retransmit).map(move |n| initial * 2u32.pow(n))
}

/// A random number in [0, 1].
fn random_fraction() -> f64 {
    f64::from(UnwrapErr(SysRng).next_u32()) / f64::from(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_timeout_per_transmission() {
        assert_eq!(ack_timeouts(2).count(), 3);
        assert_eq!(ack_timeouts(4).count(), 5);
    }

    #[test]
    fn first_timeout_is_randomized_and_later_ones_double() {
        let timeouts: Vec<Duration> = ack_timeouts(2).collect();

        assert!(timeouts[0] >= ACK_TIMEOUT);
        assert!(timeouts[0] <= ACK_TIMEOUT.mul_f64(ACK_RANDOM_FACTOR));
        assert_eq!(timeouts[1], timeouts[0] * 2);
        assert_eq!(timeouts[2], timeouts[0] * 4);
    }

    #[test]
    fn first_timeout_differs_between_messages() {
        let firsts: Vec<Duration> = (0..8).map(|_| ack_timeouts(0).next().unwrap()).collect();
        // Without jitter, devices that lost their link retransmit in sync.
        assert!(firsts.windows(2).any(|w| w[0] != w[1]));
    }
}

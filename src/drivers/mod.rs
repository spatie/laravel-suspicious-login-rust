//! Geolocation and IP reputation through native HTTP and cache services.

mod geolocation;
mod reputation;

pub use geolocation::{Geolocation, Location, LocationDriver, Locator};
pub use reputation::{Reputation, ReputationDriver, ReputationLookup, ReputationSource};

use laravel::http::client;
use std::net::IpAddr;

async fn optional_response(
    pending: client::PendingRequest,
) -> laravel::Result<Option<client::Response>> {
    match pending.await {
        Ok(response) => Ok(response.successful().then_some(response)),
        Err(client::Error::Connection(_)) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_documentation()
                || ip.is_multicast()
                || ip.is_broadcast()
                || a == 0
                || a >= 240
                || (a == 100 && (64..=127).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && (18..=19).contains(&b)))
        }
        IpAddr::V6(ip) => {
            if let Some(v4) = ip.to_ipv4_mapped() {
                return public_ip(IpAddr::V4(v4));
            }
            let parts = ip.segments();
            // Conservatively exclude special-purpose protocols, benchmarks and 6to4.
            parts[0] & 0xe000 == 0x2000
                && !(parts[0] == 0x2001 && parts[1] == 0x0db8)
                && !(parts[0] == 0x3fff && parts[1] < 0x1000)
                && !(parts[0] == 0x2001 && parts[1] < 0x0200)
                && parts[0] != 0x2002
        }
    }
}

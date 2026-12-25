//! The address of a client behind reverse proxies. The limits of pairing, of
//! event streams and of remembered signatures count by address: behind a proxy
//! the connection's address is the proxy's, so every client would share one
//! allowance. `X-Forwarded-For` is believed only from the proxies the operator
//! names ([`Options::trusted_proxies`](super::Options::trusted_proxies)), and
//! only as far as they vouch for it (the rightmost address no trusted proxy
//! owns): a client's own header never chooses its address.

use std::net::IpAddr;

use super::discovery::is_local;
use super::pairing::unmap;
use super::{Request, Server};
use crate::error::{Error, Result};
use crate::transport::Headers;

/// Who asks: an address, and whether it is known to be a proxy's, which many
/// clients share.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallerAddress {
    /// The address limits count; `None` when the listener does not know it.
    pub remote: Option<IpAddr>,
    /// Whether it is a proxy's.
    pub shared: bool,
}

/// The networks of the proxies in front of a server.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedProxies {
    networks: Vec<(IpAddr, u32)>,
}

/// An address as a proxy writes it: with a port, brackets or a zone, or none.
fn parse(text: &str) -> Option<IpAddr> {
    let text = text.trim();
    let address = if let Some((inside, _)) = text.strip_prefix('[').and_then(|t| t.split_once(']'))
    {
        inside
    } else if text.matches(':').count() == 1 {
        text.split_once(':')?.0
    } else {
        text
    };
    let address = address.split('%').next().unwrap_or(address);
    address.parse().ok().map(unmap)
}

/// Whether the first `bits` bits of `a` and `b`, of one family, are the same.
fn within(a: IpAddr, b: IpAddr, bits: u32) -> bool {
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            (a.to_bits() ^ b.to_bits())
                .checked_shr(32 - bits)
                .unwrap_or(0)
                == 0
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            (a.to_bits() ^ b.to_bits())
                .checked_shr(128 - bits)
                .unwrap_or(0)
                == 0
        }
        _ => false,
    }
}

impl TrustedProxies {
    /// The proxies of these networks (`10.0.0.0/8`) and addresses
    /// (`192.0.2.7`, `::1`).
    ///
    /// # Errors
    ///
    /// [`Error::Document`] for one that is not an address or a network.
    pub fn new<S: AsRef<str>>(networks: &[S]) -> Result<Self> {
        let read = |text: &str| {
            let (address, bits) = match text.split_once('/') {
                Some((address, bits)) => (address, Some(bits)),
                None => (text, None),
            };
            let address: IpAddr = address.parse().ok()?;
            let most = if address.is_ipv4() { 32 } else { 128 };
            let bits = match bits {
                Some(bits) if bits.bytes().all(|b| b.is_ascii_digit()) => bits.parse().ok()?,
                Some(_) => return None,
                None => most,
            };
            (bits <= most).then_some((address, bits))
        };
        let networks = networks
            .iter()
            .map(|network| {
                let network = network.as_ref();
                read(network).ok_or_else(|| {
                    let shown: String = network.chars().take(80).collect();
                    Error::field(
                        format!("{shown:?} is not an address or a network, such as 10.0.0.0/8"),
                        "trusted_proxies",
                    )
                })
            })
            .collect::<Result<_>>()?;
        Ok(Self { networks })
    }

    fn trusts(&self, address: IpAddr) -> bool {
        self.networks
            .iter()
            .any(|(network, bits)| within(address, *network, *bits))
    }

    /// Who asks, for a connection from `remote`: `remote` itself, unless it is a
    /// trusted proxy; then the rightmost address of `X-Forwarded-For` that is
    /// not a trusted proxy's, or the proxy's, shared, when there is none or one
    /// is unreadable. With no proxy named, a local address that forwards for
    /// another is one all the same: its header is not believed, but it is known
    /// to be shared. A client from outside cannot pass for one, its address not
    /// being local.
    #[must_use]
    pub fn caller(&self, remote: Option<IpAddr>, headers: &Headers) -> CallerAddress {
        let own = |shared| CallerAddress { remote, shared };
        let Some(peer) = remote.map(unmap) else {
            return own(false);
        };
        if self.networks.is_empty() {
            let forwards = headers.contains("X-Forwarded-For") || headers.contains("Forwarded");
            return own(forwards && is_local(peer));
        }
        if !self.trusts(peer) {
            return own(false);
        }
        // A header sent twice is one list, in order.
        let forwarded: Vec<&str> = headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("X-Forwarded-For"))
            .flat_map(|(_, value)| value.split(','))
            .collect();
        for part in forwarded.into_iter().rev() {
            // A hop that is not an address: nothing past it can be believed.
            let Some(address) = parse(part) else { break };
            if !self.trusts(address) {
                return CallerAddress {
                    remote: Some(address),
                    shared: false,
                };
            }
        }
        own(true)
    }
}

impl Server {
    /// Who asks: what the limits by address count.
    pub(super) fn address_of(&self, request: &Request) -> CallerAddress {
        self.proxies.caller(request.remote, &request.headers)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn caller(networks: &[&str], remote: &str, headers: &[(&str, &str)]) -> (String, bool) {
        let mut sent = Headers::new();
        for (name, value) in headers {
            sent.add(name, *value);
        }
        let proxies = TrustedProxies::new(networks).unwrap();
        let caller = proxies.caller(remote.parse().ok(), &sent);
        let remote = caller.remote.map(|a| a.to_string()).unwrap_or_default();
        (remote, caller.shared)
    }

    fn via(networks: &[&str], remote: &str, forwarded: &str) -> (String, bool) {
        caller(networks, remote, &[("X-Forwarded-For", forwarded)])
    }

    #[test]
    fn the_rightmost_address_no_trusted_proxy_owns_from_a_trusted_proxy_alone() {
        let named = ["10.0.0.0/8", "2001:db8:ff::/48", "192.0.2.7"];
        let is = |address: &str| (address.to_owned(), false);
        let client = "198.51.100.4";
        assert_eq!(via(&named, "10.1.2.3", client), is(client));
        assert_eq!(via(&named, "::ffff:10.1.2.3", client), is(client));
        let six = "2001:db8:0:1::5";
        assert_eq!(via(&named, "2001:db8:ff::1", six), is(six));
        // What the client wrote itself is on the left, and is not read.
        let written = "203.0.113.9, 198.51.100.4, 192.0.2.7";
        assert_eq!(via(&named, "10.1.2.3", written), is(client));
        assert_eq!(via(&named, "10.1.2.3", "198.51.100.4:4431"), is(client));
        assert_eq!(via(&named, "10.1.2.3", "[2001:db8:0:1::5]:443"), is(six));
        let twice = [
            ("X-Forwarded-For", "203.0.113.9"),
            ("x-forwarded-for", client),
        ];
        assert_eq!(caller(&named, "10.1.2.3", &twice), is(client));
        // A client at home behind the proxy is one client, not a proxy.
        assert_eq!(via(&named, "10.1.2.3", "192.168.1.20"), is("192.168.1.20"));
        // Not from a trusted proxy: the header is nothing.
        for from in ["198.51.100.9", "192.168.1.5"] {
            assert_eq!(via(&named, from, "203.0.113.1"), is(from));
        }
        assert_eq!(via(&["0.0.0.0/0"], "10.1.2.3", six), is(six));
        assert_eq!(via(&["10.9.9.9/8"], "10.1.2.3", client), is(client));
    }

    #[test]
    fn a_trusted_proxy_that_does_not_say_who_asks_is_shared() {
        let shared = ("10.1.2.3".to_owned(), true);
        assert_eq!(caller(&["10.0.0.0/8"], "10.1.2.3", &[]), shared);
        for forwarded in ["", "unknown", "198.51.100.4, unknown", "10.0.0.9"] {
            assert_eq!(via(&["10.0.0.0/8"], "10.1.2.3", forwarded), shared);
        }
    }

    #[test]
    fn with_no_proxy_named_only_a_local_address_that_forwards_is_one() {
        let forwarded = [("Forwarded", "for=198.51.100.4")];
        assert_eq!(caller(&[], "::1", &forwarded), ("::1".to_owned(), true));
        assert!(via(&[], "172.17.0.1", "198.51.100.4").1);
        assert!(!caller(&[], "192.168.1.5", &[]).1);
        let outside = ("198.51.100.9".to_owned(), false);
        assert_eq!(via(&[], "198.51.100.9", "203.0.113.1"), outside);
        assert_eq!(via(&[], "", "203.0.113.1"), (String::new(), false));
    }

    #[test]
    fn a_network_that_is_not_one_is_refused() {
        for bad in [
            "",
            "proxy",
            "10.0.0.0/33",
            "10.0.0.0/",
            "10.0.0.0/+8",
            "10.0.0.0/8/8",
            "10.0.0/8",
            "::/129",
            "::1/x",
        ] {
            assert!(TrustedProxies::new(&[bad]).is_err(), "{bad}");
        }
    }
}

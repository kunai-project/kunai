use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{IpProto, IpType, SaFamily, SockAddr, SockType, SocketInfo};

impl From<SockAddr> for IpAddr {
    fn from(value: SockAddr) -> Self {
        match value.ty {
            IpType::V4 => IpAddr::V4(Ipv4Addr::from(value.data[0])),
            // dual-stack sockets talking to IPv4 peers hold mapped addresses (::ffff:a.b.c.d)
            IpType::V6 => IpAddr::V6(Ipv6Addr::from(value.ip())).to_canonical(),
        }
    }
}

impl SocketInfo {
    pub fn type_to_string(&self) -> Cow<'static, str> {
        SockType::try_from_uint(self.ty)
            .map(|t| t.as_str().into())
            .unwrap_or_else(|_| format!("unknown({})", self.ty).into())
    }

    pub fn domain_to_string(&self) -> Cow<'static, str> {
        SaFamily::try_from_uint(self.domain)
            .map(|sa| sa.as_str().into())
            .unwrap_or_else(|_| format!("unknown({})", self.domain).into())
    }

    pub fn proto_to_string(&self) -> Cow<'static, str> {
        IpProto::try_from_uint(self.proto)
            .map(|p| p.as_str().into())
            .unwrap_or_else(|_| format!("unknown({})", self.proto).into())
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::SockAddr;

    // the kernel stores IPv6 address bytes in network order, copied as-is into the words
    fn v6_sock_addr(ip: Ipv6Addr) -> SockAddr {
        let mut words = [0u32; 4];
        let octets = ip.octets();
        let (chunks, _) = octets.as_chunks::<4>();
        for (word, bytes) in words.iter_mut().zip(chunks) {
            *word = u32::from_ne_bytes(*bytes);
        }
        SockAddr::new_v6_from_be(words, 0)
    }

    #[test]
    fn v4_mapped_address_converts_to_ipv4() {
        let mapped: Ipv6Addr = "::ffff:192.0.2.1".parse().unwrap();

        assert_eq!(
            IpAddr::from(v6_sock_addr(mapped)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
        );
    }

    #[test]
    fn ipv6_loopback_stays_ipv6() {
        assert_eq!(
            IpAddr::from(v6_sock_addr(Ipv6Addr::LOCALHOST)),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );
    }
}

use crate::co_re::core_read_kernel;
use crate::co_re::iphdr;
use crate::co_re::ipv6hdr;
use crate::co_re::sk_buff;
use crate::co_re::sock_common;
use crate::co_re::sockaddr;
use crate::co_re::sockaddr_in;
use crate::co_re::sockaddr_in6;
use crate::co_re::udphdr;
use crate::consts::*;

use super::{Error, SockAddr, SocketInfo};

const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;

impl SockAddr {
    /// Source address of a received UDP packet, read from its IP and UDP headers.
    #[inline(always)]
    pub unsafe fn src_from_udp_skb(skb: sk_buff) -> Result<Self, Error> {
        unsafe {
            let protocol = skb.protocol().ok_or(Error::SkbMemberMissing)?;
            let ip_header = skb.network_header_ptr().ok_or(Error::SkbMemberMissing)?;
            let udp_header = skb.transport_header_ptr().ok_or(Error::SkbMemberMissing)?;

            let udp_header = udphdr::from_ptr(udp_header as *const _);
            let port = udp_header.source().ok_or(Error::SkbHeaderRead)?.to_be();

            match u16::from_be(protocol) {
                ETH_P_IP => {
                    let ip_header = iphdr::from_ptr(ip_header as *const _);
                    let addr = ip_header.saddr().ok_or(Error::SkbHeaderRead)?.to_be();
                    Ok(SockAddr::new_v4_from_be(addr, port))
                }
                ETH_P_IPV6 => {
                    let ip_header = ipv6hdr::from_ptr(ip_header as *const _);
                    let addr = ip_header
                        .saddr()
                        .and_then(|in6| in6.addr32())
                        .ok_or(Error::SkbHeaderRead)?;
                    Ok(SockAddr::new_v6_from_be(addr, port))
                }
                _ => Err(Error::UnsupportedSkbProtocol),
            }
        }
    }

    #[inline(always)]
    pub unsafe fn from_sockaddr(sa: sockaddr) -> Result<Self, Error> {
        unsafe {
            let sa_family = sa.sa_family().ok_or(Error::SaFamilyMissing)?;

            match sa_family {
                AF_INET => {
                    let sa_in = sockaddr_in::from(sa);

                    let addr = sa_in.s_addr().ok_or(Error::SaInAddrMissing)?.to_be();
                    let port = sa_in.sin_port().ok_or(Error::SaInPortMissing)?.to_be();

                    Ok(SockAddr::new_v4_from_be(addr, port))
                }
                AF_INET6 => {
                    let sa_in6 = sockaddr_in6::from(sa);

                    let addr = sa_in6
                        .sin6_addr()
                        .and_then(|in6| in6.addr32())
                        .ok_or(Error::SaIn6AddrMissing)?;
                    let port = sa_in6.sin6_port().ok_or(Error::SaIn6PortMissing)?.to_be();

                    Ok(SockAddr::new_v6_from_be(addr, port))
                }
                _ => Err(Error::UnsupportedSaFamily),
            }
        }
    }

    #[inline(always)]
    pub unsafe fn dst_from_sock_common(sk: sock_common) -> Result<Self, Error> {
        unsafe {
            let sa_family = sk.skc_family().ok_or(Error::SkcFamilyMissing)? as u32;
            let dport = sk.skc_dport().ok_or(Error::SkcPortPairMissing)?.to_be();

            match sa_family {
                AF_INET => Ok(SockAddr::new_v4_from_be(
                    sk.skc_daddr().ok_or(Error::SkcAddrPairMissing)?.to_be(),
                    dport,
                )),
                AF_INET6 => Ok(SockAddr::new_v6_from_be(
                    sk.skc_v6_daddr()
                        .and_then(|in6| in6.addr32())
                        .ok_or(Error::SkcV6daddrMissing)?,
                    dport,
                )),
                _ => Err(Error::UnsupportedSaFamily),
            }
        }
    }

    #[inline(always)]
    pub unsafe fn src_from_sock_common(sk: sock_common) -> Result<Self, Error> {
        unsafe {
            let sa_family = sk.skc_family().ok_or(Error::SkcFamilyMissing)? as u32;
            // skc_num is already in the good endianess
            // https://elixir.bootlin.com/linux/v6.12.6/source/include/net/sock.h#L167
            let sport = sk.skc_num().ok_or(Error::SkcPortPairMissing)?;

            match sa_family {
                AF_INET => Ok(SockAddr::new_v4_from_be(
                    sk.skc_rcv_saddr()
                        .map(u32::to_be)
                        .ok_or(Error::SkcAddrPairMissing)?,
                    sport,
                )),
                AF_INET6 => Ok(SockAddr::new_v6_from_be(
                    sk.skc_v6_rcv_saddr()
                        .and_then(|in6| in6.addr32())
                        .ok_or(Error::SkcV6daddrMissing)?,
                    sport,
                )),
                _ => Err(Error::UnsupportedSaFamily),
            }
        }
    }
}

impl TryFrom<crate::co_re::sock> for SocketInfo {
    type Error = Error;

    #[inline(always)]
    fn try_from(s: crate::co_re::sock) -> Result<Self, Self::Error> {
        unsafe {
            let ty = core_read_kernel!(s, sk_type).ok_or(Error::SkTypeMissing)?;
            let domain =
                core_read_kernel!(s, sk_common, skc_family).ok_or(Error::SkcFamilyMissing)?;
            let proto = core_read_kernel!(s, sk_protocol).ok_or(Error::SkProtocolMissing)?;
            Ok(Self { domain, ty, proto })
        }
    }
}

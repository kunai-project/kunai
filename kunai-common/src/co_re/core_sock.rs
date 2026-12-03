use aya_ebpf::cty::c_void;
use aya_ebpf::helpers::{bpf_probe_read_kernel_buf, bpf_probe_read_user_buf};
use core::ffi::c_char;

use super::bindings::{self, *};
use super::{CoRe, bio_vec, iov_iter, iovec, page, rust_shim_kernel_impl, rust_shim_user_impl};

#[allow(non_camel_case_types)]
pub type in6_addr = CoRe<bindings::in6_addr>;

impl in6_addr {
    rust_shim_kernel_impl!(pub(self), in6_addr, u6_addr8, *mut u8);
    rust_shim_user_impl!(pub(self), in6_addr, u6_addr8, *mut u8);

    #[inline(always)]
    pub unsafe fn addr8(&self) -> Option<[u8; 16]> {
        unsafe {
            let mut addr = [0u8; 16];
            bpf_probe_read_kernel_buf(self.u6_addr8()?, addr.as_mut_slice()).ok()?;
            Some(addr)
        }
    }

    #[inline(always)]
    pub unsafe fn addr16(&self) -> Option<[u16; 8]> {
        unsafe {
            let addr = self.addr8()?;
            Some(core::mem::transmute::<[u8; 16], [u16; 8]>(addr))
        }
    }

    #[inline(always)]
    pub unsafe fn addr32(&self) -> Option<[u32; 4]> {
        unsafe {
            let addr = self.addr8()?;
            let o = core::mem::transmute::<[u8; 16], [u32; 4]>(addr);
            Some(o)
        }
    }

    #[inline(always)]
    pub unsafe fn addr8_user(&self) -> Option<[u8; 16]> {
        unsafe {
            let mut addr = [0u8; 16];
            bpf_probe_read_user_buf(self.u6_addr8_user()?, addr.as_mut_slice()).ok()?;
            Some(addr)
        }
    }

    #[inline(always)]
    pub unsafe fn addr16_user(&self) -> Option<[u16; 8]> {
        unsafe {
            let addr = self.addr8_user()?;
            Some(core::mem::transmute::<[u8; 16], [u16; 8]>(addr))
        }
    }

    #[inline(always)]
    pub unsafe fn addr32_user(&self) -> Option<[u32; 4]> {
        unsafe {
            let addr = self.addr8_user()?;
            Some(core::mem::transmute::<[u8; 16], [u32; 4]>(addr))
        }
    }
}

#[allow(non_camel_case_types)]
pub type socket = CoRe<bindings::socket>;

impl socket {
    rust_shim_kernel_impl!(pub, socket, sk, sock);
}

// this is used for older kernels < 5.6
// where sk_protocol is a bitfield
#[allow(non_camel_case_types)]
type sock___pre_5_6 = CoRe<bindings::sock___pre_5_6>;

impl sock___pre_5_6 {
    rust_shim_kernel_impl!(pub(self), sock___pre_5_6, sk_protocol, u8);
}

#[allow(non_camel_case_types)]
pub type sock = CoRe<bindings::sock>;

impl sock {
    rust_shim_kernel_impl!(pub, sk_common, sock, __sk_common, sock_common);
    rust_shim_kernel_impl!(pub, sock, sk_type, u16);
    // for kernels >= 5.6
    rust_shim_kernel_impl!(pub(self), _sk_protocol, sock, sk_protocol, u16);

    // for any kernel
    pub unsafe fn sk_protocol(&self) -> Option<u16> {
        unsafe {
            let os = sock___pre_5_6::from_ptr(self.as_ptr() as *const bindings::sock___pre_5_6);
            os.sk_protocol()
                .map(u16::from)
                .or_else(|| self._sk_protocol())
        }
    }

    rust_shim_kernel_impl!(pub, sock, sk_receive_queue, sk_buff_head);

    /// Equivalent of the kernel's `tcp_sk()`, only valid on a TCP socket.
    #[inline(always)]
    pub fn as_tcp_sock(&self) -> tcp_sock {
        tcp_sock::from_ptr(self.as_ptr() as *const _)
    }
}

#[allow(non_camel_case_types)]
pub type tcp_sock = CoRe<bindings::tcp_sock>;

impl tcp_sock {
    rust_shim_kernel_impl!(pub, tcp_sock, copied_seq, u32);
    rust_shim_kernel_impl!(pub, tcp_sock, rcv_nxt, u32);
    rust_shim_kernel_impl!(pub, tcp_sock, bytes_received, u64);
}

#[allow(non_camel_case_types)]
pub type tcp_skb_cb = CoRe<bindings::tcp_skb_cb>;

impl tcp_skb_cb {
    rust_shim_kernel_impl!(pub, tcp_skb_cb, seq, u32);
    rust_shim_kernel_impl!(pub, tcp_skb_cb, tcp_flags, u16);
}

#[allow(non_camel_case_types)]
pub type sock_common = CoRe<bindings::sock_common>;

#[repr(C)]
#[allow(non_camel_case_types)]
struct skc_addrpair {
    skc_daddr: u32,
    skc_rcv_saddr: u32,
}

#[repr(C)]
#[allow(non_camel_case_types)]
struct skc_portpair {
    skc_dport: u16,
    skc_num: u16,
}

impl sock_common {
    rust_shim_kernel_impl!(pub, sock_common, skc_family, u16);
    rust_shim_kernel_impl!(pub, sock_common, skc_addrpair, u64);

    #[inline(always)]
    pub unsafe fn skc_daddr(&self) -> Option<u32> {
        unsafe {
            let addrpair: skc_addrpair = core::mem::transmute(self.skc_addrpair()?);
            Some(addrpair.skc_daddr)
        }
    }

    #[inline(always)]
    pub unsafe fn skc_rcv_saddr(&self) -> Option<u32> {
        unsafe {
            let addrpair: skc_addrpair = core::mem::transmute(self.skc_addrpair()?);
            Some(addrpair.skc_rcv_saddr)
        }
    }

    rust_shim_kernel_impl!(pub, sock_common, skc_portpair, u32);

    #[inline(always)]
    pub unsafe fn skc_dport(&self) -> Option<u16> {
        unsafe {
            let portpair: skc_portpair = core::mem::transmute(self.skc_portpair()?);
            Some(portpair.skc_dport)
        }
    }

    #[inline(always)]
    pub unsafe fn skc_num(&self) -> Option<u16> {
        unsafe {
            let portpair: skc_portpair = core::mem::transmute(self.skc_portpair()?);
            Some(portpair.skc_num)
        }
    }

    rust_shim_kernel_impl!(pub, sock_common, skc_v6_daddr, in6_addr);
    rust_shim_kernel_impl!(pub, sock_common, skc_v6_rcv_saddr, in6_addr);
}

#[allow(non_camel_case_types)]
pub type msghdr = CoRe<bindings::msghdr>;

impl msghdr {
    rust_shim_kernel_impl!(pub, msghdr, msg_name, *mut c_void);
    rust_shim_kernel_impl!(pub, msghdr, msg_iter, iov_iter);

    pub unsafe fn sockaddr(&self) -> Option<sockaddr> {
        unsafe {
            if let Some(msg_name) = self.msg_name()
                && !msg_name.is_null()
            {
                return Some(sockaddr::from_ptr(msg_name as *const _));
            }
            None
        }
    }

    pub unsafe fn has_msg_name(&self) -> bool {
        unsafe { self.msg_name().map(|n| !n.is_null()).unwrap_or(false) }
    }
}

#[allow(non_camel_case_types)]
pub type sk_buff = CoRe<bindings::sk_buff>;

impl sk_buff {
    rust_shim_kernel_impl!(pub, sk_buff, sk, sock);
    rust_shim_kernel_impl!(pub(self), _cb, sk_buff, cb, *mut c_char);
    rust_shim_kernel_impl!(pub, sk_buff, len, u32);
    rust_shim_kernel_impl!(pub, sk_buff, data_len, u32);
    rust_shim_kernel_impl!(pub, sk_buff, transport_header, u16);
    rust_shim_kernel_impl!(pub, sk_buff, network_header, u16);
    rust_shim_kernel_impl!(pub, sk_buff, protocol, u16);
    rust_shim_kernel_impl!(pub, sk_buff, end, u32);
    rust_shim_kernel_impl!(pub, sk_buff, head, *mut u8);
    rust_shim_kernel_impl!(pub, sk_buff, data, *mut u8);

    /// Equivalent of the kernel's `TCP_SKB_CB()`, only valid on a TCP skb.
    #[inline(always)]
    pub unsafe fn tcp_cb(&self) -> Option<tcp_skb_cb> {
        unsafe { Some(tcp_skb_cb::from_ptr(self._cb()? as *const _)) }
    }

    /// Size of the data stored in the skb head, the rest is in fragments.
    #[inline(always)]
    pub unsafe fn headlen(&self) -> Option<u32> {
        unsafe { self.len()?.checked_sub(self.data_len()?) }
    }

    #[inline(always)]
    pub unsafe fn network_header_ptr(&self) -> Option<*const u8> {
        unsafe {
            Some(
                self.head()?
                    .wrapping_add(self.network_header()? as usize)
                    .cast_const(),
            )
        }
    }

    #[inline(always)]
    pub unsafe fn transport_header_ptr(&self) -> Option<*const u8> {
        unsafe {
            Some(
                self.head()?
                    .wrapping_add(self.transport_header()? as usize)
                    .cast_const(),
            )
        }
    }

    /// Equivalent of the kernel's `skb_shinfo()` on 64-bit kernels,
    /// where `end` is an offset from `head`.
    #[inline(always)]
    pub unsafe fn shinfo(&self) -> Option<skb_shared_info> {
        unsafe {
            let shinfo = self.head()?.wrapping_add(self.end()? as usize);
            Some(skb_shared_info::from_ptr(shinfo as *const _))
        }
    }
}

// skb_shared_info.frags holds struct bio_vec before 6.9
#[allow(non_camel_case_types)]
type skb_shared_info___pre_6_9 = CoRe<bindings::skb_shared_info___pre_6_9>;

impl skb_shared_info___pre_6_9 {
    rust_shim_kernel_impl!(pub(self), skb_shared_info___pre_6_9, frags, bio_vec);
}

#[allow(non_camel_case_types)]
pub type skb_shared_info = CoRe<bindings::skb_shared_info>;

impl skb_shared_info {
    rust_shim_kernel_impl!(pub, skb_shared_info, nr_frags, u8);
    rust_shim_kernel_impl!(pub(self), _frags, skb_shared_info, frags, skb_frag);

    /// Pointer to the first fragment.
    #[inline(always)]
    pub unsafe fn frags(&self) -> Option<skb_frag> {
        unsafe {
            self._frags().or_else(|| {
                let old = skb_shared_info___pre_6_9::from_ptr(self.as_ptr() as *const _);
                old.frags()
                    .map(|bvec| skb_frag::from_ptr(bvec.as_ptr() as *const _))
            })
        }
    }
}

/// Set in a `netmem_ref` that is not a `struct page` (devmem, io_uring zero-copy).
const NET_IOV: u64 = 0x01;

#[allow(non_camel_case_types)]
pub type skb_frag = CoRe<bindings::skb_frag>;

impl skb_frag {
    rust_shim_kernel_impl!(pub(self), _netmem, skb_frag, netmem, u64);
    rust_shim_kernel_impl!(pub(self), _len, skb_frag, len, u32);
    rust_shim_kernel_impl!(pub(self), _offset, skb_frag, offset, u32);

    #[inline(always)]
    pub unsafe fn get(&self, i: usize) -> Self {
        unsafe { self.as_ptr().add(i).into() }
    }

    // struct skb_frag only exists since 6.9, before fragments are struct bio_vec
    #[inline(always)]
    fn as_bio_vec(&self) -> bio_vec {
        bio_vec::from_ptr(self.as_ptr() as *const _)
    }

    /// The page holding the fragment, `None` for memory that is not a page.
    #[inline(always)]
    pub unsafe fn page(&self) -> Option<page> {
        unsafe {
            let Some(netmem) = self._netmem() else {
                return self.as_bio_vec().bv_page();
            };
            if netmem & NET_IOV != 0 {
                return None;
            }
            Some(page::from_ptr(netmem as *const _))
        }
    }

    #[inline(always)]
    #[allow(clippy::len_without_is_empty)]
    pub unsafe fn len(&self) -> Option<u32> {
        unsafe { self._len().or_else(|| self.as_bio_vec().bv_len()) }
    }

    #[inline(always)]
    pub unsafe fn offset(&self) -> Option<u32> {
        unsafe { self._offset().or_else(|| self.as_bio_vec().bv_offset()) }
    }
}

#[allow(non_camel_case_types)]
pub type sk_buff_list = CoRe<bindings::sk_buff_list>;

impl sk_buff_list {
    rust_shim_kernel_impl!(pub, sk_buff_list, next, sk_buff);
    rust_shim_kernel_impl!(pub, sk_buff_list, prev, sk_buff);
}

#[allow(non_camel_case_types)]
pub type sk_buff_head = CoRe<bindings::sk_buff_head>;

impl sk_buff_head {
    rust_shim_kernel_impl!(pub(self), _next, sk_buff_head, next, sk_buff);
    rust_shim_kernel_impl!(pub(self), _prev, sk_buff_head, prev, sk_buff);
    rust_shim_kernel_impl!(pub(self), _list, sk_buff_head, list, sk_buff_list);

    // depending on the kernel version next might be wrapped inside a list struct
    // we handle that case here.
    #[inline(always)]
    pub unsafe fn next(&self) -> Option<sk_buff> {
        unsafe {
            if let Some(next) = self._next() {
                return Some(next);
            }
            if let Some(list) = self._list() {
                return list.next();
            }
            None
        }
    }
}

#[allow(non_camel_case_types)]
pub type user_msghdr = CoRe<bindings::user_msghdr>;

impl user_msghdr {
    rust_shim_user_impl!(pub, user_msghdr, msg_name, *mut c_void);
    rust_shim_user_impl!(pub, user_msghdr, msg_iov, iovec);
    rust_shim_user_impl!(pub, user_msghdr, msg_iovlen, u64);
}

#[allow(non_camel_case_types)]
pub type sockaddr = CoRe<bindings::sockaddr>;

impl sockaddr {
    rust_shim_kernel_impl!(pub, sockaddr, sa_family, u32);
    rust_shim_user_impl!(pub, sockaddr, sa_family, u32);
}

#[allow(non_camel_case_types)]
pub type sockaddr_in = CoRe<bindings::sockaddr_in>;

impl From<sockaddr> for sockaddr_in {
    #[inline(always)]
    fn from(value: sockaddr) -> Self {
        Self::from_ptr(value.as_ptr() as *const _)
    }
}

impl sockaddr_in {
    rust_shim_kernel_impl!(pub, sockaddr_in, sin_family, u32);
    rust_shim_user_impl!(pub, sockaddr_in, sin_family, u32);

    rust_shim_kernel_impl!(pub, sockaddr_in, sin_port, u16);
    rust_shim_user_impl!(pub, sockaddr_in, sin_port, u16);

    rust_shim_kernel_impl!(pub, sockaddr_in, s_addr, u32);
    rust_shim_user_impl!(pub, sockaddr_in, s_addr, u32);
}

#[allow(non_camel_case_types)]
pub type sockaddr_in6 = CoRe<bindings::sockaddr_in6>;

impl From<sockaddr> for sockaddr_in6 {
    fn from(value: sockaddr) -> Self {
        Self::from_ptr(value.as_ptr() as *const _)
    }
}

impl sockaddr_in6 {
    rust_shim_kernel_impl!(pub, sockaddr_in6, sin6_family, u32);
    rust_shim_user_impl!(pub, sockaddr_in6, sin6_family, u32);

    rust_shim_kernel_impl!(pub, sockaddr_in6, sin6_port, u16);
    rust_shim_user_impl!(pub, sockaddr_in6, sin6_port, u16);

    rust_shim_kernel_impl!(pub, sockaddr_in6, sin6_addr, in6_addr);
    rust_shim_user_impl!(pub, sockaddr_in6, sin6_addr, in6_addr);
}

#[allow(non_camel_case_types)]
pub type iphdr = CoRe<bindings::iphdr>;

impl iphdr {
    rust_shim_kernel_impl!(pub, iphdr, saddr, u32);
}

#[allow(non_camel_case_types)]
pub type ipv6hdr = CoRe<bindings::ipv6hdr>;

impl ipv6hdr {
    rust_shim_kernel_impl!(pub, ipv6hdr, saddr, in6_addr);
}

#[allow(non_camel_case_types)]
pub type udphdr = CoRe<bindings::udphdr>;

impl udphdr {
    rust_shim_kernel_impl!(pub, udphdr, source, u16);
}

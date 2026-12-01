use core::cmp::{max, min};
use core::ffi::c_void;

use crate::co_re::{bio_vec, iov_iter, iovec, page, sk_buff};
use crate::utils::verifier_clamp;
use aya_ebpf::check_bounds_signed;
use aya_ebpf::helpers::{generated, *};

use super::{Buffer, Error};

impl<const N: usize> Buffer<N> {
    #[inline(always)]
    pub unsafe fn fill_from_iov_iter<const MAX_NR_SEGS: usize>(
        &mut self,
        iter: iov_iter,
    ) -> Result<(), Error> {
        unsafe {
            let nr_segs = iter.nr_segs().ok_or(Error::NrSegsMissing)? as usize;

            // in case we are iterating over a ubuf
            if iter.is_iter_ubuf() {
                let ubuf = iter.ubuf().ok_or(Error::UbufMissing)?;
                let count = iter.count().ok_or(Error::CountMissing)?;
                // ubuf is in userland so we need to read it accordingly
                self.read_user_at(ubuf, count as u32)?;
            } else if iter.is_iter_iovec() {
                let iov = iter.iov().ok_or(Error::IovMissing)?;

                if iov.is_null() {
                    return Err(Error::IovNull);
                }

                // we put a threshold to nr_segs (that can be fixed from call site)
                for i in 0..MAX_NR_SEGS {
                    if self.is_full() || i >= nr_segs {
                        break;
                    }
                    self.append_iov(iov.get(i))?;
                }
            } else if iter.is_iter_bvec() {
                let bvec = iter.bvec().ok_or(Error::BvecMissing)?;

                for i in 0..MAX_NR_SEGS {
                    if self.is_full() || i >= nr_segs {
                        break;
                    }
                    self.append_bio_vec(bvec.get(i))?;
                }
            } else {
                return Err(Error::UnimplementedIter);
            }

            Ok(())
        }
    }

    #[inline(always)]
    unsafe fn append_iov(&mut self, iov: iovec) -> Result<(), Error> {
        unsafe {
            let iov_len = iov.iov_len().ok_or(Error::IovLenMissing)?;
            let iov_base = iov.iov_base().ok_or(Error::IovBaseMissing)?;

            let size = min(iov_len as i64, self.space_left() as i64);

            // verifier massage: offset can never be greater than buf capacity
            let offset = verifier_clamp(self.len() as i64, 0, N as i64) as usize;

            if let Some(dst) = self.buf.get_mut(offset..N).map(|d| d.as_mut_ptr()) {
                if generated::bpf_probe_read_user(
                    dst as *mut _,
                    verifier_clamp(size, 0, N as i64) as u32,
                    iov_base as *const _,
                ) < 0
                {
                    return Err(Error::FailedToReadIovec);
                }

                self.len += size as usize;
            }
            Ok(())
        }
    }

    #[inline(always)]
    unsafe fn append_bio_vec(&mut self, bvec: bio_vec) -> Result<(), Error> {
        unsafe {
            let page = bvec.bv_page().ok_or(Error::BvecPageMissing)?;
            let bv_offset = bvec.bv_offset().ok_or(Error::BvecOffsetMissing)?;
            let bv_len = bvec.bv_len().ok_or(Error::BvecLenMissing)?;

            self.append_page(page, bv_offset, bv_len)
        }
    }

    #[inline(always)]
    unsafe fn append_page(&mut self, page: page, offset: u32, len: u32) -> Result<(), Error> {
        unsafe {
            let data = if let Some(pa) = page.page_to_virt() {
                if pa.is_null() {
                    return Err(Error::PageNullBase);
                }
                pa.byte_offset(offset as isize)
            } else {
                return Err(Error::UnsupportedArch);
            };

            self.append_kernel(data, len)
        }
    }

    #[inline(always)]
    unsafe fn append_kernel(&mut self, data: *const c_void, len: u32) -> Result<(), Error> {
        unsafe {
            let size = min(self.space_left() as i64, len as i64);

            let dst_offset = verifier_clamp(self.len() as i64, 0, N as i64) as usize;

            if let Some(dst) = self.buf.get_mut(dst_offset..N).map(|d| d.as_mut_ptr()) {
                if generated::bpf_probe_read_kernel(
                    dst as *mut _,
                    verifier_clamp(size, 0, N as i64) as u32,
                    data,
                ) < 0
                {
                    return Err(Error::FailedToReadPage);
                }

                self.len += size as usize;
            }
            Ok(())
        }
    }

    /// Appends `len` bytes of `skb` starting `offset` bytes after `skb->data`:
    /// from the head, then from up to `MAX_FRAGS` page fragments, so the
    /// result is a contiguous prefix of the requested bytes. Packets chained
    /// in `frag_list` are not read.
    #[inline(always)]
    pub unsafe fn fill_from_skb<const MAX_FRAGS: usize>(
        &mut self,
        skb: sk_buff,
        offset: u32,
        len: u32,
    ) -> Result<(), Error> {
        unsafe {
            let end = offset.saturating_add(len);
            let data = skb.data().ok_or(Error::SkbMemberMissing)?;
            let headlen = skb.headlen().ok_or(Error::SkbMemberMissing)?;
            if offset < headlen {
                let head_part = data.wrapping_add(offset as usize);
                self.append_kernel(head_part as *const _, min(headlen, end) - offset)?;
            }

            let shinfo = skb.shinfo().ok_or(Error::SkbMemberMissing)?;
            let nr_frags = shinfo.nr_frags().ok_or(Error::SkbMemberMissing)? as usize;
            let frags = shinfo.frags().ok_or(Error::SkbMemberMissing)?;

            let mut frag_start = headlen;
            for i in 0..MAX_FRAGS {
                if self.is_full() || i >= nr_frags || frag_start >= end {
                    break;
                }
                let frag = frags.get(i);
                let frag_len = frag.len().ok_or(Error::SkbFragMemberMissing)?;
                let frag_end = frag_start.saturating_add(frag_len);
                if frag_end > offset {
                    let start = max(offset, frag_start);
                    let page = frag.page().ok_or(Error::SkbFragMemberMissing)?;
                    let page_offset = frag.offset().ok_or(Error::SkbFragMemberMissing)?;
                    self.append_page(
                        page,
                        page_offset + (start - frag_start),
                        min(frag_end, end) - start,
                    )?;
                }
                frag_start = frag_end;
            }

            Ok(())
        }
    }

    #[inline(always)]
    pub unsafe fn read_kernel_str<P>(&mut self, src: *const P) -> Result<(), Error> {
        unsafe {
            bpf_probe_read_kernel_str_bytes(src as *const _, &mut self.buf)
                .map_err(|_| Error::FailedToRead)?;
            Ok(())
        }
    }

    #[inline(always)]
    pub unsafe fn read_user_at<P>(&mut self, from: *const P, size: u32) -> Result<(), Error> {
        unsafe {
            let size = (size as i64).clamp(0, N as i64);

            if check_bounds_signed(size, 0, N as i64) {
                let ret = generated::bpf_probe_read_user(
                    self.buf.as_mut_ptr() as *mut _,
                    size as u32,
                    from as *const _,
                );
                if ret != 0 {
                    return Err(Error::FailedToRead);
                }
            }

            self.len = size as usize;
            Ok(())
        }
    }

    #[inline(always)]
    pub unsafe fn read_kernel_at<P>(&mut self, from: *const P, size: u32) -> Result<(), Error> {
        unsafe {
            let size = (size as i64).clamp(0, N as i64);

            if check_bounds_signed(size, 0, N as i64) {
                let ret = generated::bpf_probe_read_kernel(
                    self.buf.as_mut_ptr() as *mut _,
                    size as u32,
                    from as *const _,
                );
                if ret != 0 {
                    return Err(Error::FailedToRead);
                }
            }

            self.len = size as usize;
            Ok(())
        }
    }
}

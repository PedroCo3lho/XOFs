use digest::{ExtendableOutput, Update};

use crate::Shake;

#[cfg(feature = "parallel")]
use {
    crate::SHAKE_PAD,
    digest::array::{Array, ArraySize},
    digest::typenum::Unsigned,
    keccak::{Backend, BackendClosure, Keccak, State1600},
};

#[cfg(feature = "parallel")]
struct ParStateGuard<ParSize: ArraySize>(Array<State1600, ParSize>);

#[cfg(feature = "parallel")]
impl<ParSize: ArraySize> Drop for ParStateGuard<ParSize> {
    #[inline]
    fn drop(&mut self) {
        #[cfg(feature = "zeroize")]
        {
            use digest::zeroize::Zeroize;
            // `Array`'s own impl needs a `hybrid-array` feature that `digest` does not forward.
            self.0.iter_mut().for_each(Zeroize::zeroize);
        }
    }
}

#[cfg(feature = "parallel")]
struct BlockGuard<const RATE: usize>([u8; RATE]);

#[cfg(feature = "parallel")]
impl<const RATE: usize> Drop for BlockGuard<RATE> {
    #[inline]
    fn drop(&mut self) {
        #[cfg(feature = "zeroize")]
        {
            use digest::zeroize::Zeroize;
            self.0.zeroize();
        }
    }
}

/// Absorbs each message into its own lane and squeezes one block from each, with one permutation.
#[cfg(feature = "parallel")]
fn parallel<ParSize: ArraySize, const RATE: usize>(
    par_f1600: fn(&mut Array<State1600, ParSize>),
    messages: &[&[&[u8]]],
    digests: &mut [&mut [u8]],
) {
    assert_eq!(messages.len(), ParSize::USIZE);
    assert_eq!(digests.len(), ParSize::USIZE);
    debug_assert!(single_block::<RATE>(messages, digests));

    let mut guard = ParStateGuard::<ParSize>(Default::default());

    for (lane, parts) in messages.iter().enumerate() {
        let state = &mut guard.0[lane];

        if parts.iter().all(|part| part.len() % 8 == 0) {
            let mut word = 0;
            for part in parts.iter() {
                for src in part.chunks_exact(8) {
                    let src = src.try_into().expect("chunks_exact yields 8 bytes");
                    state[word] ^= u64::from_le_bytes(src);
                    word += 1;
                }
            }
            state[word] ^= u64::from(SHAKE_PAD);
            state[RATE / 8 - 1] ^= 1 << 63;
        } else {
            let mut block = BlockGuard::<RATE>([0; RATE]);
            let mut pos = 0;
            for part in parts.iter() {
                block.0[pos..pos + part.len()].copy_from_slice(part);
                pos += part.len();
            }
            block.0[pos] ^= SHAKE_PAD;
            block.0[RATE - 1] ^= 0x80;

            let words = block.0.chunks_exact(8);
            for (word, src) in state.iter_mut().zip(words) {
                let src = src.try_into().expect("chunks_exact yields 8 bytes");
                *word ^= u64::from_le_bytes(src);
            }
        }
    }

    par_f1600(&mut guard.0);

    for (lane, digest) in digests.iter_mut().enumerate() {
        // Without `.take`, a digest longer than the rate would read the capacity.
        let rate_words = guard.0[lane].iter().take(RATE / 8);
        for (dst, word) in digest.chunks_mut(8).zip(rate_words) {
            dst.copy_from_slice(&word.to_le_bytes()[..dst.len()]);
        }
    }
}

#[cfg(feature = "parallel")]
fn single_block<const RATE: usize>(messages: &[&[&[u8]]], digests: &[&mut [u8]]) -> bool {
    messages.iter().zip(digests).all(|(parts, digest)| {
        let absorbed: usize = parts.iter().map(|part| part.len()).sum();
        absorbed < RATE && digest.len() <= RATE
    })
}

fn scalar<const RATE: usize>(messages: &[&[&[u8]]], digests: &mut [&mut [u8]]) {
    for (parts, digest) in messages.iter().zip(digests.iter_mut()) {
        let mut shake = Shake::<RATE>::default();
        for part in parts.iter() {
            shake.update(part);
        }
        shake.finalize_xof_into(digest);
    }
}

// `&mut` is invariant, so the digest slices need a lifetime of their own.
#[cfg(feature = "parallel")]
struct Closure<'a, 'o, const RATE: usize> {
    messages: &'a [&'a [&'a [u8]]],
    digests: &'a mut [&'o mut [u8]],
}

#[cfg(feature = "parallel")]
impl<const RATE: usize> BackendClosure for Closure<'_, '_, RATE> {
    #[inline(always)]
    fn call_once<B: Backend>(self) {
        let Self { messages, digests } = self;
        let par_size = B::ParSize1600::USIZE;

        // Only full chunks are shared: a partial one costs the same permutation.
        if par_size > 1 {
            let par_f1600 = B::get_par_f1600();
            let mut message_chunks = messages.chunks_exact(par_size);
            let mut digest_chunks = digests.chunks_exact_mut(par_size);

            for (m, d) in (&mut message_chunks).zip(&mut digest_chunks) {
                if single_block::<RATE>(m, d) {
                    parallel::<_, RATE>(par_f1600, m, d);
                } else {
                    scalar::<RATE>(m, d);
                }
            }

            scalar::<RATE>(message_chunks.remainder(), digest_chunks.into_remainder());
        } else {
            scalar::<RATE>(messages, digests);
        }
    }
}

impl<const RATE: usize> Shake<RATE> {
    /// Computes the digests of several independent messages, sharing permutations where it can.
    ///
    /// `messages[i]` is one message given as parts, absorbed in order as successive
    /// [`Update::update`] calls would be, and `digests[i]` receives its SHAKE output of
    /// `digests[i].len()` bytes.
    ///
    /// With the `parallel` feature, messages that need a single permutation share it when the
    /// Keccak backend permutes several states at once. The output is the same either way.
    ///
    /// ```
    /// use shake::{Shake128, ExtendableOutput, Update};
    ///
    /// let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    /// Shake128::multi_digest(&[&[b"first"], &[b"second"]], &mut [&mut a, &mut b]);
    ///
    /// let mut want = [0u8; 32];
    /// let mut h = Shake128::default();
    /// h.update(b"first");
    /// h.finalize_xof_into(&mut want);
    /// assert_eq!(a, want);
    /// ```
    ///
    /// # Panics
    /// If `messages` and `digests` have different lengths.
    pub fn multi_digest(messages: &[&[&[u8]]], digests: &mut [&mut [u8]]) {
        const { assert!(matches!(RATE, 136 | 168)) }
        assert_eq!(
            messages.len(),
            digests.len(),
            "multi_digest needs one digest per message"
        );

        #[cfg(feature = "parallel")]
        Keccak::new().with_backend(Closure::<RATE> { messages, digests });
        #[cfg(not(feature = "parallel"))]
        scalar::<RATE>(messages, digests);
    }
}

#[cfg(test)]
mod tests {
    use super::scalar;
    use crate::Shake;

    #[cfg(feature = "parallel")]
    use {
        super::parallel,
        digest::array::{Array, ArraySize},
        digest::typenum::{U2, U4, U8},
        keccak::{Backend, BackendClosure, Keccak, State1600},
    };

    const SHAKE128: usize = 168;
    const SHAKE256: usize = 136;

    #[cfg(feature = "parallel")]
    fn ref_par<B: Backend, ParSize: ArraySize>(par_state: &mut Array<State1600, ParSize>) {
        par_state.iter_mut().for_each(B::get_f1600());
    }

    #[cfg(feature = "parallel")]
    fn compare<ParSize: ArraySize, const RATE: usize>(
        par_f1600: fn(&mut Array<State1600, ParSize>),
        message: &[u8],
        out_len: usize,
    ) {
        let n = ParSize::USIZE;
        let len = message.len();

        let mut bodies = [[0u8; SHAKE128]; 8];
        for (i, body) in bodies.iter_mut().enumerate() {
            for (dst, src) in body[..len].iter_mut().zip(message) {
                *dst = src ^ i.to_le_bytes()[0];
            }
        }
        let held: [[&[u8]; 1]; 8] = core::array::from_fn(|i| [&bodies[i][..len]]);
        let msgs: [&[&[u8]]; 8] = core::array::from_fn(|i| &held[i][..]);

        let mut got = [[0u8; 200]; 8];
        let mut want = [[0u8; 200]; 8];
        parallel::<ParSize, RATE>(
            par_f1600,
            &msgs[..n],
            &mut got.each_mut().map(|b| &mut b[..out_len])[..n],
        );
        scalar::<RATE>(
            &msgs[..n],
            &mut want.each_mut().map(|b| &mut b[..out_len])[..n],
        );
        assert_eq!(got[..n], want[..n]);
    }

    #[cfg(feature = "parallel")]
    fn boundaries<ParSize: ArraySize, const RATE: usize>(
        par_f1600: fn(&mut Array<State1600, ParSize>),
    ) {
        let filler = [0xA5u8; SHAKE128];
        compare::<ParSize, RATE>(par_f1600, &[0x5A; 32], 32);
        compare::<ParSize, RATE>(par_f1600, &filler[..RATE - 1], 32);
        compare::<ParSize, RATE>(par_f1600, &filler[..RATE - 8], 32);
        compare::<ParSize, RATE>(par_f1600, &[0x5A; 32], RATE);
    }

    fn check<const RATE: usize>(messages: &[&[&[u8]]], out_len: usize) {
        let n = messages.len();
        let mut got = [[0u8; 200]; 8];
        let mut want = [[0u8; 200]; 8];
        Shake::<RATE>::multi_digest(
            messages,
            &mut got.each_mut().map(|b| &mut b[..out_len])[..n],
        );
        scalar::<RATE>(
            messages,
            &mut want.each_mut().map(|b| &mut b[..out_len])[..n],
        );
        assert_eq!(got[..n], want[..n]);
    }

    #[cfg(feature = "parallel")]
    #[test]
    fn shared_kernel_at_every_width() {
        struct Closure;

        impl BackendClosure for Closure {
            fn call_once<B: Backend>(self) {
                boundaries::<U2, SHAKE128>(ref_par::<B, U2>);
                boundaries::<U2, SHAKE256>(ref_par::<B, U2>);
                boundaries::<U4, SHAKE128>(ref_par::<B, U4>);
                boundaries::<U4, SHAKE256>(ref_par::<B, U4>);
                boundaries::<U8, SHAKE128>(ref_par::<B, U8>);
                boundaries::<U8, SHAKE256>(ref_par::<B, U8>);
            }
        }

        Keccak::new().with_backend(Closure);
    }

    #[cfg(feature = "parallel")]
    #[test]
    fn shared_kernel_at_backend_width() {
        struct Closure;

        impl BackendClosure for Closure {
            fn call_once<B: Backend>(self) {
                boundaries::<B::ParSize1600, SHAKE128>(B::get_par_f1600());
                boundaries::<B::ParSize1600, SHAKE256>(B::get_par_f1600());
            }
        }

        Keccak::new().with_backend(Closure);
    }

    #[test]
    fn matches_the_sponge() {
        let pair: &[&[&[u8]]] = &[&[b"01234567"], &[b"89abcdef"]];
        for out_len in [1, 7, 8, 32, 33] {
            check::<SHAKE128>(pair, out_len);
            check::<SHAKE256>(pair, out_len);
        }
        check::<SHAKE128>(pair, SHAKE128);
        check::<SHAKE256>(pair, SHAKE256);

        let aligned: &[&[u8]] = &[b"01234567", b"89abcdef"];
        let ragged: &[&[u8]] = &[b"0123456", b"789abcdef"];
        check::<SHAKE128>(&[aligned, ragged], 32);
        check::<SHAKE256>(&[aligned, ragged], 32);

        check::<SHAKE128>(&[&[], &[b"x"]], 32);
        check::<SHAKE128>(&[&[b"a"], &[b"bb"], &[b"ccc"]], 32);
        check::<SHAKE128>(&[&[b"a"], &[b"bb"], &[b"ccc"], &[b"dddd"], &[b"eeeee"]], 32);

        check::<SHAKE128>(&[&[&[0u8; SHAKE128][..]], &[&[0u8; 8][..]]], 32);
        check::<SHAKE128>(&[&[b"x"], &[b"y"]], SHAKE128 + 1);
        check::<SHAKE256>(&[&[&[7u8; 300][..]], &[b"z".as_slice()]], 32);
    }
}

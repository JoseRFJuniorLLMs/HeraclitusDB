//! O acaso: chaves, sais, nonces e identificadores.

/// Enche `destino` com o acaso da máquina simulada e devolve `true`. Fora de uma
/// simulação não toca em nada e devolve `false`: quem pede usa o gerador
/// criptográfico do sistema.
///
/// ```ignore
/// if !mundo::acaso::encher(&mut nonce) {
///     rand::thread_rng().fill_bytes(&mut nonce);
/// }
/// ```
#[cfg(not(feature = "simulacao"))]
#[inline(always)]
pub const fn encher(_destino: &mut [u8]) -> bool {
    false
}

#[cfg(feature = "simulacao")]
pub fn encher(destino: &mut [u8]) -> bool {
    super::dentro::actual(|m| {
        m.acaso
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .encher(destino)
    })
    .is_some()
}

#[cfg(feature = "simulacao")]
pub use gerador::Acaso;

#[cfg(feature = "simulacao")]
mod gerador {
    /// xoshiro256++, semeado por splitmix64. Serve para repetir uma simulação;
    /// nunca para chaves de verdade.
    #[derive(Debug, Clone)]
    pub struct Acaso([u64; 4]);

    impl Acaso {
        pub fn novo(semente: u64) -> Self {
            let mut x = semente;
            Self(std::array::from_fn(|_| {
                x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = x;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^ (z >> 31)
            }))
        }

        /// Um gerador novo que não mexe na sequência deste além deste passo.
        pub fn ramo(&mut self) -> Self {
            Self::novo(self.u64())
        }

        pub fn u64(&mut self) -> u64 {
            let s = &mut self.0;
            let r = s[0].wrapping_add(s[3]).rotate_left(23).wrapping_add(s[0]);
            let t = s[1] << 17;
            s[2] ^= s[0];
            s[3] ^= s[1];
            s[1] ^= s[2];
            s[0] ^= s[3];
            s[2] ^= t;
            s[3] = s[3].rotate_left(45);
            r
        }

        /// Um inteiro em `0..n` (0 se `n` for 0).
        pub fn ate(&mut self, n: u64) -> u64 {
            if n == 0 {
                0
            } else {
                ((u128::from(self.u64()) * u128::from(n)) >> 64) as u64
            }
        }

        /// Um inteiro em `a..=b`.
        pub fn entre(&mut self, a: u64, b: u64) -> u64 {
            a + self.ate(b - a + 1)
        }

        /// `true` com probabilidade `p`.
        pub fn chance(&mut self, p: f64) -> bool {
            (self.u64() >> 11) as f64 / (1u64 << 53) as f64 <= p && p > 0.0
        }

        pub fn escolher<'a, T>(&mut self, v: &'a [T]) -> Option<&'a T> {
            v.get(self.ate(v.len() as u64) as usize)
        }

        pub fn baralhar<T>(&mut self, v: &mut [T]) {
            for i in (1..v.len()).rev() {
                v.swap(i, self.ate(i as u64 + 1) as usize);
            }
        }

        pub fn encher(&mut self, destino: &mut [u8]) {
            for parte in destino.chunks_mut(8) {
                let b = self.u64().to_le_bytes();
                parte.copy_from_slice(&b[..parte.len()]);
            }
        }
    }
}

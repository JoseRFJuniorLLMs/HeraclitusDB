//! O relógio de parede e o cronómetro.

#[cfg(not(feature = "simulacao"))]
pub use std::time::Instant;

/// A hora de parede desta máquina.
#[cfg(not(feature = "simulacao"))]
#[inline]
pub fn agora() -> std::time::SystemTime {
    std::time::SystemTime::now()
}

/// Milissegundos desde 1970 pelo relógio de parede (0 se ele estiver antes).
pub fn agora_ms() -> u64 {
    agora()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[cfg(feature = "simulacao")]
pub use simulado::{agora, Instant, Relogio};

#[cfg(feature = "simulacao")]
mod simulado {
    use crate::mundo::dentro::actual;
    use std::ops::{Add, Sub};
    use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    /// 2030-01-01. Longe do relógio de verdade, para uma mistura dos dois se ver.
    const EPOCA_MS: u64 = 1_893_456_000_000;

    /// O tempo de uma máquina: um cronómetro que só anda para a frente e um
    /// relógio de parede que pode estar errado e saltar para os dois lados.
    #[derive(Debug, Default)]
    pub struct Relogio {
        micros: AtomicU64,
        desvio_ms: AtomicI64,
    }

    impl Relogio {
        pub fn avancar(&self, d: Duration) {
            self.micros
                .fetch_add(d.as_micros() as u64, Ordering::SeqCst);
        }

        /// Acerta o cronómetro por um tempo exterior (o do cluster).
        pub fn acertar(&self, desde_o_inicio: Duration) {
            self.micros
                .fetch_max(desde_o_inicio.as_micros() as u64, Ordering::SeqCst);
        }

        /// Quanto o relógio de parede está adiantado (ou atrasado, se negativo).
        pub fn desviar(&self, ms: i64) {
            self.desvio_ms.store(ms, Ordering::SeqCst);
        }

        pub fn decorrido(&self) -> Duration {
            Duration::from_micros(self.micros.load(Ordering::SeqCst))
        }

        fn parede(&self) -> SystemTime {
            let ms = EPOCA_MS as i64
                + (self.decorrido().as_millis() as i64)
                + self.desvio_ms.load(Ordering::SeqCst);
            UNIX_EPOCH + Duration::from_millis(ms.max(0) as u64)
        }
    }

    pub fn agora() -> SystemTime {
        actual(|m| m.relogio.parede()).unwrap_or_else(SystemTime::now)
    }

    /// Um instante do cronómetro, com a parte de `std::time::Instant` que o banco
    /// usa.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Instant {
        Real(std::time::Instant),
        Simulado(Duration),
    }

    impl Instant {
        pub fn now() -> Self {
            actual(|m| Self::Simulado(m.relogio.decorrido()))
                .unwrap_or_else(|| Self::Real(std::time::Instant::now()))
        }

        pub fn elapsed(&self) -> Duration {
            Self::now().duration_since(*self)
        }

        pub fn duration_since(&self, antes: Self) -> Duration {
            match (*self, antes) {
                (Self::Real(a), Self::Real(b)) => a.duration_since(b),
                (Self::Simulado(a), Self::Simulado(b)) => a.saturating_sub(b),
                _ => Duration::ZERO,
            }
        }

        pub fn saturating_duration_since(&self, antes: Self) -> Duration {
            self.duration_since(antes)
        }

        pub fn checked_add(&self, d: Duration) -> Option<Self> {
            match self {
                Self::Real(i) => i.checked_add(d).map(Self::Real),
                Self::Simulado(i) => i.checked_add(d).map(Self::Simulado),
            }
        }
    }

    impl Add<Duration> for Instant {
        type Output = Self;
        fn add(self, d: Duration) -> Self {
            match self {
                Self::Real(i) => Self::Real(i + d),
                Self::Simulado(i) => Self::Simulado(i + d),
            }
        }
    }

    impl Sub<Instant> for Instant {
        type Output = Duration;
        fn sub(self, outro: Self) -> Duration {
            self.duration_since(outro)
        }
    }
}

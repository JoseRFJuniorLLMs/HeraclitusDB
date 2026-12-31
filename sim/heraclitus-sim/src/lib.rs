//! O simulador de falhas do HeraclitusDB.
//!
//! Corre o código de produção dentro de uma máquina inventada
//! ([`heraclitus_core::mundo`]) e estraga-a de propósito: desliga-a a meio de uma
//! gravação, enche-lhe o disco, faz o `fsync` falhar, troca bits, atrasa o
//! relógio. Depois de cada volta compara o que o banco diz com o que ele tinha
//! confirmado.
//!
//! Tudo sai de uma semente. A mesma semente repete exactamente a mesma história,
//! e por isso cada defeito encontrado é um número que o reproduz.
//!
//! O método é o da simulação determinística, o mesmo de FoundationDB e
//! TigerBeetle. O código é daqui.

#[cfg(feature = "simulacao")]
pub mod cluster;
#[cfg(feature = "simulacao")]
pub mod log;

#[cfg(test)]
mod tests {
    use heraclitus_core::{Episode, EventKind, FsyncPolicy};
    use heraclitus_log::Log;

    /// Replaying the same log in different batch sizes must visit the exact
    /// same (lsn, event-id) sequence — the property every view relies on.
    #[test]
    fn replay_is_batchsize_invariant() {
        let dir = tempfile::tempdir().unwrap();
        let log = Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        for i in 0..97 {
            log.append(Episode::new(
                "sim",
                EventKind::Observation,
                format!("e{i}").into_bytes(),
            ))
            .unwrap();
        }

        let full: Vec<_> = log
            .scan(0, u64::MAX)
            .unwrap()
            .into_iter()
            .map(|(l, e)| (l, e.id))
            .collect();

        for chunk in [1u64, 7, 13, 50, 1000] {
            let mut acc = Vec::new();
            let mut from = 0;
            loop {
                let batch = log.scan(from, from + chunk).unwrap();
                if batch.is_empty() && from >= log.head() {
                    break;
                }
                for (l, e) in &batch {
                    acc.push((*l, e.id));
                }
                from += chunk;
            }
            assert_eq!(acc, full, "batch size {chunk} changed the replay order");
        }
    }
}

//! Datas civis: ISO 8601 para milissegundos Unix e de volta.
//!
//! Escrito à mão, com o algoritmo civil de Howard Hinnant, porque é tudo o que o
//! banco precisa de uma biblioteca de datas, e o formato de uma data num
//! artefacto de prova não deve mudar porque uma dependência mudou.
//!
//! O que se aceita:
//!
//! | escrita | significado |
//! |---|---|
//! | `2026-03-10` | o dia, a começar às 00:00 |
//! | `2026-03-10T14:30`, `...:05`, `...:05.250` | o instante (também com espaço em vez de `T`) |
//! | qualquer das anteriores com `Z`, `-03:00`, `-0300` ou `-03` | nesse fuso |
//!
//! Sem fuso vale o que o servidor tiver configurado (`default_utc_offset`), que
//! por omissão é UTC. Nomes de fuso
//! (`America/Sao_Paulo`) não se aceitam: a mesma hora local acontece duas vezes
//! quando o horário de verão acaba, e só o deslocamento diz qual delas.

/// Deslocamento em minutos a leste de UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Fuso(pub i32);

impl Fuso {
    pub const UTC: Fuso = Fuso(0);

    /// `Z`, `+hh:mm`, `+hhmm` ou `+hh`.
    pub fn ler(s: &str) -> Option<Fuso> {
        if s.eq_ignore_ascii_case("z") {
            return Some(Fuso::UTC);
        }
        let sinal = match s.as_bytes().first()? {
            b'+' => 1,
            b'-' => -1,
            _ => return None,
        };
        let resto = &s[1..];
        let (h, m) = match resto.len() {
            2 => (digitos(resto)?, 0),
            4 => (digitos(resto.get(..2)?)?, digitos(resto.get(2..)?)?),
            5 if resto.as_bytes()[2] == b':' => {
                (digitos(resto.get(..2)?)?, digitos(resto.get(3..)?)?)
            }
            _ => return None,
        };
        (h <= 14 && m < 60).then(|| Fuso(sinal * (h * 60 + m) as i32))
    }
}

/// Uma data lida, com a precisão com que foi escrita.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Data {
    /// Milissegundos desde 1970 da hora escrita, como se fosse UTC.
    local: i64,
    /// O fuso escrito, se veio algum.
    fuso: Option<Fuso>,
    /// Foi escrita só como dia.
    pub so_dia: bool,
}

impl Data {
    /// O instante; para um dia sem hora, as 00:00 dele.
    pub fn inicio(&self, sem_fuso: Fuso) -> i64 {
        self.local - i64::from(self.fuso.unwrap_or(sem_fuso).0) * 60_000
    }

    /// O último milissegundo do que foi escrito: o fim do dia para um dia sem
    /// hora, o próprio instante para uma hora.
    pub fn fim(&self, sem_fuso: Fuso) -> i64 {
        self.inicio(sem_fuso) + if self.so_dia { 86_399_999 } else { 0 }
    }
}

fn digitos(s: &str) -> Option<u32> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

/// Lê uma data ISO 8601. `None` se não for uma data que exista.
pub fn ler_iso(s: &str) -> Option<Data> {
    let s = s.trim();
    if !s.is_ascii() || s.len() < 10 {
        return None;
    }
    let (dia, resto) = s.split_at(10);
    let b = dia.as_bytes();
    if b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let (a, m, d) = (
        i64::from(digitos(&dia[..4])?),
        digitos(&dia[5..7])?,
        digitos(&dia[8..])?,
    );
    if !(1..=12).contains(&m) || d == 0 || d > dias_do_mes(a, m) {
        return None;
    }
    let dia_ms = dias_desde_1970(a, m, d) * 86_400_000;
    let (hora_ms, fuso, so_dia) = match resto.as_bytes().first() {
        None => (0, None, true),
        Some(b'T' | b't' | b' ') => {
            let (hora, fuso) = separar_fuso(&resto[1..])?;
            (hora_em_ms(hora)?, fuso, false)
        }
        // `2026-03-10-03:00` e `2026-03-10Z`: o dia, nesse fuso.
        Some(_) => (0, Some(Fuso::ler(resto)?), true),
    };
    Some(Data {
        local: dia_ms + hora_ms,
        fuso,
        so_dia,
    })
}

fn separar_fuso(s: &str) -> Option<(&str, Option<Fuso>)> {
    match s.find(['Z', 'z', '+', '-']) {
        Some(i) => Some((&s[..i], Some(Fuso::ler(&s[i..])?))),
        None => Some((s, None)),
    }
}

fn hora_em_ms(s: &str) -> Option<i64> {
    let (hms, fraccao) = match s.split_once(['.', ',']) {
        Some((a, f)) => (a, Some(f)),
        None => (s, None),
    };
    let partes: Vec<&str> = hms.split(':').collect();
    if !(2..=3).contains(&partes.len()) || partes.iter().any(|p| p.len() != 2) {
        return None;
    }
    let h = digitos(partes[0])?;
    let m = digitos(partes[1])?;
    let seg = match partes.get(2) {
        Some(p) => digitos(p)?,
        None => 0,
    };
    // 24:00 é a meia-noite do fim do dia (ISO 8601); segundo 60 é intercalar e o
    // tempo Unix não o distingue do seguinte.
    let hora_valida = h < 24 || (h == 24 && m == 0 && seg == 0);
    if !hora_valida || m > 59 || seg > 60 {
        return None;
    }
    let ms = match fraccao {
        None => 0,
        Some(_) if partes.len() != 3 => return None,
        Some(f) => {
            digitos(f)?;
            f.bytes()
                .chain(std::iter::repeat(b'0'))
                .take(3)
                .fold(0, |a, c| a * 10 + i64::from(c - b'0'))
        }
    };
    Some(i64::from(h * 3600 + m * 60 + seg) * 1000 + ms)
}

fn bissexto(a: i64) -> bool {
    (a % 4 == 0 && a % 100 != 0) || a % 400 == 0
}

fn dias_do_mes(a: i64, m: u32) -> u32 {
    match m {
        2 => 28 + u32::from(bissexto(a)),
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Dias de 1970-01-01 até à data civil.
pub fn dias_desde_1970(a: i64, m: u32, d: u32) -> i64 {
    let a = if m <= 2 { a - 1 } else { a };
    let era = a.div_euclid(400);
    let yoe = a - era * 400;
    let mp = i64::from(if m > 2 { m - 3 } else { m + 9 });
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// O inverso de [`dias_desde_1970`].
pub fn data_civil(dias: i64) -> (i64, u32, u32) {
    let z = dias + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// `2026-09-14T08:41:02Z` a partir de nanos Unix.
pub fn rfc3339_utc(unix_nanos: u64) -> String {
    let secs = (unix_nanos / 1_000_000_000) as i64;
    let (a, mes, d) = data_civil(secs.div_euclid(86_400));
    let r = secs.rem_euclid(86_400);
    let (h, m, s) = (r / 3600, r % 3600 / 60, r % 60);
    format!("{a:04}-{mes:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

/// `2026-09-14T08:41:02.250Z` a partir de milissegundos Unix.
pub fn iso_ms_utc(ms: i64) -> String {
    let (a, mes, d) = data_civil(ms.div_euclid(86_400_000));
    let r = ms.rem_euclid(86_400_000);
    let (h, m, s, f) = (r / 3_600_000, r / 60_000 % 60, r / 1000 % 60, r % 1000);
    format!("{a:04}-{mes:02}-{d:02}T{h:02}:{m:02}:{s:02}.{f:03}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(s: &str) -> Option<i64> {
        ler_iso(s).map(|d| d.inicio(Fuso::UTC))
    }

    #[test]
    fn formas_aceites() {
        assert_eq!(ms("1970-01-01"), Some(0));
        assert_eq!(ms("2023-11-14T22:13:20Z"), Some(1_700_000_000_000));
        for igual in [
            "2023-11-14 22:13:20",
            "2023-11-14T22:13:20.000Z",
            "2023-11-14T19:13:20-03:00",
            "2023-11-14T19:13:20-0300",
            "2023-11-14T19:13:20-03",
            "2023-11-15T03:43:20+05:30",
        ] {
            assert_eq!(ms(igual), Some(1_700_000_000_000), "{igual}");
        }
        assert_eq!(ms("2023-11-14T22:13:20.25Z"), Some(1_700_000_000_250));
        assert_eq!(ms("2023-11-14T22:13:20.123456Z"), Some(1_700_000_000_123));
        assert_eq!(ms("1969-12-31T23:59:59Z"), Some(-1000));
        assert_eq!(ms("2024-01-31T24:00"), ms("2024-02-01"));
        // O fuso por omissão só vale quando a data não traz o seu.
        let aqui = Fuso::ler("-03:00").unwrap();
        assert_eq!(
            ler_iso("2024-02-01T00:00").unwrap().inicio(aqui),
            ms("2024-02-01T03:00Z").unwrap()
        );
        assert_eq!(
            ler_iso("2024-02-01T00:00Z").unwrap().inicio(aqui),
            ms("2024-02-01").unwrap()
        );
        assert_eq!(
            ler_iso("2024-02-01").unwrap().inicio(aqui),
            ms("2024-02-01-03:00").unwrap()
        );
    }

    #[test]
    fn datas_que_nao_existem_sao_recusadas() {
        for mau in [
            "",
            "ontem",
            "2023-02-29",
            "2024-13-01",
            "2024-00-10",
            "2024-04-31",
            "2024-01-00",
            "10/03/2026",
            "2026-3-1",
            "2026-03-10T",
            "2026-03-10T25:00",
            "2026-03-10T10",
            "2026-03-10T10:60",
            "2026-03-10T24:01",
            "2026-03-10T10:00:00.",
            "2026-03-10T10:00.5",
            "2026-03-10T10:00+15:00",
            "2026-03-10T10:00-3",
            "2026-03-10 America/Sao_Paulo",
            "2026-03-10T10:00 -03:00",
            "２０２６-03-10",
            "+026-03-10",
        ] {
            assert_eq!(ms(mau), None, "{mau}");
        }
        assert!(ms("2024-02-29").is_some() && ms("2000-02-29").is_some());
        assert!(ms("1900-02-29").is_none());
    }

    #[test]
    fn um_dia_acaba_antes_de_o_seguinte_comecar() {
        let d = ler_iso("2026-03-10").unwrap();
        assert!(d.so_dia);
        assert_eq!(Some(d.fim(Fuso::UTC) + 1), ms("2026-03-11"));
        let h = ler_iso("2026-03-10T00:00").unwrap();
        assert!(!h.so_dia);
        assert_eq!(h.fim(Fuso::UTC), h.inicio(Fuso::UTC));
    }

    /// A hora local 23:30 de 17/02/2018 aconteceu duas vezes em São Paulo: antes
    /// e depois de o relógio recuar. O deslocamento distingue-as.
    #[test]
    fn horario_de_verao_distingue_se_pelo_deslocamento() {
        let verao = ms("2018-02-17T23:30-02:00").unwrap();
        let inverno = ms("2018-02-17T23:30-03:00").unwrap();
        assert_eq!(inverno - verao, 3_600_000);
    }

    #[test]
    fn civil_ida_e_volta_em_quatro_seculos() {
        for d in -146_097..146_097 {
            let (a, m, dd) = data_civil(d);
            assert_eq!(dias_desde_1970(a, m, dd), d);
        }
        assert_eq!(
            rfc3339_utc(1_700_000_000_000_000_000),
            "2023-11-14T22:13:20Z"
        );
        assert_eq!(iso_ms_utc(-1), "1969-12-31T23:59:59.999Z");
        assert_eq!(ms(&iso_ms_utc(1_700_000_000_123)), Some(1_700_000_000_123));
    }
}

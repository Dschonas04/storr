//! Inhalt einer Anfrage entgegennehmen: direkt oder gestückelt (aws-chunked).
//!
//! Bei STREAMING-AWS4-HMAC-SHA256-PAYLOAD trägt jedes Stück eine eigene
//! Signatur, die an die vorherige gekettet ist; wer die Kette bricht, fällt auf.
//! Bei STREAMING-UNSIGNED-PAYLOAD-TRAILER ist nur der Kopf unterschrieben, das
//! genügt, weil der Weg per TLS läuft.

use md5::Md5;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt};

use crate::fehler::{self, S3Fehler};
use crate::signatur::{self, LEERER_HASH, Unterschrift, ZEIT_FORMAT};

const MAX_STUECK: u64 = 64 << 20;
const MAX_ZEILE: u64 = 4096;
const PUFFER: usize = 64 << 10;

/// Ziel für den Inhalt: eine Datei oder ein kleiner Puffer (für XML).
pub enum Ziel {
    Datei(tokio::fs::File),
    Puffer(Vec<u8>),
}

/// Schreibt mit, zählt und rechnet MD5 und auf Wunsch SHA-256.
pub struct Senke {
    pub ziel: Ziel,
    md5: Md5,
    sha: Option<Sha256>,
    pub anzahl: u64,
    max: u64,
}

impl Senke {
    /// Neue Senke mit Ziel, Größengrenze und, falls die Nutzlast signiert ist,
    /// mitlaufendem SHA-256.
    pub fn neu(ziel: Ziel, max: u64, mit_sha: bool) -> Self {
        Senke {
            ziel,
            md5: Md5::new(),
            sha: mit_sha.then(Sha256::new),
            anzahl: 0,
            max,
        }
    }

    /// Nimmt Bytes an: Größe prüfen, MD5 (für den ETag) und ggf. SHA-256
    /// fortschreiben, dann ins Ziel schreiben.
    async fn schreibe(&mut self, b: &[u8]) -> Result<(), S3Fehler> {
        self.anzahl += b.len() as u64;
        if self.anzahl > self.max {
            return Err(fehler::ZU_GROSS);
        }
        self.md5.update(b);
        if let Some(s) = &mut self.sha {
            s.update(b);
        }
        match &mut self.ziel {
            Ziel::Datei(f) => f.write_all(b).await.map_err(|_| fehler::INTERN),
            Ziel::Puffer(v) => {
                v.extend_from_slice(b);
                Ok(())
            }
        }
    }

    /// MD5 über alles Geschriebene, Grundlage des ETags.
    pub fn md5(&self) -> [u8; 16] {
        self.md5.clone().finalize().into()
    }

    /// SHA-256 über alles Geschriebene als Hex, falls mitgerechnet.
    pub fn sha_hex(&self) -> Option<String> {
        self.sha.clone().map(|s| hex::encode(s.finalize()))
    }
}

/// Kopiert einen ungestückelten Inhalt.
pub async fn kopiere<R: AsyncRead + Unpin>(r: &mut R, senke: &mut Senke) -> Result<(), S3Fehler> {
    let mut puffer = vec![0u8; PUFFER];
    loop {
        let n = r
            .read(&mut puffer)
            .await
            .map_err(|_| fehler::UNVOLLSTAENDIG)?;
        if n == 0 {
            return Ok(());
        }
        senke.schreibe(&puffer[..n]).await?;
    }
}

/// Liest eine Kopfzeile eines Stücks, höchstens MAX_ZEILE Bytes. So kann ein
/// Klient mit einer endlosen Zeile keinen Speicher aufbrauchen.
async fn zeile<R: AsyncBufRead + Unpin>(r: &mut R) -> Result<Option<String>, S3Fehler> {
    let mut b = Vec::new();
    // take begrenzt, was read_until überhaupt lesen darf.
    let n = (&mut *r)
        .take(MAX_ZEILE + 1)
        .read_until(b'\n', &mut b)
        .await
        .map_err(|_| fehler::UNVOLLSTAENDIG)?;
    if n == 0 {
        return Ok(None);
    }
    if !b.ends_with(b"\n") || b.len() as u64 > MAX_ZEILE {
        return Err(fehler::UNVOLLSTAENDIG);
    }
    b.pop();
    if b.ends_with(b"\r") {
        b.pop();
    }
    String::from_utf8(b)
        .map(Some)
        .map_err(|_| fehler::UNVOLLSTAENDIG)
}

/// Entpackt einen gestückelten Inhalt und prüft die Stück-Signaturen.
pub async fn entstueckle<R: AsyncBufRead + Unpin>(
    r: &mut R,
    u: &Unterschrift,
    senke: &mut Senke,
) -> Result<(), S3Fehler> {
    let signiert = u.nutzlast == signatur::GESTUECKELT;
    let mut vorher = u.signatur.clone();
    let mut puffer = vec![0u8; PUFFER];
    loop {
        let kopf = zeile(r).await?.ok_or(fehler::UNVOLLSTAENDIG)?;
        let (groesse_text, rest) = kopf.split_once(';').unwrap_or((kopf.as_str(), ""));
        let groesse = u64::from_str_radix(groesse_text, 16).map_err(|_| fehler::UNVOLLSTAENDIG)?;
        if groesse > MAX_STUECK {
            return Err(fehler::UNVOLLSTAENDIG);
        }
        let erwartet = if signiert {
            let s = rest
                .strip_prefix("chunk-signature=")
                .ok_or(fehler::UNVOLLSTAENDIG)?;
            if !signatur::ist_hash(s) {
                return Err(fehler::UNVOLLSTAENDIG);
            }
            Some(s.to_string())
        } else {
            None
        };
        let mut sha = Sha256::new();
        let mut offen = groesse;
        while offen > 0 {
            let n = (offen as usize).min(puffer.len());
            let n = r
                .read(&mut puffer[..n])
                .await
                .map_err(|_| fehler::UNVOLLSTAENDIG)?;
            if n == 0 {
                return Err(fehler::UNVOLLSTAENDIG);
            }
            sha.update(&puffer[..n]);
            senke.schreibe(&puffer[..n]).await?;
            offen -= n as u64;
        }
        if let Some(erwartet) = erwartet {
            let text = format!(
                "AWS4-HMAC-SHA256-PAYLOAD\n{}\n{}\n{}\n{}\n{}",
                u.zeit.format(ZEIT_FORMAT),
                u.bereich,
                vorher,
                LEERER_HASH,
                hex::encode(sha.finalize())
            );
            let ist = signatur::signiere(&u.signierer, &text);
            if !signatur::gleich(&ist, &erwartet) {
                return Err(fehler::STUECK_SIGNATUR);
            }
            vorher = ist;
        }
        if groesse == 0 {
            // Danach folgen höchstens Trailer und eine Leerzeile; manche
            // Klienten lassen sie weg.
            for _ in 0..32 {
                match zeile(r).await {
                    Ok(Some(z)) if !z.is_empty() && !signiert => continue,
                    Ok(Some(z)) if !z.is_empty() => return Err(fehler::UNVOLLSTAENDIG),
                    _ => return Ok(()),
                }
            }
            return Err(fehler::UNVOLLSTAENDIG);
        }
        if zeile(r).await?.as_deref() != Some("") {
            return Err(fehler::UNVOLLSTAENDIG);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Schluessel;
    use chrono::{TimeZone, Utc};
    use std::sync::Arc;

    fn unterschrift(nutzlast: &str) -> Unterschrift {
        let bereich = "20261201/us-east-1/s3/aws4_request".to_string();
        Unterschrift {
            schluessel: Arc::new(Schluessel {
                zugriff: "a".into(),
                geheimnis: "g".into(),
                eimer: vec![],
                nur_lesen: false,
            }),
            zeit: Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap(),
            signierer: signatur::ableiten("geheimnis", &bereich),
            bereich,
            signatur: "a".repeat(64),
            nutzlast: nutzlast.into(),
        }
    }

    fn koerper(u: &Unterschrift, stuecke: &[&[u8]]) -> Vec<u8> {
        let mut b = Vec::new();
        let mut vorher = u.signatur.clone();
        for s in stuecke.iter().chain([&b"".as_slice()]) {
            let text = format!(
                "AWS4-HMAC-SHA256-PAYLOAD\n{}\n{}\n{}\n{}\n{}",
                u.zeit.format(ZEIT_FORMAT),
                u.bereich,
                vorher,
                LEERER_HASH,
                hex::encode(Sha256::digest(s))
            );
            let sig = signatur::signiere(&u.signierer, &text);
            b.extend_from_slice(format!("{:x};chunk-signature={sig}\r\n", s.len()).as_bytes());
            b.extend_from_slice(s);
            b.extend_from_slice(b"\r\n");
            vorher = sig;
        }
        b
    }

    async fn lauf(u: &Unterschrift, k: &[u8]) -> Result<Vec<u8>, S3Fehler> {
        let mut s = Senke::neu(Ziel::Puffer(Vec::new()), 1 << 30, false);
        entstueckle(&mut tokio::io::BufReader::new(k), u, &mut s).await?;
        match s.ziel {
            Ziel::Puffer(v) => Ok(v),
            _ => unreachable!(),
        }
    }

    #[tokio::test]
    async fn stuecke() {
        let u = unterschrift(signatur::GESTUECKELT);
        let gross = vec![b'x'; 70000];
        let k = koerper(&u, &[&gross, b"ende"]);
        let mut erwartet = gross.clone();
        erwartet.extend_from_slice(b"ende");
        assert_eq!(lauf(&u, &k).await.unwrap(), erwartet);

        let mut kaputt = k.clone();
        let i = kaputt.windows(4).position(|w| w == b"ende").unwrap();
        kaputt[i + 3] = b'E';
        assert_eq!(lauf(&u, &kaputt).await.err(), Some(fehler::STUECK_SIGNATUR));

        assert!(lauf(&u, &k[..k.len() - 90]).await.is_err());

        let mut fremd = u.clone();
        fremd.signatur = "b".repeat(64);
        assert_eq!(lauf(&fremd, &k).await.err(), Some(fehler::STUECK_SIGNATUR));
    }

    #[tokio::test]
    async fn offen_mit_trailer() {
        let u = unterschrift(signatur::GESTUECKELT_OFFEN);
        let k = b"5\r\nhallo\r\n0\r\nx-amz-checksum-crc32:AAAAAA==\r\n\r\n";
        assert_eq!(lauf(&u, k).await.unwrap(), b"hallo");
    }

    #[tokio::test]
    async fn lange_zeile() {
        let u = unterschrift(signatur::GESTUECKELT_OFFEN);
        let k = vec![b'a'; 1 << 20];
        assert_eq!(lauf(&u, &k).await.err(), Some(fehler::UNVOLLSTAENDIG));
    }
}

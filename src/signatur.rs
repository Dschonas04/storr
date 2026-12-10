//! AWS Signature Version 4, so wie S3 sie verlangt.
//!
//! Zwei Wege: der Authorization-Kopf und die vorsignierte Adresse (X-Amz-* in
//! der Query). Version 2 gibt es bewusst nicht, sie ist seit Jahren abgekündigt.

use std::sync::Arc;

use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use hyper::HeaderMap;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::Schluessel;
use crate::fehler::{self, S3Fehler};

pub const ALGORITHMUS: &str = "AWS4-HMAC-SHA256";
pub const OHNE_NUTZLAST: &str = "UNSIGNED-PAYLOAD";
pub const GESTUECKELT: &str = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD";
pub const GESTUECKELT_OFFEN: &str = "STREAMING-UNSIGNED-PAYLOAD-TRAILER";
pub const LEERER_HASH: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
pub const ZEIT_FORMAT: &str = "%Y%m%dT%H%M%SZ";
const MAX_ABWEICHUNG_MIN: i64 = 15;
const MAX_GUELTIGKEIT_S: i64 = 7 * 24 * 3600;

/// Eine geprüfte Anfrage.
#[derive(Clone)]
pub struct Unterschrift {
    pub schluessel: Arc<Schluessel>,
    pub zeit: DateTime<Utc>,
    pub bereich: String,
    pub signatur: String,
    pub nutzlast: String,
    pub signierer: Vec<u8>,
}

/// Was die Prüfung von der Anfrage braucht.
pub struct Anfrage<'a> {
    pub methode: &'a str,
    pub pfad: &'a str, // dekodiert
    pub query: &'a [(String, String)],
    pub koepfe: &'a HeaderMap,
}

pub trait Zugaenge {
    fn schluessel(&self, zugriff: &str) -> Option<Arc<Schluessel>>;
}

/// Prüft eine Anfrage nach Signature V4, entweder über den Authorization-Kopf
/// oder als vorsignierte Adresse (X-Amz-Signature in der Query). Ohne beides:
/// AccessDenied, denn anonyme Zugriffe gibt es in Storr nicht.
pub fn pruefe(
    z: &impl Zugaenge,
    a: &Anfrage,
    jetzt: DateTime<Utc>,
) -> Result<Unterschrift, S3Fehler> {
    if let Some(kopf) = a.koepfe.get("authorization") {
        let kopf = kopf.to_str().map_err(|_| fehler::KOPF)?;
        return pruefe_kopf(z, a, kopf, jetzt);
    }
    if wert(a.query, "X-Amz-Algorithm").is_some() {
        return pruefe_vorsigniert(z, a, jetzt);
    }
    Err(fehler::ZUGRIFF)
}

/// Erster Wert eines Query-Parameters.
fn wert<'a>(q: &'a [(String, String)], k: &str) -> Option<&'a str> {
    q.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
}

/// Kopfwert als Text, falls vorhanden und gültiges ASCII.
fn kopf<'a>(h: &'a HeaderMap, k: &str) -> Option<&'a str> {
    h.get(k).and_then(|v| v.to_str().ok())
}

/// Zeitstempel im Format 20261201T123456Z.
fn zeit_lesen(s: &str) -> Option<DateTime<Utc>> {
    NaiveDateTime::parse_from_str(s, ZEIT_FORMAT)
        .ok()
        .map(|n| n.and_utc())
}

/// Signatur aus dem Authorization-Kopf: Zugang, Bereich (Datum/Region/s3/
/// aws4_request), Zeitabweichung höchstens 15 Minuten, dann die kanonische
/// Anfrage nachbauen und die Unterschrift in konstanter Zeit vergleichen.
pub fn pruefe_kopf(
    z: &impl Zugaenge,
    a: &Anfrage,
    kopfwert: &str,
    jetzt: DateTime<Utc>,
) -> Result<Unterschrift, S3Fehler> {
    let rest = kopfwert
        .strip_prefix(ALGORITHMUS)
        .and_then(|r| r.strip_prefix(' '))
        .ok_or(fehler::ALGORITHMUS)?;
    let (mut credential, mut signiert, mut signatur) = (None, None, None);
    for teil in rest.split(',') {
        let (k, v) = teil.trim().split_once('=').ok_or(fehler::KOPF)?;
        match k {
            "Credential" => credential = Some(v),
            "SignedHeaders" => signiert = Some(v),
            "Signature" => signatur = Some(v),
            _ => {}
        }
    }
    let (zugriff, bereich) =
        zerlege_berechtigung(credential.ok_or(fehler::KOPF)?).ok_or(fehler::KOPF)?;
    let signiert = signiert.filter(|s| !s.is_empty()).ok_or(fehler::KOPF)?;
    let signatur = signatur.filter(|s| !s.is_empty()).ok_or(fehler::KOPF)?;

    let zeit_text = kopf(a.koepfe, "x-amz-date")
        .or_else(|| kopf(a.koepfe, "date"))
        .ok_or(fehler::KOPF)?;
    let zeit = zeit_lesen(zeit_text).ok_or(fehler::KOPF)?;
    let abw = jetzt.signed_duration_since(zeit);
    if abw > Duration::minutes(MAX_ABWEICHUNG_MIN) || abw < -Duration::minutes(MAX_ABWEICHUNG_MIN) {
        return Err(fehler::ZEIT);
    }
    if !bereich.starts_with(&format!("{}/", zeit.format("%Y%m%d"))) {
        return Err(fehler::KOPF);
    }
    // AWS verlangt den Kopf für S3; ohne ihn wüssten wir nicht, was signiert ist.
    let nutzlast = kopf(a.koepfe, "x-amz-content-sha256").ok_or(fehler::KOPF)?;
    if ![OHNE_NUTZLAST, GESTUECKELT, GESTUECKELT_OFFEN].contains(&nutzlast) && !ist_hash(nutzlast) {
        return Err(fehler::NICHT_UNTERSTUETZT);
    }
    let sch = z.schluessel(zugriff).ok_or(fehler::UNBEKANNT)?;
    let liste: Vec<&str> = signiert.split(';').collect();
    if !liste.contains(&"host") {
        return Err(fehler::KOPF);
    }
    let kanonisch = kanonische_anfrage(a, &kanonische_query(a.query, None), &liste, nutzlast);
    let signierer = ableiten(&sch.geheimnis, bereich);
    let erwartet = signiere(&signierer, &zu_signieren(zeit, bereich, &kanonisch));
    if !gleich(&erwartet, signatur) {
        return Err(fehler::SIGNATUR);
    }
    Ok(Unterschrift {
        schluessel: sch,
        zeit,
        bereich: bereich.to_string(),
        signatur: erwartet,
        nutzlast: nutzlast.to_string(),
        signierer,
    })
}

/// Signatur einer vorsignierten Adresse: wie beim Kopf, aber alles steht in
/// der Query, die Nutzlast ist UNSIGNED-PAYLOAD und die Gültigkeit
/// (X-Amz-Expires, höchstens 7 Tage) wird gegen die Ausstellungszeit geprüft.
pub fn pruefe_vorsigniert(
    z: &impl Zugaenge,
    a: &Anfrage,
    jetzt: DateTime<Utc>,
) -> Result<Unterschrift, S3Fehler> {
    let q = a.query;
    if wert(q, "X-Amz-Algorithm") != Some(ALGORITHMUS) {
        return Err(fehler::ALGORITHMUS);
    }
    let (zugriff, bereich) = zerlege_berechtigung(wert(q, "X-Amz-Credential").ok_or(fehler::KOPF)?)
        .ok_or(fehler::KOPF)?;
    let zeit = wert(q, "X-Amz-Date")
        .and_then(zeit_lesen)
        .ok_or(fehler::KOPF)?;
    let sekunden: i64 = wert(q, "X-Amz-Expires")
        .and_then(|s| s.parse().ok())
        .ok_or(fehler::KOPF)?;
    if !(1..=MAX_GUELTIGKEIT_S).contains(&sekunden) {
        return Err(fehler::KOPF);
    }
    if jetzt < zeit - Duration::minutes(MAX_ABWEICHUNG_MIN)
        || jetzt > zeit + Duration::seconds(sekunden)
    {
        return Err(fehler::ABGELAUFEN);
    }
    if !bereich.starts_with(&format!("{}/", zeit.format("%Y%m%d"))) {
        return Err(fehler::KOPF);
    }
    let sch = z.schluessel(zugriff).ok_or(fehler::UNBEKANNT)?;
    let liste: Vec<&str> = wert(q, "X-Amz-SignedHeaders")
        .unwrap_or("")
        .split(';')
        .collect();
    if !liste.contains(&"host") {
        return Err(fehler::KOPF);
    }
    let nutzlast = wert(q, "X-Amz-Content-Sha256").unwrap_or(OHNE_NUTZLAST);
    if nutzlast != OHNE_NUTZLAST && !ist_hash(nutzlast) {
        return Err(fehler::NICHT_UNTERSTUETZT);
    }
    let kanonisch = kanonische_anfrage(
        a,
        &kanonische_query(q, Some("X-Amz-Signature")),
        &liste,
        nutzlast,
    );
    let signierer = ableiten(&sch.geheimnis, bereich);
    let erwartet = signiere(&signierer, &zu_signieren(zeit, bereich, &kanonisch));
    if !gleich(&erwartet, wert(q, "X-Amz-Signature").unwrap_or("")) {
        return Err(fehler::SIGNATUR);
    }
    Ok(Unterschrift {
        schluessel: sch,
        zeit,
        bereich: bereich.to_string(),
        signatur: erwartet,
        nutzlast: nutzlast.to_string(),
        signierer,
    })
}

/// Trennt "ZUGRIFF/20261201/us-east-1/s3/aws4_request".
fn zerlege_berechtigung(c: &str) -> Option<(&str, &str)> {
    let (zugriff, bereich) = c.split_once('/')?;
    let t: Vec<&str> = bereich.split('/').collect();
    if zugriff.is_empty()
        || t.len() != 4
        || t[0].len() != 8
        || t[2] != "s3"
        || t[3] != "aws4_request"
    {
        return None;
    }
    Some((zugriff, bereich))
}

/// Die kanonische Anfrage nach AWS: Methode, kodierter Pfad, sortierte Query,
/// signierte Köpfe klein geschrieben, ihre Namen und der Hash der Nutzlast,
/// jeweils durch Zeilenumbruch getrennt.
fn kanonische_anfrage(a: &Anfrage, query: &str, signiert: &[&str], nutzlast: &str) -> String {
    let mut b = String::with_capacity(512);
    b.push_str(a.methode);
    b.push('\n');
    b.push_str(&kodiere(a.pfad, false));
    b.push('\n');
    b.push_str(query);
    b.push('\n');
    for k in signiert {
        b.push_str(k);
        b.push(':');
        b.push_str(&kopf_wert(a.koepfe, k));
        b.push('\n');
    }
    b.push('\n');
    b.push_str(&signiert.join(";"));
    b.push('\n');
    b.push_str(nutzlast);
    b
}

/// Kopfwert für die Signatur: mehrere gleichnamige Köpfe mit Komma verbunden,
/// Leerraum zusammengezogen.
fn kopf_wert(h: &HeaderMap, name: &str) -> String {
    h.get_all(name)
        .iter()
        .map(|v| {
            String::from_utf8_lossy(v.as_bytes())
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// Query für die Signatur: Schlüssel und Werte kodiert, sortiert; `ohne` lässt
/// bei vorsignierten Adressen X-Amz-Signature selbst weg.
fn kanonische_query(q: &[(String, String)], ohne: Option<&str>) -> String {
    let mut teile: Vec<(String, String)> = q
        .iter()
        .filter(|(k, _)| Some(k.as_str()) != ohne)
        .map(|(k, v)| (kodiere(k, true), kodiere(v, true)))
        .collect();
    teile.sort();
    teile
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Kodiert nach den Regeln von AWS: alles außer A-Z a-z 0-9 - _ . ~ wird zu
/// %XX; der Schrägstrich bleibt im Pfad stehen.
pub fn kodiere(s: &str, schraegstrich: bool) -> String {
    const HEXA: &[u8; 16] = b"0123456789ABCDEF";
    let mut b = String::with_capacity(s.len() + 8);
    for &c in s.as_bytes() {
        match c {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                b.push(c as char)
            }
            b'/' if !schraegstrich => b.push('/'),
            _ => {
                b.push('%');
                b.push(HEXA[(c >> 4) as usize] as char);
                b.push(HEXA[(c & 15) as usize] as char);
            }
        }
    }
    b
}

/// Der Text, über den unterschrieben wird (String to Sign).
fn zu_signieren(zeit: DateTime<Utc>, bereich: &str, kanonisch: &str) -> String {
    format!(
        "{ALGORITHMUS}\n{}\n{bereich}\n{}",
        zeit.format(ZEIT_FORMAT),
        hex::encode(Sha256::digest(kanonisch))
    )
}

/// Leitet den Signaturschlüssel ab: HMAC-Kette über Datum, Region, Dienst und
/// aws4_request, Startwert "AWS4" + Geheimnis.
pub fn ableiten(geheimnis: &str, bereich: &str) -> Vec<u8> {
    let mut k = format!("AWS4{geheimnis}").into_bytes();
    for t in bereich.split('/') {
        k = hmac_sha(&k, t.as_bytes());
    }
    k
}

/// HMAC-SHA256 als Hex.
pub fn signiere(schluessel: &[u8], text: &str) -> String {
    hex::encode(hmac_sha(schluessel, text.as_bytes()))
}

/// HMAC-SHA256 als Bytes, Baustein für Ableitung und Unterschrift.
fn hmac_sha(k: &[u8], text: &[u8]) -> Vec<u8> {
    let mut m = Hmac::<Sha256>::new_from_slice(k).expect("HMAC nimmt jede Länge");
    m.update(text);
    m.finalize().into_bytes().to_vec()
}

/// Vergleich in konstanter Zeit, damit Unterschriften und Tokens nicht über
/// Antwortzeiten zu erraten sind.
pub fn gleich(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Ob die angekündigte Nutzlast ein SHA-256 als Hex ist (und nicht etwa
/// UNSIGNED-PAYLOAD oder eine Stückelungs-Kennung).
pub fn ist_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use hyper::header::HeaderValue;

    const AWS_Z: &str = "AKIAIOSFODNN7EXAMPLE";
    const AWS_G: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

    struct Test;
    impl Zugaenge for Test {
        fn schluessel(&self, z: &str) -> Option<Arc<Schluessel>> {
            (z == AWS_Z).then(|| {
                Arc::new(Schluessel {
                    zugriff: AWS_Z.into(),
                    geheimnis: AWS_G.into(),
                    eimer: vec![],
                    nur_lesen: false,
                })
            })
        }
    }

    fn koepfe(paare: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in paare {
            h.append(*k, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    /// Beispiel "GET Object" aus der AWS-Dokumentation zu Signature V4.
    #[test]
    fn aws_beispiel() {
        let mut h = koepfe(&[
            ("host", "examplebucket.s3.amazonaws.com"),
            ("range", "bytes=0-9"),
            ("x-amz-content-sha256", LEERER_HASH),
            ("x-amz-date", "20130524T000000Z"),
        ]);
        let kopf = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41";
        let zeit = Utc.with_ymd_and_hms(2013, 5, 24, 0, 5, 0).unwrap();
        let a = Anfrage {
            methode: "GET",
            pfad: "/test.txt",
            query: &[],
            koepfe: &h,
        };
        assert!(pruefe_kopf(&Test, &a, kopf, zeit).is_ok());
        assert_eq!(
            pruefe_kopf(&Test, &a, kopf, zeit + Duration::hours(1)).err(),
            Some(fehler::ZEIT)
        );
        let a2 = Anfrage {
            pfad: "/test2.txt",
            ..a
        };
        assert_eq!(
            pruefe_kopf(&Test, &a2, kopf, zeit).err(),
            Some(fehler::SIGNATUR)
        );
        h.insert("range", HeaderValue::from_static("bytes=0-99"));
        let a3 = Anfrage {
            methode: "GET",
            pfad: "/test.txt",
            query: &[],
            koepfe: &h,
        };
        assert_eq!(
            pruefe_kopf(&Test, &a3, kopf, zeit).err(),
            Some(fehler::SIGNATUR)
        );
    }

    /// Beispiel "vorsignierte Adresse" aus der AWS-Dokumentation.
    #[test]
    fn aws_vorsigniert() {
        let h = koepfe(&[("host", "examplebucket.s3.amazonaws.com")]);
        let q: Vec<(String, String)> = [
            ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
            (
                "X-Amz-Credential",
                "AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request",
            ),
            ("X-Amz-Date", "20130524T000000Z"),
            ("X-Amz-Expires", "86400"),
            ("X-Amz-SignedHeaders", "host"),
            (
                "X-Amz-Signature",
                "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404",
            ),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let a = Anfrage {
            methode: "GET",
            pfad: "/test.txt",
            query: &q,
            koepfe: &h,
        };
        assert!(
            pruefe_vorsigniert(
                &Test,
                &a,
                Utc.with_ymd_and_hms(2013, 5, 24, 12, 0, 0).unwrap()
            )
            .is_ok()
        );
        assert_eq!(
            pruefe_vorsigniert(
                &Test,
                &a,
                Utc.with_ymd_and_hms(2013, 5, 26, 0, 0, 0).unwrap()
            )
            .err(),
            Some(fehler::ABGELAUFEN)
        );
        let a2 = Anfrage {
            pfad: "/anders.txt",
            ..a
        };
        assert_eq!(
            pruefe_vorsigniert(
                &Test,
                &a2,
                Utc.with_ymd_and_hms(2013, 5, 24, 12, 0, 0).unwrap()
            )
            .err(),
            Some(fehler::SIGNATUR)
        );
    }

    #[test]
    fn kodierung() {
        assert_eq!(kodiere("/a b/ü+&=~", false), "/a%20b/%C3%BC%2B%26%3D~");
        assert_eq!(kodiere("a/b", true), "a%2Fb");
    }
}

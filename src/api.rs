//! Die S3-Schnittstelle: Anfragen zerlegen, prüfen, beantworten.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::io::{self, SeekFrom};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures_util::TryStreamExt;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::header::{HeaderName, HeaderValue};
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use percent_encoding::percent_decode_str;
use tokio::io::{AsyncReadExt, AsyncSeekExt, BufReader};
use tokio_util::io::{ReaderStream, StreamReader};

use crate::fehler::{self, S3Fehler};
use crate::signatur::{self, Anfrage, Unterschrift, Zugaenge};
use crate::speicher::{self, Objekt};
use crate::stueckelung::{self, Senke, Ziel};
use crate::{Schluessel, Server};

pub type Koerper = BoxBody<Bytes, io::Error>;
type Antwort = Response<Koerper>;
type Ergebnis = Result<Antwort, S3Fehler>;

const S3_NS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";
const ZEIT_ISO: &str = "%Y-%m-%dT%H:%M:%S%.3fZ";

/// Köpfe, die mit dem Objekt gespeichert und beim Lesen zurückgegeben werden.
const GESPEICHERT: [&str; 5] = [
    "content-disposition",
    "content-encoding",
    "content-language",
    "cache-control",
    "expires",
];

impl Zugaenge for Server {
    fn schluessel(&self, zugriff: &str) -> Option<Arc<Schluessel>> {
        self.zugaenge.get(zugriff).cloned()
    }
}

/// Leerer Antwortrumpf.
fn leer() -> Koerper {
    Empty::new().map_err(|n| match n {}).boxed()
}

/// Antwortrumpf aus fertigen Bytes.
fn voll(b: impl Into<Bytes>) -> Koerper {
    Full::new(b.into()).map_err(|n| match n {}).boxed()
}

/// Antwort mit Status und Rumpf.
fn antwort(status: u16, koerper: Koerper) -> Antwort {
    let mut r = Response::new(koerper);
    *r.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    r
}

/// Setzt einen Kopf; ungültige Namen oder Werte werden still verworfen statt
/// die Antwort scheitern zu lassen.
fn setze(r: &mut Antwort, k: &str, v: &str) {
    if let (Ok(k), Ok(v)) = (
        HeaderName::from_bytes(k.as_bytes()),
        HeaderValue::from_str(v),
    ) {
        r.headers_mut().insert(k, v);
    }
}

/// Maskiert Text für XML (& < > " ').
pub fn esc(s: &str) -> String {
    let mut b = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => b.push_str("&amp;"),
            '<' => b.push_str("&lt;"),
            '>' => b.push_str("&gt;"),
            '"' => b.push_str("&quot;"),
            '\'' => b.push_str("&apos;"),
            c if (c as u32) < 0x20 && c != '\t' && c != '\n' && c != '\r' => {
                b.push_str(&format!("&#x{:X};", c as u32))
            }
            c => b.push(c),
        }
    }
    b
}

/// XML-Antwort mit Kopfzeile und passendem content-type.
fn xml(status: u16, inhalt: String) -> Antwort {
    let mut r = antwort(
        status,
        voll(format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{inhalt}"
        )),
    );
    setze(&mut r, "content-type", "application/xml");
    r
}

/// Fehlerantwort im S3-Format (Code, Message, Resource, RequestId). Bei HEAD
/// ohne Rumpf, wie S3 es tut.
fn fehler_antwort(f: &S3Fehler, pfad: &str, id: &str, kopf: bool) -> Antwort {
    if kopf {
        let mut r = antwort(f.status, leer());
        setze(&mut r, "content-type", "application/xml");
        return r;
    }
    xml(
        f.status,
        format!(
            "<Error><Code>{}</Code><Message>{}</Message><Resource>{}</Resource><RequestId>{id}</RequestId></Error>",
            f.code,
            esc(f.meldung),
            esc(pfad)
        ),
    )
}

/// Zeit im Format, das S3 in Listen verwendet (Millisekunden, Z).
fn iso(t: &DateTime<Utc>) -> String {
    t.format(ZEIT_ISO).to_string()
}

/// Prozent-Dekodierung; `plus` wandelt + in Leerzeichen (nur in der Query).
/// Ungültiges UTF-8 ergibt None und damit einen Fehler.
fn dekodiere(s: &str, plus: bool) -> Option<String> {
    let s = if plus {
        s.replace('+', " ")
    } else {
        s.to_string()
    };
    percent_decode_str(&s)
        .decode_utf8()
        .ok()
        .map(|c| c.into_owned())
}

/// Zerlegt die Query in dekodierte Paare, Reihenfolge bleibt erhalten.
fn zerlege_query(q: &str) -> Option<Vec<(String, String)>> {
    q.split('&')
        .filter(|t| !t.is_empty())
        .map(|t| {
            let (k, v) = t.split_once('=').unwrap_or((t, ""));
            Some((dekodiere(k, true)?, dekodiere(v, true)?))
        })
        .collect()
}

struct Kontext<'a> {
    s: &'a Server,
    methode: Method,
    pfad: String,
    query: Vec<(String, String)>,
    koepfe: HeaderMap,
    koerper: Option<Incoming>,
    u: Unterschrift,
}

impl Kontext<'_> {
    /// Wert eines Query-Parameters.
    fn q(&self, k: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
    }
    /// Ob ein Query-Parameter vorhanden ist (auch ohne Wert, etwa ?uploads).
    fn hat(&self, k: &str) -> bool {
        self.query.iter().any(|(n, _)| n == k)
    }
    /// Kopfwert als Text.
    fn kopf(&self, k: &str) -> Option<&str> {
        self.koepfe.get(k).and_then(|v| v.to_str().ok())
    }
}

/// Einstieg für jede HTTP-Anfrage: Gesundheit und Kennzahlen direkt, alles
/// andere über Signaturprüfung und `verteile`. Danach Anfrage-ID setzen,
/// Kennzahlen verbuchen und eine Zeile ins Zugriffsprotokoll schreiben.
pub async fn bediene(s: Arc<Server>, req: Request<Incoming>) -> Result<Antwort, Infallible> {
    let start = Instant::now();
    let id = speicher::zufall_hex(8).to_uppercase();
    let methode = req.method().clone();
    let roh = req.uri().path().to_string();
    // Gesundheit und Kennzahlen laufen an der S3-Signatur vorbei: Docker,
    // Caddy und Prometheus haben keine S3-Zugangsdaten.
    let gesund = roh == "/storr/gesund" || roh.starts_with("/minio/health/");
    let metriken = roh == "/storr/metriken";
    // Für die Kennzahlen: angekündigte Größe des Rumpfs, bevor req verbraucht wird.
    let rein = laenge(req.headers());
    let mut zugriff = "-".to_string();
    let mut r = if gesund {
        antwort(200, leer())
    } else if metriken {
        metriken_antwort(&s, &req)
    } else {
        match vorbereiten(&s, req) {
            Ok(k) => {
                zugriff = k.u.schluessel.zugriff.clone();
                let kopf = k.methode == Method::HEAD;
                let pfad = k.pfad.clone();
                match verteile(k).await {
                    Ok(a) => a,
                    Err(f) => fehler_antwort(&f, &pfad, &id, kopf),
                }
            }
            Err(f) => fehler_antwort(&f, &roh, &id, methode == Method::HEAD),
        }
    };
    setze(&mut r, "x-amz-request-id", &id);
    setze(&mut r, "server", "Storr");
    if gesund || metriken {
        return Ok(r);
    }
    s.metriken.verbuche(
        methode.as_str(),
        r.status().as_u16(),
        start.elapsed().as_secs_f64(),
        rein,
        laenge(r.headers()),
    );
    // Zugriffsprotokoll: Zeit, Zugang, Methode, Pfad, Status, Dauer, Anfrage-ID.
    eprintln!(
        "{} {zugriff} {methode} {roh} {} {}ms {id}",
        Utc::now().format("%Y-%m-%d %H:%M:%S"),
        r.status().as_u16(),
        start.elapsed().as_millis()
    );
    Ok(r)
}

/// content-length eines Kopfsatzes, 0 wenn er fehlt (gestückelte Uploads,
/// Streaming-Antworten ohne Länge).
fn laenge(h: &HeaderMap) -> u64 {
    h.get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

/// GET /storr/metriken: Kennzahlen im Prometheus-Format. Mit gesetztem
/// STORR_METRIKEN_TOKEN nur mit passendem Bearer-Token; der Vergleich läuft in
/// konstanter Zeit, damit das Token nicht über Antwortzeiten zu erraten ist.
fn metriken_antwort(s: &Server, req: &Request<Incoming>) -> Antwort {
    if req.method() != Method::GET {
        return antwort(405, leer());
    }
    if let Some(token) = &s.metriken_token {
        let gegeben = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or("");
        if !signatur::gleich(gegeben, token) {
            let mut r = antwort(401, leer());
            setze(&mut r, "www-authenticate", "Bearer");
            return r;
        }
    }
    let mut r = antwort(200, voll(s.metriken.text(crate::VERSION, &s.speicher)));
    setze(
        &mut r,
        "content-type",
        "text/plain; version=0.0.4; charset=utf-8",
    );
    r
}

/// Zerlegt die Anfrage und prüft die Signatur. Danach steht fest, welcher
/// Zugang fragt; was er darf, entscheidet erst `verteile`.
fn vorbereiten(s: &Server, req: Request<Incoming>) -> Result<Kontext<'_>, S3Fehler> {
    let (teile, koerper) = req.into_parts();
    let pfad = dekodiere(teile.uri.path(), false).ok_or(fehler::PFAD)?;
    let query = zerlege_query(teile.uri.query().unwrap_or("")).ok_or(fehler::PFAD)?;
    let u = signatur::pruefe(
        s,
        &Anfrage {
            methode: teile.method.as_str(),
            pfad: &pfad,
            query: &query,
            koepfe: &teile.headers,
        },
        Utc::now(),
    )?;
    Ok(Kontext {
        s,
        methode: teile.method,
        pfad,
        query,
        koepfe: teile.headers,
        koerper: Some(koerper),
        u,
    })
}

/// Pfad-Adressierung: /eimer/schlüssel/mit/schrägstrichen → (eimer, schlüssel).
fn zerlege_pfad(p: &str) -> (String, String) {
    let p = p.strip_prefix('/').unwrap_or(p);
    match p.split_once('/') {
        Some((e, k)) => (e.into(), k.into()),
        None => (p.into(), String::new()),
    }
}

/// Rechte prüfen (Eimer erlaubt? nur lesen?) und an Dienst, Eimer oder
/// Objekt weiterreichen.
async fn verteile(k: Kontext<'_>) -> Ergebnis {
    let (eimer, schluessel) = zerlege_pfad(&k.pfad);
    let sch = &k.u.schluessel;
    if !eimer.is_empty() && !sch.darf(&eimer) {
        return Err(fehler::ZUGRIFF);
    }
    if sch.nur_lesen && k.methode != Method::GET && k.methode != Method::HEAD {
        return Err(fehler::ZUGRIFF);
    }
    if eimer.is_empty() {
        dienst(&k)
    } else if schluessel.is_empty() {
        eimer_anfrage(k, &eimer).await
    } else {
        objekt_anfrage(k, &eimer, &schluessel).await
    }
}

// ---- Dienst ----

/// GET / : alle Eimer, die der Zugang sehen darf (ListBuckets).
fn dienst(k: &Kontext) -> Ergebnis {
    if k.methode != Method::GET {
        return Err(fehler::METHODE);
    }
    let z = esc(&k.u.schluessel.zugriff);
    let mut b = format!(
        "<ListAllMyBucketsResult xmlns=\"{S3_NS}\"><Owner><ID>{z}</ID><DisplayName>{z}</DisplayName></Owner><Buckets>"
    );
    for (name, angelegt) in k.s.speicher.eimer_liste() {
        if k.u.schluessel.darf(&name) {
            b.push_str(&format!(
                "<Bucket><Name>{}</Name><CreationDate>{}</CreationDate></Bucket>",
                esc(&name),
                iso(&angelegt)
            ));
        }
    }
    b.push_str("</Buckets></ListAllMyBucketsResult>");
    Ok(xml(200, b))
}

// ---- Eimer ----

/// Anfragen an einen Eimer: anlegen, prüfen, löschen, auflisten, Region,
/// laufende Uploads und Mehrfachlöschen.
async fn eimer_anfrage(mut k: Kontext<'_>, name: &str) -> Ergebnis {
    let sp = &k.s.speicher;
    match k.methode {
        Method::HEAD => {
            if !sp.gibt_eimer(name) {
                return Err(fehler::KEIN_EIMER);
            }
            let mut r = antwort(200, leer());
            setze(&mut r, "x-amz-bucket-region", &k.s.region);
            return Ok(r);
        }
        Method::PUT => {
            if !k.query.is_empty() {
                return Err(fehler::NICHT_UNTERSTUETZT);
            }
            // optionale LocationConstraint lesen und verwerfen
            lies_klein(&mut k, 64 << 10).await?;
            sp.lege_eimer_an(name)?;
            let mut r = antwort(200, leer());
            setze(&mut r, "location", &format!("/{name}"));
            return Ok(r);
        }
        Method::DELETE => {
            if !k.query.is_empty() {
                return Err(fehler::NICHT_UNTERSTUETZT);
            }
            if !k.u.schluessel.alle() {
                return Err(fehler::ZUGRIFF);
            }
            sp.loesche_eimer(name)?;
            return Ok(antwort(204, leer()));
        }
        Method::POST if k.hat("delete") => return loesche_mehrere(k, name).await,
        Method::POST => return Err(fehler::NICHT_UNTERSTUETZT),
        Method::GET => {}
        _ => return Err(fehler::METHODE),
    }
    if !sp.gibt_eimer(name) {
        return Err(fehler::KEIN_EIMER);
    }
    if k.hat("location") {
        // So antwortet AWS für die Standardregion.
        let region = if k.s.region == "us-east-1" {
            ""
        } else {
            k.s.region.as_str()
        };
        return Ok(xml(
            200,
            format!(
                "<LocationConstraint xmlns=\"{S3_NS}\">{}</LocationConstraint>",
                esc(region)
            ),
        ));
    }
    if k.hat("uploads") {
        let mut b = format!(
            "<ListMultipartUploadsResult xmlns=\"{S3_NS}\"><Bucket>{}</Bucket><IsTruncated>false</IsTruncated>",
            esc(name)
        );
        for u in sp.uploads(name) {
            b.push_str(&format!(
                "<Upload><Key>{}</Key><UploadId>{}</UploadId><Initiated>{}</Initiated></Upload>",
                esc(&u.schluessel),
                u.id,
                iso(&u.begonnen)
            ));
        }
        b.push_str("</ListMultipartUploadsResult>");
        return Ok(xml(200, b));
    }
    if k.hat("versioning") {
        return Ok(xml(
            200,
            format!("<VersioningConfiguration xmlns=\"{S3_NS}\"/>"),
        ));
    }
    if k.hat("notification") {
        return Ok(xml(
            200,
            format!("<NotificationConfiguration xmlns=\"{S3_NS}\"/>"),
        ));
    }
    for (n, _) in &k.query {
        if let Some(f) = fehler::ohne_einstellung(n) {
            return Err(f);
        }
        let bekannt = [
            "list-type",
            "prefix",
            "delimiter",
            "max-keys",
            "continuation-token",
            "start-after",
            "marker",
            "encoding-type",
            "fetch-owner",
            "metadata",
            "x-id",
        ];
        if !bekannt.contains(&n.as_str()) && !n.starts_with("X-Amz-") {
            return Err(fehler::NICHT_UNTERSTUETZT);
        }
    }
    liste(&k, name)
}

/// ListObjects V1 und V2: Präfix, Trenner (gemeinsame Präfixe), Blättern über
/// marker bzw. continuation-token und max-keys (höchstens 1000).
fn liste(k: &Kontext, name: &str) -> Ergebnis {
    let v2 = k.q("list-type") == Some("2");
    let mut max = 1000usize;
    if let Some(v) = k.q("max-keys") {
        let n: usize = v.parse().map_err(|_| fehler::ARGUMENT)?;
        max = max.min(n);
    }
    let url = k.q("encoding-type") == Some("url");
    let kod = |s: &str| {
        if url {
            esc(&signatur::kodiere(s, false))
        } else {
            esc(s)
        }
    };
    let praefix = k.q("prefix").unwrap_or("");
    let trenner = k.q("delimiter").unwrap_or("");
    let mut ab;
    let mut b = format!(
        "<ListBucketResult xmlns=\"{S3_NS}\"><Name>{}</Name>",
        esc(name)
    );
    if v2 {
        ab = k.q("start-after").unwrap_or("").to_string();
        if let Some(t) = k.q("continuation-token").filter(|t| !t.is_empty()) {
            let roh = URL_SAFE_NO_PAD.decode(t).map_err(|_| fehler::ARGUMENT)?;
            ab = String::from_utf8(roh).map_err(|_| fehler::ARGUMENT)?;
            b.push_str(&format!(
                "<ContinuationToken>{}</ContinuationToken>",
                esc(t)
            ));
        }
        if let Some(sa) = k.q("start-after").filter(|s| !s.is_empty()) {
            b.push_str(&format!("<StartAfter>{}</StartAfter>", kod(sa)));
        }
    } else {
        ab = k.q("marker").unwrap_or("").to_string();
        b.push_str(&format!("<Marker>{}</Marker>", kod(&ab)));
    }
    let l = k.s.speicher.liste(name, praefix, trenner, &ab, max)?;
    b.push_str(&format!("<Prefix>{}</Prefix>", kod(praefix)));
    if !trenner.is_empty() {
        b.push_str(&format!("<Delimiter>{}</Delimiter>", kod(trenner)));
    }
    b.push_str(&format!(
        "<MaxKeys>{max}</MaxKeys><IsTruncated>{}</IsTruncated>",
        l.gekappt
    ));
    if url {
        b.push_str("<EncodingType>url</EncodingType>");
    }
    if v2 {
        b.push_str(&format!(
            "<KeyCount>{}</KeyCount>",
            l.objekte.len() + l.praefixe.len()
        ));
        if l.gekappt {
            b.push_str(&format!(
                "<NextContinuationToken>{}</NextContinuationToken>",
                URL_SAFE_NO_PAD.encode(&l.naechste)
            ));
        }
    } else if l.gekappt && !trenner.is_empty() {
        b.push_str(&format!("<NextMarker>{}</NextMarker>", kod(&l.naechste)));
    }
    let besitzer = !v2 || k.q("fetch-owner") == Some("true");
    for o in &l.objekte {
        b.push_str(&format!(
            "<Contents><Key>{}</Key><LastModified>{}</LastModified><ETag>&quot;{}&quot;</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass>",
            kod(&o.schluessel),
            iso(&o.geaendert),
            o.etag,
            o.groesse
        ));
        if besitzer {
            b.push_str("<Owner><ID>storr</ID><DisplayName>storr</DisplayName></Owner>");
        }
        b.push_str("</Contents>");
    }
    for p in &l.praefixe {
        b.push_str(&format!(
            "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
            kod(p)
        ));
    }
    b.push_str("</ListBucketResult>");
    Ok(xml(200, b))
}

/// Holt alle Werte eines einfachen XML-Elements; reicht für die kleinen
/// Anfragen von DeleteObjects und CompleteMultipartUpload.
fn elemente<'a>(text: &'a str, name: &str) -> Vec<&'a str> {
    let (auf, zu) = (format!("<{name}>"), format!("</{name}>"));
    let mut l = vec![];
    let mut rest = text;
    while let Some(i) = rest.find(&auf) {
        let nach = &rest[i + auf.len()..];
        let Some(j) = nach.find(&zu) else { break };
        l.push(&nach[..j]);
        rest = &nach[j + zu.len()..];
    }
    l
}

/// Gegenstück zu `esc` für die wenigen XML-Rümpfe, die Storr liest; nur die
/// fünf Standard-Entitäten und numerische Zeichenreferenzen.
fn unesc(s: &str) -> Option<String> {
    let mut b = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        b.push_str(&rest[..i]);
        let nach = &rest[i..];
        let j = nach.find(';')?;
        let ent = &nach[1..j];
        match ent {
            "amp" => b.push('&'),
            "lt" => b.push('<'),
            "gt" => b.push('>'),
            "quot" => b.push('"'),
            "apos" => b.push('\''),
            e if e.starts_with("#x") => {
                b.push(char::from_u32(u32::from_str_radix(&e[2..], 16).ok()?)?)
            }
            e if e.starts_with('#') => b.push(char::from_u32(e[1..].parse().ok()?)?),
            _ => return None,
        }
        rest = &nach[j + 1..];
    }
    b.push_str(rest);
    Some(b)
}

/// POST ?delete: bis zu 1000 Objekte in einem Rutsch löschen, Ergebnis je
/// Objekt (oder nur Fehler im Quiet-Modus).
async fn loesche_mehrere(mut k: Kontext<'_>, name: &str) -> Ergebnis {
    let roh = lies_klein(&mut k, 2 << 20).await?;
    let text = String::from_utf8(roh).map_err(|_| fehler::XML)?;
    let objekte = elemente(&text, "Object");
    if !text.contains("<Delete") || objekte.len() > 1000 {
        return Err(fehler::XML);
    }
    let still = elemente(&text, "Quiet")
        .first()
        .is_some_and(|q| q.trim() == "true");
    let mut b = format!("<DeleteResult xmlns=\"{S3_NS}\">");
    for o in objekte {
        let schl = elemente(o, "Key")
            .first()
            .and_then(|s| unesc(s))
            .ok_or(fehler::XML)?;
        match k.s.speicher.loesche(name, &schl) {
            Ok(()) if !still => {
                b.push_str(&format!("<Deleted><Key>{}</Key></Deleted>", esc(&schl)))
            }
            Ok(()) => {}
            Err(f) => b.push_str(&format!(
                "<Error><Key>{}</Key><Code>{}</Code><Message>{}</Message></Error>",
                esc(&schl),
                f.code,
                esc(f.meldung)
            )),
        }
    }
    b.push_str("</DeleteResult>");
    Ok(xml(200, b))
}

// ---- Inhalt entgegennehmen ----

/// Liest den Inhalt in die Senke; prüft Länge, SHA-256 und Content-MD5.
async fn nimm_an(k: &mut Kontext<'_>, senke: &mut Senke) -> Result<(), S3Fehler> {
    let koerper = k.koerper.take().ok_or(fehler::INTERN)?;
    let strom = koerper.into_data_stream().map_err(io::Error::other);
    let mut leser = BufReader::new(StreamReader::new(strom));
    let gestueckelt =
        k.u.nutzlast == signatur::GESTUECKELT || k.u.nutzlast == signatur::GESTUECKELT_OFFEN;
    let laenge: Option<u64> = if gestueckelt {
        Some(
            k.kopf("x-amz-decoded-content-length")
                .and_then(|v| v.parse().ok())
                .ok_or(fehler::LAENGE)?,
        )
    } else {
        k.kopf("content-length").and_then(|v| v.parse().ok())
    };
    if gestueckelt {
        stueckelung::entstueckle(&mut leser, &k.u, senke).await?;
    } else {
        stueckelung::kopiere(&mut leser, senke).await?;
    }
    if let Some(n) = laenge
        && senke.anzahl != n
    {
        return Err(fehler::UNVOLLSTAENDIG);
    }
    if signatur::ist_hash(&k.u.nutzlast)
        && senke.sha_hex().as_deref() != Some(k.u.nutzlast.as_str())
    {
        return Err(fehler::SHA);
    }
    if let Some(v) = k.kopf("content-md5") {
        let erwartet = STANDARD
            .decode(v)
            .ok()
            .filter(|b| b.len() == 16)
            .ok_or(fehler::MD5_FORM)?;
        if erwartet != senke.md5() {
            return Err(fehler::MD5);
        }
    }
    Ok(())
}

/// Liest einen kleinen Rumpf (XML) ganz in den Speicher, mit Obergrenze und
/// Prüfung der Nutzlast-Signatur.
async fn lies_klein(k: &mut Kontext<'_>, max: u64) -> Result<Vec<u8>, S3Fehler> {
    let mit_sha = signatur::ist_hash(&k.u.nutzlast);
    let mut senke = Senke::neu(Ziel::Puffer(Vec::new()), max, mit_sha);
    nimm_an(k, &mut senke).await?;
    match senke.ziel {
        Ziel::Puffer(v) => Ok(v),
        Ziel::Datei(_) => Err(fehler::INTERN),
    }
}

/// Nimmt den Inhalt in eine tmp-Datei; liefert Pfad, Größe und MD5.
async fn in_datei(k: &mut Kontext<'_>) -> Result<(PathBuf, u64, [u8; 16]), S3Fehler> {
    let gestueckelt = k.u.nutzlast.starts_with("STREAMING-");
    if !gestueckelt && k.kopf("content-length").is_none() {
        return Err(fehler::LAENGE);
    }
    let pfad =
        k.s.speicher
            .tmp()
            .join(format!("obj-{}", speicher::zufall_hex(8)));
    let datei = tokio::fs::File::create(&pfad)
        .await
        .map_err(|_| fehler::INTERN)?;
    let mut senke = Senke::neu(
        Ziel::Datei(datei),
        k.s.max_groesse,
        signatur::ist_hash(&k.u.nutzlast),
    );
    let erg = nimm_an(k, &mut senke).await;
    let erg = match (erg, &mut senke.ziel) {
        (Ok(()), Ziel::Datei(f)) => f.sync_all().await.map_err(|_| fehler::INTERN),
        (e, _) => e,
    };
    if let Err(f) = erg {
        let _ = tokio::fs::remove_file(&pfad).await;
        return Err(f);
    }
    Ok((pfad, senke.anzahl, senke.md5()))
}

/// Inhaltstyp und die zu speichernden Köpfe (x-amz-meta-* und GESPEICHERT)
/// aus einer schreibenden Anfrage.
fn metadaten(h: &HeaderMap) -> (String, BTreeMap<String, String>) {
    let typ = h
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let mut koepfe = BTreeMap::new();
    for (k, v) in h {
        let n = k.as_str();
        if (GESPEICHERT.contains(&n) || n.starts_with("x-amz-meta-"))
            && koepfe.len() < 64
            && let Ok(v) = v.to_str()
        {
            koepfe.insert(n.to_string(), v.to_string());
        }
    }
    (typ, koepfe)
}

// ---- Objekte ----

/// Anfragen an ein Objekt: lesen, Kopf, schreiben, kopieren, löschen und die
/// Multipart-Schritte (anlegen, Teil, Teile auflisten, abschließen, abbrechen).
async fn objekt_anfrage(mut k: Kontext<'_>, eimer: &str, schluessel: &str) -> Ergebnis {
    if !speicher::gueltiger_schluessel(schluessel) {
        return Err(fehler::SCHLUESSEL_NAME);
    }
    for n in [
        "acl",
        "retention",
        "legal-hold",
        "torrent",
        "restore",
        "select",
        "attributes",
    ] {
        if k.hat(n) {
            return Err(fehler::NICHT_UNTERSTUETZT);
        }
    }
    if k.hat("tagging") {
        if k.methode == Method::GET {
            return Ok(xml(
                200,
                format!("<Tagging xmlns=\"{S3_NS}\"><TagSet/></Tagging>"),
            ));
        }
        return Err(fehler::NICHT_UNTERSTUETZT);
    }
    let upload = k.q("uploadId").map(str::to_string);
    let sp = &k.s.speicher;
    match (k.methode.clone(), upload) {
        (Method::GET | Method::HEAD, Some(id)) => liste_teile(&k, eimer, schluessel, &id),
        (Method::GET | Method::HEAD, None) => lies(&k, eimer, schluessel).await,
        (Method::PUT, Some(id)) => teil(&mut k, eimer, schluessel, &id).await,
        (Method::PUT, None) if k.kopf("x-amz-copy-source").is_some() => {
            kopiere(&k, eimer, schluessel).await
        }
        (Method::PUT, None) => {
            if !sp.gibt_eimer(eimer) {
                return Err(fehler::KEIN_EIMER);
            }
            let (pfad, groesse, md5) = in_datei(&mut k).await?;
            let (typ, koepfe) = metadaten(&k.koepfe);
            let o = Objekt {
                schluessel: schluessel.into(),
                groesse,
                etag: hex::encode(md5),
                geaendert: Utc::now(),
                typ,
                koepfe,
            };
            let o = k.s.speicher.uebernehme(eimer, &pfad, o)?;
            let mut r = antwort(200, leer());
            setze(&mut r, "etag", &format!("\"{}\"", o.etag));
            Ok(r)
        }
        (Method::DELETE, Some(id)) => {
            let u = sp.upload(eimer, schluessel, &id)?;
            sp.brich_ab(&u);
            Ok(antwort(204, leer()))
        }
        (Method::DELETE, None) => {
            sp.loesche(eimer, schluessel)?;
            Ok(antwort(204, leer()))
        }
        (Method::POST, None) if k.hat("uploads") => {
            let (typ, koepfe) = metadaten(&k.koepfe);
            let u = sp.beginne_upload(eimer, schluessel, typ, koepfe, &k.u.schluessel.zugriff)?;
            Ok(xml(
                200,
                format!(
                    "<InitiateMultipartUploadResult xmlns=\"{S3_NS}\"><Bucket>{}</Bucket><Key>{}</Key><UploadId>{}</UploadId></InitiateMultipartUploadResult>",
                    esc(eimer),
                    esc(schluessel),
                    u.id
                ),
            ))
        }
        (Method::POST, Some(id)) => schliesse(&mut k, eimer, schluessel, &id).await,
        (Method::POST, None) => Err(fehler::NICHT_UNTERSTUETZT),
        _ => Err(fehler::METHODE),
    }
}

/// Die Köpfe, die zu jedem gelesenen Objekt gehören: Typ, Länge, ETag,
/// Änderungszeit, gespeicherte Metadaten. Dazu eine CSP-Sandbox, damit im
/// Browser geöffnete HTML-Objekte keine Skripte im Namen von Storr ausführen.
fn objekt_koepfe(r: &mut Antwort, o: &Objekt) {
    setze(
        r,
        "content-type",
        if o.typ.is_empty() {
            "application/octet-stream"
        } else {
            &o.typ
        },
    );
    setze(r, "etag", &format!("\"{}\"", o.etag));
    setze(
        r,
        "last-modified",
        &httpdate::fmt_http_date(o.geaendert.into()),
    );
    setze(r, "accept-ranges", "bytes");
    for (k, v) in &o.koepfe {
        setze(r, k, v);
    }
    // Ein gespeichertes Objekt soll im Browser nie als Seite des Dienstes laufen:
    // nosniff gegen Typ-Raten, sandbox entzieht HTML und SVG Skripte und Herkunft.
    setze(r, "x-content-type-options", "nosniff");
    setze(
        r,
        "content-security-policy",
        "sandbox; default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'",
    );
}

/// Ob ein ETag in einer If-Match/If-None-Match-Liste steht (mit und ohne
/// Anführungszeichen, * passt immer).
fn etag_passt(liste: &str, etag: &str) -> bool {
    liste
        .split(',')
        .map(str::trim)
        .any(|e| e == "*" || e == etag || format!("\"{e}\"") == etag)
}

/// "bytes=a-b", "bytes=a-", "bytes=-n"; liefert den Bereich inklusive.
fn bereich(rg: &str, groesse: u64) -> Result<(u64, u64), S3Fehler> {
    let spec = rg
        .strip_prefix("bytes=")
        .filter(|s| !s.contains(','))
        .ok_or(fehler::BEREICH)?;
    let (a, b) = spec.split_once('-').ok_or(fehler::BEREICH)?;
    if a.is_empty() {
        let n: u64 = b.parse().map_err(|_| fehler::BEREICH)?;
        if n == 0 || groesse == 0 {
            return Err(fehler::BEREICH);
        }
        return Ok((groesse.saturating_sub(n), groesse - 1));
    }
    let von: u64 = a.parse().map_err(|_| fehler::BEREICH)?;
    if von >= groesse {
        return Err(fehler::BEREICH);
    }
    let bis = if b.is_empty() {
        groesse - 1
    } else {
        b.parse::<u64>()
            .map_err(|_| fehler::BEREICH)?
            .min(groesse - 1)
    };
    if bis < von {
        return Err(fehler::BEREICH);
    }
    Ok((von, bis))
}

/// GET/HEAD auf ein Objekt mit Bedingungen (If-Match, If-None-Match,
/// If-Modified-Since, If-Unmodified-Since) und Range; der Rumpf wird gestreamt.
async fn lies(k: &Kontext<'_>, eimer: &str, schluessel: &str) -> Ergebnis {
    let (o, datei) = k.s.speicher.oeffne_objekt(eimer, schluessel)?;
    let etag = format!("\"{}\"", o.etag);
    let sekunde = o.geaendert.timestamp();
    let zeit = |n: &str| {
        k.kopf(n)
            .and_then(|v| httpdate::parse_http_date(v).ok())
            .map(|t| DateTime::<Utc>::from(t).timestamp())
    };
    if let Some(v) = k.kopf("if-match")
        && !etag_passt(v, &etag)
    {
        return Err(fehler::BEDINGUNG);
    }
    let mut nicht_geaendert = false;
    if let Some(v) = k.kopf("if-none-match") {
        nicht_geaendert = etag_passt(v, &etag);
    } else if let Some(t) = zeit("if-modified-since") {
        nicht_geaendert = sekunde <= t;
    }
    if k.kopf("if-match").is_none()
        && let Some(t) = zeit("if-unmodified-since")
        && sekunde > t
    {
        return Err(fehler::BEDINGUNG);
    }
    if nicht_geaendert {
        let mut r = antwort(304, leer());
        setze(&mut r, "etag", &etag);
        return Ok(r);
    }

    let (von, bis, status) = match k.kopf("range") {
        Some(rg) => match bereich(rg, o.groesse) {
            Ok((a, b)) => (a, b, 206),
            Err(f) => {
                let mut r = fehler_antwort(&f, &k.pfad, "", k.methode == Method::HEAD);
                setze(&mut r, "content-range", &format!("bytes */{}", o.groesse));
                return Ok(r);
            }
        },
        None => (0, o.groesse.saturating_sub(1), 200),
    };
    let laenge = if o.groesse == 0 { 0 } else { bis - von + 1 };
    let koerper = if k.methode == Method::HEAD || laenge == 0 {
        leer()
    } else {
        let mut f = tokio::fs::File::from_std(datei);
        f.seek(SeekFrom::Start(von))
            .await
            .map_err(|_| fehler::INTERN)?;
        let strom = ReaderStream::with_capacity(f.take(laenge), 64 << 10).map_ok(Frame::data);
        BodyExt::boxed(StreamBody::new(strom))
    };
    let mut r = antwort(status, koerper);
    objekt_koepfe(&mut r, &o);
    for (p, n) in [
        ("response-content-type", "content-type"),
        ("response-content-disposition", "content-disposition"),
        ("response-cache-control", "cache-control"),
        ("response-content-encoding", "content-encoding"),
        ("response-content-language", "content-language"),
        ("response-expires", "expires"),
    ] {
        if let Some(v) = k.q(p) {
            setze(&mut r, n, v);
        }
    }
    setze(&mut r, "content-length", &laenge.to_string());
    if status == 206 {
        setze(
            &mut r,
            "content-range",
            &format!("bytes {von}-{bis}/{}", o.groesse),
        );
    }
    Ok(r)
}

/// PUT mit x-amz-copy-source: kopiert ein Objekt, auch zwischen Eimern, wenn
/// der Zugang beide darf. Metadaten werden übernommen oder ersetzt
/// (x-amz-metadata-directive).
async fn kopiere(k: &Kontext<'_>, eimer: &str, schluessel: &str) -> Ergebnis {
    let quelle = k
        .kopf("x-amz-copy-source")
        .and_then(|v| dekodiere(v, false))
        .ok_or(fehler::ARGUMENT)?;
    let quelle = quelle.split("?versionId=").next().unwrap_or("");
    let (von_eimer, von_schl) = zerlege_pfad(&format!("/{}", quelle.trim_start_matches('/')));
    if von_eimer.is_empty() || von_schl.is_empty() {
        return Err(fehler::ARGUMENT);
    }
    if !k.u.schluessel.darf(&von_eimer) {
        return Err(fehler::ZUGRIFF);
    }
    if !k.s.speicher.gibt_eimer(eimer) {
        return Err(fehler::KEIN_EIMER);
    }
    let (q, datei) = k.s.speicher.oeffne_objekt(&von_eimer, &von_schl)?;
    let pfad =
        k.s.speicher
            .tmp()
            .join(format!("obj-{}", speicher::zufall_hex(8)));
    let ergebnis = (async {
        let mut von = tokio::fs::File::from_std(datei);
        let mut nach = tokio::fs::File::create(&pfad).await?;
        tokio::io::copy(&mut von, &mut nach).await?;
        nach.sync_all().await
    })
    .await;
    if ergebnis.is_err() {
        let _ = tokio::fs::remove_file(&pfad).await;
        return Err(fehler::INTERN);
    }
    let (typ, koepfe) = if k.kopf("x-amz-metadata-directive") == Some("REPLACE") {
        metadaten(&k.koepfe)
    } else {
        (q.typ.clone(), q.koepfe.clone())
    };
    let o = Objekt {
        schluessel: schluessel.into(),
        groesse: q.groesse,
        etag: q.etag.clone(),
        geaendert: Utc::now(),
        typ,
        koepfe,
    };
    let o = k.s.speicher.uebernehme(eimer, &pfad, o)?;
    Ok(xml(
        200,
        format!(
            "<CopyObjectResult xmlns=\"{S3_NS}\"><LastModified>{}</LastModified><ETag>&quot;{}&quot;</ETag></CopyObjectResult>",
            iso(&o.geaendert),
            o.etag
        ),
    ))
}

/// PUT ?partNumber&uploadId: nimmt ein Teil eines Multipart-Uploads an.
/// UploadPartCopy wird nicht unterstützt.
async fn teil(k: &mut Kontext<'_>, eimer: &str, schluessel: &str, id: &str) -> Ergebnis {
    if k.kopf("x-amz-copy-source").is_some() {
        return Err(fehler::NICHT_UNTERSTUETZT);
    }
    let nummer: u32 = k
        .q("partNumber")
        .and_then(|v| v.parse().ok())
        .filter(|n| (1..=10000).contains(n))
        .ok_or(fehler::ARGUMENT)?;
    let u = k.s.speicher.upload(eimer, schluessel, id)?;
    let (pfad, groesse, md5) = in_datei(k).await?;
    let t = k.s.speicher.lege_teil_ab(&u, nummer, &pfad, groesse, md5)?;
    let mut r = antwort(200, leer());
    setze(&mut r, "etag", &format!("\"{}\"", t.etag));
    Ok(r)
}

/// GET ?uploadId: bisher abgelegte Teile eines Uploads (ListParts).
fn liste_teile(k: &Kontext<'_>, eimer: &str, schluessel: &str, id: &str) -> Ergebnis {
    let u = k.s.speicher.upload(eimer, schluessel, id)?;
    let mut b = format!(
        "<ListPartsResult xmlns=\"{S3_NS}\"><Bucket>{}</Bucket><Key>{}</Key><UploadId>{id}</UploadId><IsTruncated>false</IsTruncated>",
        esc(eimer),
        esc(schluessel)
    );
    for t in k.s.speicher.teile(&u) {
        b.push_str(&format!(
            "<Part><PartNumber>{}</PartNumber><LastModified>{}</LastModified><ETag>&quot;{}&quot;</ETag><Size>{}</Size></Part>",
            t.nummer,
            iso(&t.geaendert),
            t.etag,
            t.groesse
        ));
    }
    b.push_str("</ListPartsResult>");
    Ok(xml(200, b))
}

/// POST ?uploadId: schließt einen Multipart-Upload nach der Teileliste im
/// Rumpf ab.
async fn schliesse(k: &mut Kontext<'_>, eimer: &str, schluessel: &str, id: &str) -> Ergebnis {
    let u = k.s.speicher.upload(eimer, schluessel, id)?;
    let roh = lies_klein(k, 4 << 20).await?;
    let text = String::from_utf8(roh).map_err(|_| fehler::XML)?;
    let mut wunsch = vec![];
    for p in elemente(&text, "Part") {
        let n: u32 = elemente(p, "PartNumber")
            .first()
            .and_then(|v| v.trim().parse().ok())
            .ok_or(fehler::XML)?;
        let e = elemente(p, "ETag")
            .first()
            .and_then(|v| unesc(v.trim()))
            .ok_or(fehler::XML)?;
        wunsch.push((n, e));
    }
    let s = k.s;
    let max = s.max_groesse;
    let speicher = Arc::clone(&s.speicher);
    let o = tokio::task::spawn_blocking(move || speicher.schliesse_upload(&u, &wunsch, max))
        .await
        .map_err(|_| fehler::INTERN)??;
    Ok(xml(
        200,
        format!(
            "<CompleteMultipartUploadResult xmlns=\"{S3_NS}\"><Location>/{}/{}</Location><Bucket>{}</Bucket><Key>{}</Key><ETag>&quot;{}&quot;</ETag></CompleteMultipartUploadResult>",
            esc(eimer),
            esc(schluessel),
            esc(eimer),
            esc(schluessel),
            o.etag
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bereiche() {
        assert_eq!(bereich("bytes=0-9", 100), Ok((0, 9)));
        assert_eq!(bereich("bytes=90-", 100), Ok((90, 99)));
        assert_eq!(bereich("bytes=-10", 100), Ok((90, 99)));
        assert_eq!(bereich("bytes=50-500", 100), Ok((50, 99)));
        assert!(bereich("bytes=100-", 100).is_err());
        assert!(bereich("bytes=0-1,5-6", 100).is_err());
    }

    #[test]
    fn xml_helfer() {
        let t = "<Delete><Object><Key>a&amp;b</Key></Object><Object><Key>c</Key></Object></Delete>";
        let o = elemente(t, "Object");
        assert_eq!(o.len(), 2);
        assert_eq!(unesc(elemente(o[0], "Key")[0]).unwrap(), "a&b");
        assert_eq!(esc("<a&'\">"), "&lt;a&amp;&apos;&quot;&gt;");
    }
}

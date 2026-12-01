//! Storr ist ein kleiner S3-kompatibler Objektspeicher für das Homelab.
//!
//! Er kann, was Anwendungen wie Nexora und Werkzeuge wie mc oder rclone
//! brauchen: Eimer, Objekte, Auflisten, Multipart-Uploads, Kopieren und
//! vorsignierte Adressen. Bewusst nicht: Versionierung, Richtlinien,
//! Replikation, Verschlüsselung auf dem Server. Ablage ist ein Ordner.

mod api;
mod fehler;
mod metriken;
mod signatur;
mod speicher;
mod stueckelung;

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Deserialize;
use tokio::net::TcpListener;

use speicher::Speicher;

pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Ein Zugang. Eimer leer oder "*" heißt: alle Eimer, dazu das Recht, Eimer
/// zu löschen.
#[derive(Deserialize)]
pub struct Schluessel {
    pub zugriff: String,
    pub geheimnis: String,
    #[serde(default)]
    pub eimer: Vec<String>,
    #[serde(default)]
    pub nur_lesen: bool,
}

impl Schluessel {
    /// Zugang ohne Eimer-Beschränkung: darf alle Eimer und Eimer löschen.
    pub fn alle(&self) -> bool {
        self.eimer.is_empty() || self.eimer.iter().any(|e| e == "*")
    }
    /// Ob der Zugang auf diesen Eimer zugreifen darf.
    pub fn darf(&self, eimer: &str) -> bool {
        self.alle() || self.eimer.iter().any(|e| e == eimer)
    }
}

/// Alles, was jede Anfrage braucht; einmal beim Start gebaut und per Arc an
/// die Verbindungen verteilt.
pub struct Server {
    /// Ablage und Index der Objekte.
    pub speicher: Arc<Speicher>,
    /// Zugänge nach Zugriffsschlüssel (Access Key).
    pub zugaenge: HashMap<String, Arc<Schluessel>>,
    /// Region, die in Signaturen erwartet und an Klienten gemeldet wird.
    pub region: String,
    /// Größtes erlaubtes Objekt in Bytes.
    pub max_groesse: u64,
    /// Zähler für /storr/metriken.
    pub metriken: metriken::Zaehler,
    /// Token für /storr/metriken; None heißt: ohne Anmeldung abrufbar.
    pub metriken_token: Option<String>,
}

/// Umgebungsvariable mit Vorgabe; leer zählt wie nicht gesetzt.
fn umgebung(name: &str, vorgabe: &str) -> String {
    std::env::var(name)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| vorgabe.to_string())
}

/// Meldung ausgeben und mit Status 1 enden, für Fehler beim Start.
fn abbruch(meldung: impl std::fmt::Display) -> ! {
    eprintln!("storr: {meldung}");
    std::process::exit(1)
}

/// Hauptzugang aus STORR_ZUGRIFF/STORR_GEHEIMNIS, weitere aus der JSON-Datei
/// STORR_SCHLUESSEL.
fn lade_zugaenge() -> Result<HashMap<String, Arc<Schluessel>>, String> {
    let mut m = HashMap::new();
    if let Ok(z) = std::env::var("STORR_ZUGRIFF").map(|z| z.trim().to_string())
        && !z.is_empty()
    {
        let g = std::env::var("STORR_GEHEIMNIS").unwrap_or_default();
        if g.len() < 16 {
            return Err("STORR_GEHEIMNIS fehlt oder ist kürzer als 16 Zeichen".into());
        }
        m.insert(
            z.clone(),
            Arc::new(Schluessel {
                zugriff: z,
                geheimnis: g,
                eimer: vec![],
                nur_lesen: false,
            }),
        );
    }
    if let Some(pfad) = std::env::var("STORR_SCHLUESSEL")
        .ok()
        .filter(|p| !p.is_empty())
    {
        let b = std::fs::read(&pfad).map_err(|e| format!("STORR_SCHLUESSEL {pfad}: {e}"))?;
        let l: Vec<Schluessel> =
            serde_json::from_slice(&b).map_err(|e| format!("STORR_SCHLUESSEL: {e}"))?;
        for k in l {
            if k.zugriff.is_empty() || k.geheimnis.len() < 16 {
                return Err(format!(
                    "STORR_SCHLUESSEL: Zugang {:?} unvollständig (Geheimnis mind. 16 Zeichen)",
                    k.zugriff
                ));
            }
            if m.contains_key(&k.zugriff) {
                return Err(format!("STORR_SCHLUESSEL: Zugang {:?} doppelt", k.zugriff));
            }
            m.insert(k.zugriff.clone(), Arc::new(k));
        }
    }
    if m.is_empty() {
        return Err(
            "kein Zugang: STORR_ZUGRIFF/STORR_GEHEIMNIS oder STORR_SCHLUESSEL setzen".into(),
        );
    }
    Ok(m)
}

/// Für den Docker-Healthcheck: fragt den laufenden Dienst ab.
fn gesund(adresse: &str) -> i32 {
    let ziel = if adresse.starts_with(':') {
        format!("127.0.0.1{adresse}")
    } else {
        adresse.replace("0.0.0.0", "127.0.0.1")
    };
    let Ok(ziel) = ziel.parse() else { return 1 };
    let Ok(mut s) = TcpStream::connect_timeout(&ziel, Duration::from_secs(5)) else {
        return 1;
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    if s.write_all(b"GET /storr/gesund HTTP/1.0\r\nHost: storr\r\n\r\n")
        .is_err()
    {
        return 1;
    }
    let mut b = [0u8; 16];
    match s.read(&mut b) {
        Ok(n) if b[..n].starts_with(b"HTTP/1.0 200") || b[..n].starts_with(b"HTTP/1.1 200") => 0,
        _ => 1,
    }
}

/// Start: Argumente (--version, --gesund), Einstellungen aus der Umgebung,
/// Zugänge und Speicher laden, dann Verbindungen annehmen, bis SIGTERM oder
/// Strg+C kommt. Jede Verbindung läuft in einer eigenen Tokio-Aufgabe.
#[tokio::main]
async fn main() {
    let adresse = umgebung("STORR_ADRESSE", ":9000");
    match std::env::args().nth(1).as_deref() {
        Some("--version" | "-version") => {
            println!("storr {VERSION}");
            return;
        }
        Some("--gesund" | "-gesund") => std::process::exit(gesund(&adresse)),
        Some(a) => abbruch(format!(
            "unbekanntes Argument {a:?} (bekannt: --version, --gesund)"
        )),
        None => {}
    }

    let daten = umgebung("STORR_DATEN", "/daten");
    let region = umgebung("STORR_REGION", "us-east-1");
    let max_groesse: u64 = umgebung("STORR_MAX_GROESSE", &(5u64 << 30).to_string())
        .parse()
        .ok()
        .filter(|n| *n > 0)
        .unwrap_or_else(|| abbruch("STORR_MAX_GROESSE ist keine positive Zahl"));
    let zugaenge = lade_zugaenge().unwrap_or_else(|e| abbruch(e));
    let speicher = Arc::new(
        Speicher::oeffne(&daten).unwrap_or_else(|e| abbruch(format!("Speicher {daten}: {e}"))),
    );
    for (n, anzahl, groesse) in speicher.belegung() {
        eprintln!("Eimer {n}: {anzahl} Objekte, {groesse} Bytes");
    }

    let s = Arc::new(Server {
        speicher: Arc::clone(&speicher),
        zugaenge,
        region,
        max_groesse,
        metriken: metriken::Zaehler::neu(),
        metriken_token: std::env::var("STORR_METRIKEN_TOKEN")
            .ok()
            .filter(|t| !t.is_empty()),
    });
    let bind = if adresse.starts_with(':') {
        format!("0.0.0.0{adresse}")
    } else {
        adresse.clone()
    };
    let lauscher = TcpListener::bind(&bind)
        .await
        .unwrap_or_else(|e| abbruch(format!("{bind}: {e}")));
    eprintln!(
        "Storr {VERSION} lauscht auf {bind}, Daten in {daten}, {} Zugänge",
        s.zugaenge.len()
    );

    // Liegengebliebene Multipart-Uploads nach 7 Tagen entfernen.
    let aufraeumen = Arc::clone(&speicher);
    tokio::spawn(async move {
        let mut takt = tokio::time::interval(Duration::from_secs(3600));
        loop {
            takt.tick().await;
            let sp = Arc::clone(&aufraeumen);
            if let Ok(n) = tokio::task::spawn_blocking(move || sp.raeume_auf(7 * 24)).await
                && n > 0
            {
                eprintln!("{n} liegengebliebene Uploads entfernt");
            }
        }
    });

    let term = sigterm();
    tokio::pin!(term);
    loop {
        tokio::select! {
            verbindung = lauscher.accept() => {
                let Ok((strom, _)) = verbindung else { continue };
                let s = Arc::clone(&s);
                tokio::spawn(async move {
                    let dienst = service_fn(move |req| api::bediene(Arc::clone(&s), req));
                    let _ = http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(30))
                        .max_buf_size(256 << 10)
                        .serve_connection(TokioIo::new(strom), dienst)
                        .await;
                });
            }
            _ = &mut term => {
                eprintln!("SIGTERM, Storr endet");
                // Halbfertige Uploads liegen in tmp/ und werden beim Start entfernt.
                return;
            }
            _ = tokio::signal::ctrl_c() => return,
        }
    }
}

/// Wartet auf SIGTERM (docker stop, systemd). Windows kennt das Signal nicht,
/// dort beendet nur Strg+C.
#[cfg(unix)]
async fn sigterm() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).unwrap_or_else(|e| abbruch(e));
    term.recv().await;
}

#[cfg(not(unix))]
async fn sigterm() {
    std::future::pending::<()>().await;
}

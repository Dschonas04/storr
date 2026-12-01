//! Kennzahlen für Prometheus unter `GET /storr/metriken`.
//!
//! Gezählt wird beim Beantworten jeder Anfrage (siehe `api::bediene`): Anzahl
//! je Methode und Statusklasse, aufsummierte Dauer und die übertragenen Bytes
//! laut `content-length`. Die Belegung je Eimer kommt beim Abruf frisch aus dem
//! Index im Speicher, kostet also keine Plattenzugriffe.
//!
//! Mit gesetztem `STORR_METRIKEN_TOKEN` verlangt der Abruf den Kopf
//! `Authorization: Bearer <token>`; ohne Token ist er offen, wie `/storr/gesund`.
//! Schlüsselnamen oder Zugangsdaten tauchen in den Kennzahlen nie auf, nur
//! Eimernamen.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::Mutex;
use std::time::Instant;

use crate::speicher::Speicher;

/// Summen zu einer Kombination aus Methode und Statusklasse.
#[derive(Default, Clone, Copy)]
struct Summe {
    anzahl: u64,
    sekunden: f64,
    bytes_rein: u64,
    bytes_raus: u64,
}

/// Eine Zählerkennzahl: Name, Hilfetext und wie ihr Wert aus der Summe kommt.
type Block = (&'static str, &'static str, fn(&Summe) -> String);

/// Laufende Zähler. Ein Mutex reicht: der kritische Abschnitt ist ein
/// Map-Zugriff, viel kürzer als jede Anfrage, die ihn auslöst.
pub struct Zaehler {
    start: Instant,
    werte: Mutex<BTreeMap<(String, &'static str), Summe>>,
}

/// Fasst Statuscodes zu Klassen zusammen, damit die Zahl der Zeitreihen klein
/// bleibt (Prometheus mag keine beliebig vielen Label-Werte).
fn klasse(status: u16) -> &'static str {
    match status {
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        _ => "5xx",
    }
}

/// Nur die bekannten HTTP-Methoden werden als Label übernommen, alles andere
/// landet unter "andere". Sonst könnte jeder mit erfundenen Methoden die
/// Zeitreihen aufblähen.
fn methode(m: &str) -> String {
    match m {
        "GET" | "HEAD" | "PUT" | "POST" | "DELETE" | "OPTIONS" => m.to_string(),
        _ => "andere".to_string(),
    }
}

impl Zaehler {
    pub fn neu() -> Self {
        Zaehler {
            start: Instant::now(),
            werte: Mutex::new(BTreeMap::new()),
        }
    }

    /// Eine beantwortete Anfrage verbuchen.
    pub fn verbuche(&self, m: &str, status: u16, sekunden: f64, rein: u64, raus: u64) {
        let mut w = self.werte.lock().unwrap();
        let e = w.entry((methode(m), klasse(status))).or_default();
        e.anzahl += 1;
        e.sekunden += sekunden;
        e.bytes_rein += rein;
        e.bytes_raus += raus;
    }

    /// Alle Kennzahlen im Textformat 0.0.4 von Prometheus.
    pub fn text(&self, version: &str, speicher: &Speicher) -> String {
        let mut t = String::new();
        let w = self.werte.lock().unwrap().clone();

        let _ = writeln!(t, "# HELP storr_info Version des laufenden Storr.");
        let _ = writeln!(t, "# TYPE storr_info gauge");
        let _ = writeln!(
            t,
            "storr_info{{version=\"{}\",sprache=\"rust\"}} 1",
            esc(version)
        );

        let _ = writeln!(t, "# HELP storr_laufzeit_sekunden Sekunden seit dem Start.");
        let _ = writeln!(t, "# TYPE storr_laufzeit_sekunden gauge");
        let _ = writeln!(
            t,
            "storr_laufzeit_sekunden {:.0}",
            self.start.elapsed().as_secs_f64()
        );

        // Je Kennzahl ein Block mit HELP/TYPE, dann eine Zeile je Kombination.
        let bloecke: [Block; 4] = [
            ("storr_anfragen_gesamt", "Beantwortete S3-Anfragen.", |s| {
                s.anzahl.to_string()
            }),
            (
                "storr_anfragen_sekunden_gesamt",
                "Aufsummierte Bearbeitungszeit.",
                |s| format!("{:.6}", s.sekunden),
            ),
            (
                "storr_bytes_empfangen_gesamt",
                "Empfangene Nutzdaten laut content-length.",
                |s| s.bytes_rein.to_string(),
            ),
            (
                "storr_bytes_gesendet_gesamt",
                "Gesendete Nutzdaten laut content-length.",
                |s| s.bytes_raus.to_string(),
            ),
        ];
        for (name, hilfe, wert) in bloecke {
            let _ = writeln!(t, "# HELP {name} {hilfe}");
            let _ = writeln!(t, "# TYPE {name} counter");
            for ((m, k), s) in &w {
                let _ = writeln!(t, "{name}{{methode=\"{m}\",status=\"{k}\"}} {}", wert(s));
            }
        }

        let belegung = speicher.belegung();
        let _ = writeln!(t, "# HELP storr_eimer_objekte Objekte je Eimer.");
        let _ = writeln!(t, "# TYPE storr_eimer_objekte gauge");
        for (n, anzahl, _) in &belegung {
            let _ = writeln!(t, "storr_eimer_objekte{{eimer=\"{}\"}} {anzahl}", esc(n));
        }
        let _ = writeln!(t, "# HELP storr_eimer_bytes Belegte Bytes je Eimer.");
        let _ = writeln!(t, "# TYPE storr_eimer_bytes gauge");
        for (n, _, groesse) in &belegung {
            let _ = writeln!(t, "storr_eimer_bytes{{eimer=\"{}\"}} {groesse}", esc(n));
        }
        t
    }
}

/// Label-Werte nach Prometheus-Regeln maskieren (Backslash, Anführungszeichen,
/// Zeilenumbruch). Eimernamen enthalten die zwar nie, aber die Version kommt
/// von außen.
fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn klassen_und_methoden() {
        assert_eq!(klasse(204), "2xx");
        assert_eq!(klasse(404), "4xx");
        assert_eq!(klasse(503), "5xx");
        assert_eq!(methode("GET"), "GET");
        assert_eq!(methode("BREW"), "andere");
    }

    #[test]
    fn textformat() {
        let dir = std::env::temp_dir().join(format!("storr-metriken-{}", std::process::id()));
        let sp = Speicher::oeffne(&dir).unwrap();
        sp.lege_eimer_an("test").unwrap();
        let z = Zaehler::neu();
        z.verbuche("PUT", 200, 0.5, 10, 0);
        z.verbuche("PUT", 200, 0.25, 5, 0);
        z.verbuche("GET", 404, 0.1, 0, 120);
        let t = z.text("2.1.0", &sp);
        assert!(t.contains("storr_info{version=\"2.1.0\",sprache=\"rust\"} 1"));
        assert!(t.contains("storr_anfragen_gesamt{methode=\"PUT\",status=\"2xx\"} 2"));
        assert!(t.contains("storr_bytes_empfangen_gesamt{methode=\"PUT\",status=\"2xx\"} 15"));
        assert!(t.contains("storr_bytes_gesendet_gesamt{methode=\"GET\",status=\"4xx\"} 120"));
        assert!(t.contains("storr_eimer_objekte{eimer=\"test\"} 0"));
        let _ = std::fs::remove_dir_all(dir);
    }
}

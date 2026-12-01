//! Ablage im Dateisystem.
//!
//! Aufbau unter dem Datenordner:
//!
//! ```text
//! eimer/<name>/eimer.json          Anlagedatum
//! eimer/<name>/<ab>/<sha256>       Inhalt eines Objekts
//! eimer/<name>/<ab>/<sha256>.json  Metadaten, darin auch der Schlüssel
//! teile/<upload-id>/...            laufende Multipart-Uploads
//! tmp/                             halbfertige Dateien, beim Start geleert
//! ```
//!
//! Der Dateiname ist der SHA-256 des Schlüssels. Damit kann kein Schlüssel den
//! Ordner verlassen, und Sonderzeichen machen dem Dateisystem keine Probleme.
//! Den Index aller Schlüssel hält der Dienst im Speicher.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use chrono::{DateTime, Utc};
use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::fehler::{self, S3Fehler};

pub const MIN_TEIL: u64 = 5 << 20;

#[derive(Clone, Serialize, Deserialize)]
pub struct Objekt {
    pub schluessel: String,
    pub groesse: u64,
    pub etag: String,
    pub geaendert: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub typ: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub koepfe: BTreeMap<String, String>,
}

#[derive(Clone, Serialize, Deserialize)]
struct EimerDatei {
    name: String,
    angelegt: DateTime<Utc>,
}

pub struct Eimer {
    pub name: String,
    pub angelegt: DateTime<Utc>,
    objekte: HashMap<String, Objekt>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Upload {
    pub id: String,
    pub eimer: String,
    pub schluessel: String,
    pub begonnen: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub typ: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub koepfe: BTreeMap<String, String>,
    #[serde(default)]
    pub besitzer: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Teil {
    pub nummer: u32,
    pub groesse: u64,
    pub etag: String,
    pub geaendert: DateTime<Utc>,
}

pub struct Auflistung {
    pub objekte: Vec<Objekt>,
    pub praefixe: Vec<String>,
    pub gekappt: bool,
    pub naechste: String,
}

pub struct Speicher {
    wurzel: PathBuf,
    eimer: RwLock<HashMap<String, Eimer>>,
}

/// Plattenfehler protokollieren und als allgemeinen S3-Fehler melden; Pfade
/// und Details bleiben im Log und gehen nicht an den Klienten.
fn intern(e: io::Error) -> S3Fehler {
    eprintln!("Speicherfehler: {e}");
    fehler::INTERN
}

/// Eimernamen nach den S3-Regeln: 3 bis 63 Zeichen, Kleinbuchstaben, Ziffern,
/// Bindestrich und Punkt, vorne und hinten Buchstabe oder Ziffer. Damit kann
/// ein Eimername auch kein `..` oder `/` als Pfadteil enthalten.
pub fn gueltiger_eimer(n: &str) -> bool {
    let b = n.as_bytes();
    let rand = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    (3..=63).contains(&b.len())
        && b.iter().all(|&c| rand(c) || c == b'-' || c == b'.')
        && rand(b[0])
        && rand(b[b.len() - 1])
        && !n.contains("..")
}

/// Objektschlüssel: nicht leer, höchstens 1024 Bytes, keine Nullbytes. Mehr
/// muss nicht geprüft werden, denn auf der Platte steht nur ihr SHA-256.
pub fn gueltiger_schluessel(k: &str) -> bool {
    !k.is_empty() && k.len() <= 1024 && !k.contains('\0')
}

/// Upload-IDs sind 24 Zufallsbytes als Hex; alles andere wird gar nicht erst
/// als Ordnername benutzt.
pub fn gueltige_id(id: &str) -> bool {
    id.len() == 48 && id.bytes().all(|c| c.is_ascii_hexdigit())
}

/// `n` Bytes aus dem Zufallsgenerator des Systems als Hex-Text.
pub fn zufall_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).expect("Zufall");
    hex::encode(b)
}

/// Schreibt eine kleine Datei so, dass Leser nur alt oder neu sehen, nie halb:
/// erst in tmp/, dann fsync, dann rename über das Ziel.
fn schreibe_atomar(tmp: &Path, ziel: &Path, inhalt: &[u8]) -> io::Result<()> {
    let pfad = tmp.join(format!("meta-{}", zufall_hex(8)));
    let mut f = fs::File::create(&pfad)?;
    let erg = f
        .write_all(inhalt)
        .and_then(|_| f.sync_all())
        .and_then(|_| fs::rename(&pfad, ziel));
    if erg.is_err() {
        let _ = fs::remove_file(&pfad);
    }
    erg
}

impl Speicher {
    /// Öffnet (oder legt an) den Datenordner, räumt tmp/ von abgebrochenen
    /// Schreibvorgängen und liest alle Eimer samt Metadaten in den Index.
    pub fn oeffne(wurzel: impl Into<PathBuf>) -> io::Result<Self> {
        let wurzel = wurzel.into();
        for d in ["eimer", "teile", "tmp"] {
            fs::create_dir_all(wurzel.join(d))?;
        }
        for r in fs::read_dir(wurzel.join("tmp"))?.flatten() {
            let _ = fs::remove_file(r.path());
        }
        let mut eimer = HashMap::new();
        for e in fs::read_dir(wurzel.join("eimer"))?.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if e.path().is_dir() && gueltiger_eimer(&name) {
                eimer.insert(name.clone(), lade_eimer(&e.path(), &name)?);
            }
        }
        Ok(Speicher {
            wurzel,
            eimer: RwLock::new(eimer),
        })
    }

    /// Ordner für Zwischendateien. Liegt auf derselben Platte wie die Objekte,
    /// damit das abschließende rename atomar bleibt.
    pub fn tmp(&self) -> PathBuf {
        self.wurzel.join("tmp")
    }

    /// Ablageort eines Objekts: eimer/<name>/<2 Zeichen>/<sha256(schlüssel)>.
    /// Der Schlüssel selbst landet nie im Dateinamen, also kann kein Schlüssel
    /// wie `../../etc` den Datenordner verlassen.
    fn pfad(&self, eimer: &str, schluessel: &str) -> PathBuf {
        let x = hex::encode(Sha256::digest(schluessel.as_bytes()));
        self.wurzel.join("eimer").join(eimer).join(&x[..2]).join(x)
    }

    // ---- Eimer ----

    /// Alle Eimer mit Anlagezeit, nach Namen sortiert.
    pub fn eimer_liste(&self) -> Vec<(String, DateTime<Utc>)> {
        let m = self.eimer.read().unwrap();
        let mut l: Vec<_> = m.values().map(|e| (e.name.clone(), e.angelegt)).collect();
        l.sort();
        l
    }

    /// Ob ein Eimer existiert (nur Index, ohne Plattenzugriff).
    pub fn gibt_eimer(&self, name: &str) -> bool {
        self.eimer.read().unwrap().contains_key(name)
    }

    /// Legt einen Eimer an: Namen prüfen, Ordner und eimer.json schreiben, dann
    /// in den Index aufnehmen.
    pub fn lege_eimer_an(&self, name: &str) -> Result<(), S3Fehler> {
        if !gueltiger_eimer(name) {
            return Err(fehler::EIMER_NAME);
        }
        let mut m = self.eimer.write().unwrap();
        if m.contains_key(name) {
            return Err(fehler::EIMER_DA);
        }
        let ordner = self.wurzel.join("eimer").join(name);
        fs::create_dir_all(&ordner).map_err(intern)?;
        let angelegt = Utc::now();
        let b = serde_json::to_vec(&EimerDatei {
            name: name.into(),
            angelegt,
        })
        .unwrap();
        schreibe_atomar(&self.tmp(), &ordner.join("eimer.json"), &b).map_err(intern)?;
        m.insert(
            name.into(),
            Eimer {
                name: name.into(),
                angelegt,
                objekte: HashMap::new(),
            },
        );
        Ok(())
    }

    /// Löscht einen leeren Eimer; mit Objekten darin lehnt S3 das ab
    /// (BucketNotEmpty), Storr ebenso.
    pub fn loesche_eimer(&self, name: &str) -> Result<(), S3Fehler> {
        let mut m = self.eimer.write().unwrap();
        let e = m.get(name).ok_or(fehler::KEIN_EIMER)?;
        if !e.objekte.is_empty() {
            return Err(fehler::EIMER_VOLL);
        }
        fs::remove_dir_all(self.wurzel.join("eimer").join(name)).map_err(intern)?;
        m.remove(name);
        Ok(())
    }

    // ---- Objekte ----

    /// Metadaten eines Objekts aus dem Index (für HEAD und Bedingungen).
    pub fn kopf(&self, eimer: &str, schluessel: &str) -> Result<Objekt, S3Fehler> {
        let m = self.eimer.read().unwrap();
        let e = m.get(eimer).ok_or(fehler::KEIN_EIMER)?;
        e.objekte
            .get(schluessel)
            .cloned()
            .ok_or(fehler::KEIN_OBJEKT)
    }

    /// Metadaten und Datei; die Datei bleibt lesbar, auch wenn das Objekt
    /// währenddessen ersetzt wird, denn rename tauscht nur den Namen.
    pub fn oeffne_objekt(
        &self,
        eimer: &str,
        schluessel: &str,
    ) -> Result<(Objekt, fs::File), S3Fehler> {
        let m = self.eimer.read().unwrap();
        let e = m.get(eimer).ok_or(fehler::KEIN_EIMER)?;
        let o = e
            .objekte
            .get(schluessel)
            .cloned()
            .ok_or(fehler::KEIN_OBJEKT)?;
        let f = fs::File::open(self.pfad(eimer, schluessel)).map_err(intern)?;
        Ok((o, f))
    }

    /// Legt eine fertige tmp-Datei als Objekt ab.
    pub fn uebernehme(&self, eimer: &str, tmp: &Path, o: Objekt) -> Result<Objekt, S3Fehler> {
        let meta = serde_json::to_vec(&o).unwrap();
        let ziel = self.pfad(eimer, &o.schluessel);
        let mut m = self.eimer.write().unwrap();
        let Some(e) = m.get_mut(eimer) else {
            let _ = fs::remove_file(tmp);
            return Err(fehler::KEIN_EIMER);
        };
        let erg = fs::create_dir_all(ziel.parent().unwrap())
            .and_then(|_| schreibe_atomar(&self.tmp(), &ziel.with_extension("json"), &meta))
            .and_then(|_| fs::rename(tmp, &ziel));
        if let Err(err) = erg {
            let _ = fs::remove_file(tmp);
            return Err(intern(err));
        }
        e.objekte.insert(o.schluessel.clone(), o.clone());
        Ok(o)
    }

    /// Entfernt ein Objekt aus Index und Platte. Erst der Index, damit ein
    /// gleichzeitiger Leser es nicht mehr findet, dann Datei und .json.
    pub fn loesche(&self, eimer: &str, schluessel: &str) -> Result<(), S3Fehler> {
        let mut m = self.eimer.write().unwrap();
        let e = m.get_mut(eimer).ok_or(fehler::KEIN_EIMER)?;
        if e.objekte.remove(schluessel).is_none() {
            return Ok(()); // S3 meldet auch für fehlende Objekte Erfolg
        }
        let p = self.pfad(eimer, schluessel);
        let _ = fs::remove_file(&p);
        let _ = fs::remove_file(p.with_extension("json"));
        Ok(())
    }

    /// Objekte nach `ab` (ausschließlich), nach Präfix gefiltert, am Trenner
    /// zusammengefasst.
    pub fn liste(
        &self,
        eimer: &str,
        praefix: &str,
        trenner: &str,
        ab: &str,
        max: usize,
    ) -> Result<Auflistung, S3Fehler> {
        let mut treffer: Vec<Objekt> = {
            let m = self.eimer.read().unwrap();
            let e = m.get(eimer).ok_or(fehler::KEIN_EIMER)?;
            e.objekte
                .values()
                .filter(|o| o.schluessel.starts_with(praefix) && o.schluessel.as_str() > ab)
                .cloned()
                .collect()
        };
        treffer.sort_by(|a, b| a.schluessel.cmp(&b.schluessel));
        let mut a = Auflistung {
            objekte: vec![],
            praefixe: vec![],
            gekappt: false,
            naechste: String::new(),
        };
        let mut gesehen = HashSet::new();
        let mut anzahl = 0;
        for o in treffer {
            if !trenner.is_empty()
                && let Some(i) = o.schluessel[praefix.len()..].find(trenner)
            {
                let p = o.schluessel[..praefix.len() + i + trenner.len()].to_string();
                if gesehen.contains(&p) || p.as_str() <= ab {
                    continue;
                }
                if anzahl == max {
                    a.gekappt = true;
                    break;
                }
                gesehen.insert(p.clone());
                a.naechste = p.clone();
                a.praefixe.push(p);
                anzahl += 1;
                continue;
            }
            if anzahl == max {
                a.gekappt = true;
                break;
            }
            a.naechste = o.schluessel.clone();
            a.objekte.push(o);
            anzahl += 1;
        }
        Ok(a)
    }

    /// Je Eimer Anzahl Objekte und Summe der Größen, für das Startprotokoll und
    /// /storr/metriken.
    pub fn belegung(&self) -> Vec<(String, usize, u64)> {
        let m = self.eimer.read().unwrap();
        let mut l: Vec<_> = m
            .values()
            .map(|e| {
                (
                    e.name.clone(),
                    e.objekte.len(),
                    e.objekte.values().map(|o| o.groesse).sum(),
                )
            })
            .collect();
        l.sort();
        l
    }

    // ---- Multipart ----

    /// Ordner eines laufenden Multipart-Uploads unter teile/<id>.
    fn upload_ordner(&self, id: &str) -> PathBuf {
        self.wurzel.join("teile").join(id)
    }

    /// Startet einen Multipart-Upload: neue Zufalls-ID, Ordner anlegen und
    /// upload.json mit Ziel, Typ und Köpfen ablegen.
    pub fn beginne_upload(
        &self,
        eimer: &str,
        schluessel: &str,
        typ: String,
        koepfe: BTreeMap<String, String>,
        besitzer: &str,
    ) -> Result<Upload, S3Fehler> {
        if !gueltiger_schluessel(schluessel) {
            return Err(fehler::SCHLUESSEL_NAME);
        }
        if !self.gibt_eimer(eimer) {
            return Err(fehler::KEIN_EIMER);
        }
        let u = Upload {
            id: zufall_hex(24),
            eimer: eimer.into(),
            schluessel: schluessel.into(),
            begonnen: Utc::now(),
            typ,
            koepfe,
            besitzer: besitzer.into(),
        };
        let ordner = self.upload_ordner(&u.id);
        fs::create_dir_all(&ordner).map_err(intern)?;
        schreibe_atomar(
            &self.tmp(),
            &ordner.join("upload.json"),
            &serde_json::to_vec(&u).unwrap(),
        )
        .map_err(intern)?;
        Ok(u)
    }

    /// Lädt einen laufenden Upload und prüft, dass er zu Eimer und Schlüssel der
    /// Anfrage gehört; sonst könnte man mit fremder ID Teile unterschieben.
    pub fn upload(&self, eimer: &str, schluessel: &str, id: &str) -> Result<Upload, S3Fehler> {
        if !gueltige_id(id) {
            return Err(fehler::KEIN_UPLOAD);
        }
        let b = fs::read(self.upload_ordner(id).join("upload.json"))
            .map_err(|_| fehler::KEIN_UPLOAD)?;
        let u: Upload = serde_json::from_slice(&b).map_err(|_| fehler::KEIN_UPLOAD)?;
        if u.eimer != eimer || u.schluessel != schluessel {
            return Err(fehler::KEIN_UPLOAD);
        }
        Ok(u)
    }

    /// Alle laufenden Uploads eines Eimers (ListMultipartUploads).
    pub fn uploads(&self, eimer: &str) -> Vec<Upload> {
        let mut l: Vec<Upload> = fs::read_dir(self.wurzel.join("teile"))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| fs::read(e.path().join("upload.json")).ok())
            .filter_map(|b| serde_json::from_slice::<Upload>(&b).ok())
            .filter(|u| u.eimer == eimer)
            .collect();
        l.sort_by(|a, b| a.schluessel.cmp(&b.schluessel));
        l
    }

    /// Übernimmt ein empfangenes Teil aus tmp/ als teil-<nummer>; ein Teil mit
    /// gleicher Nummer wird ersetzt, wie bei S3.
    pub fn lege_teil_ab(
        &self,
        u: &Upload,
        nummer: u32,
        tmp: &Path,
        groesse: u64,
        md5: [u8; 16],
    ) -> Result<Teil, S3Fehler> {
        let t = Teil {
            nummer,
            groesse,
            etag: hex::encode(md5),
            geaendert: Utc::now(),
        };
        let ordner = self.upload_ordner(&u.id);
        if !ordner.is_dir() {
            let _ = fs::remove_file(tmp);
            return Err(fehler::KEIN_UPLOAD);
        }
        let name = ordner.join(format!("teil-{nummer:05}"));
        let erg = schreibe_atomar(
            &self.tmp(),
            &name.with_extension("json"),
            &serde_json::to_vec(&t).unwrap(),
        )
        .and_then(|_| fs::rename(tmp, &name));
        if let Err(e) = erg {
            let _ = fs::remove_file(tmp);
            return Err(intern(e));
        }
        Ok(t)
    }

    /// Alle abgelegten Teile eines Uploads, nach Nummer sortiert.
    pub fn teile(&self, u: &Upload) -> Vec<Teil> {
        let mut l: Vec<Teil> = fs::read_dir(self.upload_ordner(&u.id))
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| {
                let n = e.file_name().to_string_lossy().to_string();
                n.starts_with("teil-") && n.ends_with(".json")
            })
            .filter_map(|e| fs::read(e.path()).ok())
            .filter_map(|b| serde_json::from_slice::<Teil>(&b).ok())
            .collect();
        l.sort_by_key(|t| t.nummer);
        l
    }

    /// Schließt einen Upload ab: prüft Reihenfolge, ETags und Mindestgröße der
    /// gewünschten Teile, fügt sie zu einem Objekt zusammen und berechnet den
    /// Multipart-ETag (MD5 über die Teil-MD5s plus `-<anzahl>`).
    pub fn schliesse_upload(
        &self,
        u: &Upload,
        wunsch: &[(u32, String)],
        max: u64,
    ) -> Result<Objekt, S3Fehler> {
        let vorhanden: HashMap<u32, Teil> =
            self.teile(u).into_iter().map(|t| (t.nummer, t)).collect();
        if wunsch.is_empty() {
            return Err(fehler::TEIL);
        }
        let tmp = self.tmp().join(format!("obj-{}", zufall_hex(8)));
        let erg = (|| -> Result<Objekt, S3Fehler> {
            let mut f = fs::File::create(&tmp).map_err(intern)?;
            let mut alle = Md5::new();
            let mut summe = 0u64;
            let mut letzte = 0u32;
            for (i, (nummer, etag)) in wunsch.iter().enumerate() {
                if *nummer <= letzte {
                    return Err(fehler::REIHENFOLGE);
                }
                letzte = *nummer;
                let t = vorhanden
                    .get(nummer)
                    .filter(|t| t.etag == etag.trim_matches('"'))
                    .ok_or(fehler::TEIL)?;
                if i + 1 < wunsch.len() && t.groesse < MIN_TEIL {
                    return Err(fehler::ZU_KLEIN);
                }
                summe += t.groesse;
                if summe > max {
                    return Err(fehler::ZU_GROSS);
                }
                let mut teil =
                    fs::File::open(self.upload_ordner(&u.id).join(format!("teil-{nummer:05}")))
                        .map_err(intern)?;
                io::copy(&mut teil, &mut f).map_err(intern)?;
                alle.update(hex::decode(&t.etag).unwrap_or_default());
            }
            f.sync_all().map_err(intern)?;
            Ok(Objekt {
                schluessel: u.schluessel.clone(),
                groesse: summe,
                etag: format!("{}-{}", hex::encode(alle.finalize()), wunsch.len()),
                geaendert: Utc::now(),
                typ: u.typ.clone(),
                koepfe: u.koepfe.clone(),
            })
        })();
        let o = match erg {
            Ok(o) => o,
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
        };
        let o = self.uebernehme(&u.eimer, &tmp, o)?;
        let _ = fs::remove_dir_all(self.upload_ordner(&u.id));
        Ok(o)
    }

    /// Bricht einen Upload ab und löscht seine Teile.
    pub fn brich_ab(&self, u: &Upload) {
        let _ = fs::remove_dir_all(self.upload_ordner(&u.id));
    }

    /// Entfernt Uploads, die länger als `stunden` liegen.
    pub fn raeume_auf(&self, stunden: i64) -> usize {
        let mut n = 0;
        for e in fs::read_dir(self.wurzel.join("teile"))
            .into_iter()
            .flatten()
            .flatten()
        {
            let name = e.file_name().to_string_lossy().to_string();
            if !gueltige_id(&name) {
                continue;
            }
            let alt = match fs::read(e.path().join("upload.json"))
                .ok()
                .and_then(|b| serde_json::from_slice::<Upload>(&b).ok())
            {
                Some(u) => Utc::now().signed_duration_since(u.begonnen).num_hours() > stunden,
                None => true,
            };
            if alt && fs::remove_dir_all(e.path()).is_ok() {
                n += 1;
            }
        }
        n
    }
}

/// Liest einen Eimer beim Start: eimer.json für die Anlagezeit, dann jede
/// Objekt-.json. Kaputte oder verwaiste Dateien werden übersprungen statt den
/// Start zu verhindern.
fn lade_eimer(ordner: &Path, name: &str) -> io::Result<Eimer> {
    let angelegt = fs::read(ordner.join("eimer.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<EimerDatei>(&b).ok())
        .map(|d| d.angelegt)
        .unwrap_or_else(Utc::now);
    let mut objekte = HashMap::new();
    for unter in fs::read_dir(ordner)?.flatten() {
        if !unter.path().is_dir() {
            continue;
        }
        for d in fs::read_dir(unter.path())?.flatten() {
            let p = d.path();
            if p.extension().is_some_and(|e| e == "json") {
                let b = fs::read(&p)?;
                let o: Objekt = serde_json::from_slice(&b)
                    .map_err(|e| io::Error::other(format!("{}: {e}", p.display())))?;
                // Metadaten ohne Inhalt: halb gelöscht, ignorieren.
                if p.with_extension("").exists() {
                    objekte.insert(o.schluessel.clone(), o);
                }
            }
        }
    }
    Ok(Eimer {
        name: name.into(),
        angelegt,
        objekte,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn neu() -> (Speicher, PathBuf) {
        let d = std::env::temp_dir().join(format!("storr-test-{}", zufall_hex(6)));
        (Speicher::oeffne(&d).unwrap(), d)
    }

    fn lege(s: &Speicher, eimer: &str, k: &str, inhalt: &[u8]) -> Result<Objekt, S3Fehler> {
        let tmp = s.tmp().join(zufall_hex(4));
        fs::write(&tmp, inhalt).unwrap();
        let o = Objekt {
            schluessel: k.into(),
            groesse: inhalt.len() as u64,
            etag: hex::encode(Md5::digest(inhalt)),
            geaendert: Utc::now(),
            typ: String::new(),
            koepfe: BTreeMap::new(),
        };
        s.uebernehme(eimer, &tmp, o)
    }

    #[test]
    fn pfade_bleiben_im_ordner() {
        let (s, d) = neu();
        s.lege_eimer_an("ein").unwrap();
        for n in ["../x", "..", "a/b", "A", "ab", "-ab", "a..b"] {
            assert!(s.lege_eimer_an(n).is_err(), "Eimer {n:?} angenommen");
        }
        for k in ["../../etc/passwd", "/abs"] {
            lege(&s, "ein", k, b"1").unwrap();
            assert!(s.pfad("ein", k).starts_with(d.join("eimer/ein")));
        }
        assert!(!gueltiger_schluessel("x\0y"));
        // Nach Neustart ist alles wieder da.
        let s2 = Speicher::oeffne(&d).unwrap();
        assert_eq!(s2.kopf("ein", "../../etc/passwd").unwrap().groesse, 1);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn auflisten() {
        let (s, d) = neu();
        s.lege_eimer_an("liste").unwrap();
        for k in ["a", "o/1", "o/2", "o/u/3", "z"] {
            lege(&s, "liste", k, k.as_bytes()).unwrap();
        }
        let a = s.liste("liste", "", "/", "", 1000).unwrap();
        assert_eq!(
            a.objekte
                .iter()
                .map(|o| o.schluessel.as_str())
                .collect::<Vec<_>>(),
            ["a", "z"]
        );
        assert_eq!(a.praefixe, ["o/"]);
        let mut alle = vec![];
        let mut ab = String::new();
        loop {
            let a = s.liste("liste", "", "", &ab, 2).unwrap();
            alle.extend(a.objekte.iter().map(|o| o.schluessel.clone()));
            if !a.gekappt {
                break;
            }
            ab = a.naechste;
        }
        assert_eq!(alle, ["a", "o/1", "o/2", "o/u/3", "z"]);
        s.loesche("liste", "a").unwrap();
        s.loesche("liste", "gibtsnicht").unwrap();
        assert_eq!(s.kopf("liste", "a").err(), Some(fehler::KEIN_OBJEKT));
        fs::remove_dir_all(d).unwrap();
    }
}

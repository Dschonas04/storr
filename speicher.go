package main

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Speicher legt Objekte im Dateisystem ab.
//
// Aufbau unter dem Datenordner:
//
//	eimer/<name>/eimer.json          Anlagedatum
//	eimer/<name>/<ab>/<sha256>       Inhalt eines Objekts
//	eimer/<name>/<ab>/<sha256>.json  Metadaten, darin auch der Schluessel
//	teile/<upload-id>/...            laufende Multipart-Uploads
//	tmp/                             halbfertige Dateien, beim Start geleert
//
// Der Dateiname ist der SHA-256 des Schluessels. Damit kann kein Schluessel
// den Ordner verlassen (kein "../"), und Sonderzeichen oder sehr lange
// Schluessel machen dem Dateisystem keine Probleme. Den Index aller Schluessel
// haelt der Dienst im Speicher; er wird beim Start aus den .json gelesen.
type Speicher struct {
	wurzel string
	mu     sync.RWMutex
	eimer  map[string]*Eimer
}

type Eimer struct {
	Name     string             `json:"name"`
	Angelegt time.Time          `json:"angelegt"`
	objekte  map[string]*Objekt // Schluessel -> Metadaten
}

type Objekt struct {
	Schluessel string            `json:"schluessel"`
	Groesse    int64             `json:"groesse"`
	ETag       string            `json:"etag"`
	Geaendert  time.Time         `json:"geaendert"`
	Typ        string            `json:"typ,omitempty"`
	Koepfe     map[string]string `json:"koepfe,omitempty"` // Content-Disposition, x-amz-meta-* ...
}

type Upload struct {
	ID         string            `json:"id"`
	Eimer      string            `json:"eimer"`
	Schluessel string            `json:"schluessel"`
	Begonnen   time.Time         `json:"begonnen"`
	Typ        string            `json:"typ,omitempty"`
	Koepfe     map[string]string `json:"koepfe,omitempty"`
	Besitzer   string            `json:"besitzer"`
}

type Teil struct {
	Nummer    int       `json:"nummer"`
	Groesse   int64     `json:"groesse"`
	ETag      string    `json:"etag"`
	Geaendert time.Time `json:"geaendert"`
}

var (
	errKeinEimer     = errors.New("Eimer fehlt")
	errEimerDa       = errors.New("Eimer existiert")
	errEimerVoll     = errors.New("Eimer nicht leer")
	errKeinObjekt    = errors.New("Objekt fehlt")
	errKeinUpload    = errors.New("Upload fehlt")
	errFalscherTeil  = errors.New("Teil passt nicht")
	errZuKlein       = errors.New("Teil zu klein")
	errReihenfolge   = errors.New("Teile nicht aufsteigend")
	errPruefsumme    = errors.New("Pruefsumme passt nicht")
	errZuGross       = errors.New("Objekt zu gross")
	errUngueltigName = errors.New("ungueltiger Name")
	errUngueltigSchl = errors.New("ungueltiger Schluessel")
)

const minTeil = 5 << 20

func OeffneSpeicher(wurzel string) (*Speicher, error) {
	for _, d := range []string{"eimer", "teile", "tmp"} {
		if err := os.MkdirAll(filepath.Join(wurzel, d), 0o750); err != nil {
			return nil, err
		}
	}
	// Reste abgebrochener Schreibvorgaenge.
	reste, _ := os.ReadDir(filepath.Join(wurzel, "tmp"))
	for _, r := range reste {
		os.RemoveAll(filepath.Join(wurzel, "tmp", r.Name()))
	}
	s := &Speicher{wurzel: wurzel, eimer: map[string]*Eimer{}}
	namen, err := os.ReadDir(filepath.Join(wurzel, "eimer"))
	if err != nil {
		return nil, err
	}
	for _, n := range namen {
		if !n.IsDir() || !gueltigerEimer(n.Name()) {
			continue
		}
		e, err := s.ladeEimer(n.Name())
		if err != nil {
			return nil, fmt.Errorf("Eimer %s: %w", n.Name(), err)
		}
		s.eimer[e.Name] = e
	}
	return s, nil
}

func (s *Speicher) ladeEimer(name string) (*Eimer, error) {
	ordner := filepath.Join(s.wurzel, "eimer", name)
	e := &Eimer{Name: name, objekte: map[string]*Objekt{}}
	if b, err := os.ReadFile(filepath.Join(ordner, "eimer.json")); err == nil {
		json.Unmarshal(b, e)
	}
	e.Name = name
	err := filepath.WalkDir(ordner, func(pfad string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(pfad, ".json") || d.Name() == "eimer.json" {
			return nil
		}
		b, err := os.ReadFile(pfad)
		if err != nil {
			return err
		}
		var o Objekt
		if err := json.Unmarshal(b, &o); err != nil {
			return fmt.Errorf("%s: %w", pfad, err)
		}
		if _, err := os.Stat(strings.TrimSuffix(pfad, ".json")); err != nil {
			return nil // Metadaten ohne Inhalt: halb geloescht, ignorieren
		}
		e.objekte[o.Schluessel] = &o
		return nil
	})
	return e, err
}

func gueltigerEimer(n string) bool {
	if len(n) < 3 || len(n) > 63 {
		return false
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '.') {
			return false
		}
	}
	ende := func(c byte) bool { return 'a' <= c && c <= 'z' || '0' <= c && c <= '9' }
	return ende(n[0]) && ende(n[len(n)-1]) && !strings.Contains(n, "..")
}

func gueltigerSchluessel(k string) bool {
	return k != "" && len(k) <= 1024 && utf8.ValidString(k) && !strings.ContainsRune(k, 0)
}

func (s *Speicher) pfad(eimer, schluessel string) string {
	h := sha256.Sum256([]byte(schluessel))
	x := hex.EncodeToString(h[:])
	return filepath.Join(s.wurzel, "eimer", eimer, x[:2], x)
}

// ---- Eimer ----

func (s *Speicher) Eimer() []*Eimer {
	s.mu.RLock()
	defer s.mu.RUnlock()
	l := make([]*Eimer, 0, len(s.eimer))
	for _, e := range s.eimer {
		l = append(l, e)
	}
	sort.Slice(l, func(i, j int) bool { return l[i].Name < l[j].Name })
	return l
}

func (s *Speicher) GibtEimer(name string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.eimer[name]
	return ok
}

func (s *Speicher) LegeEimerAn(name string) error {
	if !gueltigerEimer(name) {
		return errUngueltigName
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.eimer[name]; ok {
		return errEimerDa
	}
	ordner := filepath.Join(s.wurzel, "eimer", name)
	if err := os.MkdirAll(ordner, 0o750); err != nil {
		return err
	}
	e := &Eimer{Name: name, Angelegt: time.Now().UTC(), objekte: map[string]*Objekt{}}
	b, _ := json.Marshal(e)
	if err := schreibeAtomar(s.tmp(), filepath.Join(ordner, "eimer.json"), b); err != nil {
		return err
	}
	s.eimer[name] = e
	return nil
}

func (s *Speicher) LoescheEimer(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.eimer[name]
	if !ok {
		return errKeinEimer
	}
	if len(e.objekte) > 0 {
		return errEimerVoll
	}
	if err := os.RemoveAll(filepath.Join(s.wurzel, "eimer", name)); err != nil {
		return err
	}
	delete(s.eimer, name)
	return nil
}

// ---- Objekte ----

func (s *Speicher) Kopf(eimer, schluessel string) (*Objekt, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.eimer[eimer]
	if !ok {
		return nil, errKeinEimer
	}
	o, ok := e.objekte[schluessel]
	if !ok {
		return nil, errKeinObjekt
	}
	k := *o
	return &k, nil
}

// Oeffne liefert Metadaten und Datei. Die Datei bleibt lesbar, auch wenn das
// Objekt waehrenddessen ueberschrieben wird: rename ersetzt nur den Namen.
func (s *Speicher) Oeffne(eimer, schluessel string) (*Objekt, *os.File, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.eimer[eimer]
	if !ok {
		return nil, nil, errKeinEimer
	}
	o, ok := e.objekte[schluessel]
	if !ok {
		return nil, nil, errKeinObjekt
	}
	f, err := os.Open(s.pfad(eimer, schluessel))
	if err != nil {
		return nil, nil, err
	}
	k := *o
	return &k, f, nil
}

// Schreibe nimmt den Inhalt entgegen. pruefeSha (hex) und pruefeMd5 (roh)
// sind optional; passt eine nicht, wird nichts gespeichert.
func (s *Speicher) Schreibe(eimer, schluessel string, r io.Reader, groesse, maxGroesse int64, typ string, koepfe map[string]string, pruefeSha string, pruefeMd5 []byte) (*Objekt, error) {
	if !gueltigerSchluessel(schluessel) {
		return nil, errUngueltigSchl
	}
	if !s.GibtEimer(eimer) {
		return nil, errKeinEimer
	}
	tmp, md, n, err := s.schreibeTmp(r, groesse, maxGroesse, pruefeSha, pruefeMd5)
	if err != nil {
		return nil, err
	}
	o := &Objekt{Schluessel: schluessel, Groesse: n, ETag: hex.EncodeToString(md), Geaendert: time.Now().UTC(), Typ: typ, Koepfe: koepfe}
	return o, s.uebernehme(eimer, tmp, o)
}

func (s *Speicher) tmp() string { return filepath.Join(s.wurzel, "tmp") }

func (s *Speicher) schreibeTmp(r io.Reader, groesse, maxGroesse int64, pruefeSha string, pruefeMd5 []byte) (string, []byte, int64, error) {
	f, err := os.CreateTemp(s.tmp(), "obj-")
	if err != nil {
		return "", nil, 0, err
	}
	weg := func() { f.Close(); os.Remove(f.Name()) }
	m := md5.New()
	h := sha256.New()
	ziele := []io.Writer{f, m}
	if pruefeSha != "" {
		ziele = append(ziele, h)
	}
	n, err := io.Copy(io.MultiWriter(ziele...), io.LimitReader(r, maxGroesse+1))
	if err != nil {
		weg()
		return "", nil, 0, err
	}
	if n > maxGroesse {
		weg()
		return "", nil, 0, errZuGross
	}
	if groesse >= 0 && n != groesse {
		weg()
		return "", nil, 0, io.ErrUnexpectedEOF
	}
	md := m.Sum(nil)
	if pruefeSha != "" && hex.EncodeToString(h.Sum(nil)) != pruefeSha {
		weg()
		return "", nil, 0, errPruefsumme
	}
	if pruefeMd5 != nil && string(pruefeMd5) != string(md) {
		weg()
		return "", nil, 0, errPruefsumme
	}
	if err := f.Sync(); err != nil {
		weg()
		return "", nil, 0, err
	}
	if err := f.Close(); err != nil {
		os.Remove(f.Name())
		return "", nil, 0, err
	}
	return f.Name(), md, n, nil
}

// uebernehme legt eine fertige tmp-Datei als Objekt ab.
func (s *Speicher) uebernehme(eimer, tmp string, o *Objekt) error {
	meta, _ := json.Marshal(o)
	ziel := s.pfad(eimer, o.Schluessel)
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.eimer[eimer]
	if !ok {
		os.Remove(tmp)
		return errKeinEimer
	}
	if err := os.MkdirAll(filepath.Dir(ziel), 0o750); err != nil {
		os.Remove(tmp)
		return err
	}
	// Erst die Metadaten, dann der Inhalt: stuerzt der Dienst dazwischen ab,
	// zeigt die .json auf den alten Inhalt oder auf nichts, beides faengt
	// ladeEimer ab.
	if err := schreibeAtomar(s.tmp(), ziel+".json", meta); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, ziel); err != nil {
		os.Remove(tmp)
		return err
	}
	e.objekte[o.Schluessel] = o
	return nil
}

func (s *Speicher) Loesche(eimer, schluessel string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.eimer[eimer]
	if !ok {
		return errKeinEimer
	}
	if _, ok := e.objekte[schluessel]; !ok {
		return nil // S3 meldet auch fuer fehlende Objekte Erfolg
	}
	p := s.pfad(eimer, schluessel)
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	os.Remove(p + ".json")
	delete(e.objekte, schluessel)
	return nil
}

// Liste liefert die Objekte ab einem Startschluessel (ausschliesslich),
// gefiltert nach Praefix, mit Zusammenfassung an einem Trenner.
type Auflistung struct {
	Objekte  []*Objekt
	Praefixe []string
	Gekappt  bool
	Naechste string // letzter gelieferter Schluessel oder Praefix
}

func (s *Speicher) Liste(eimer, praefix, trenner, ab string, max int) (*Auflistung, error) {
	s.mu.RLock()
	e, ok := s.eimer[eimer]
	if !ok {
		s.mu.RUnlock()
		return nil, errKeinEimer
	}
	schl := make([]string, 0, len(e.objekte))
	for k := range e.objekte {
		if strings.HasPrefix(k, praefix) && k > ab {
			schl = append(schl, k)
		}
	}
	objekte := make(map[string]Objekt, len(schl))
	for _, k := range schl {
		objekte[k] = *e.objekte[k]
	}
	s.mu.RUnlock()
	sort.Strings(schl)

	a := &Auflistung{}
	gesehen := map[string]bool{}
	anzahl := 0
	for _, k := range schl {
		if trenner != "" {
			if i := strings.Index(k[len(praefix):], trenner); i >= 0 {
				p := k[:len(praefix)+i+len(trenner)]
				if gesehen[p] || p <= ab {
					continue
				}
				if anzahl == max {
					a.Gekappt = true
					break
				}
				gesehen[p] = true
				a.Praefixe = append(a.Praefixe, p)
				a.Naechste = p
				anzahl++
				continue
			}
		}
		if anzahl == max {
			a.Gekappt = true
			break
		}
		o := objekte[k]
		a.Objekte = append(a.Objekte, &o)
		a.Naechste = k
		anzahl++
	}
	return a, nil
}

// Kopiere legt eine Kopie an, auf Wunsch mit neuen Metadaten.
func (s *Speicher) Kopiere(vonEimer, vonSchl, nachEimer, nachSchl string, typ string, koepfe map[string]string, ersetzen bool) (*Objekt, error) {
	quelle, f, err := s.Oeffne(vonEimer, vonSchl)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if !ersetzen {
		typ, koepfe = quelle.Typ, quelle.Koepfe
	}
	return s.Schreibe(nachEimer, nachSchl, f, quelle.Groesse, quelle.Groesse, typ, koepfe, "", nil)
}

// ---- Multipart ----

func neueID() string {
	b := make([]byte, 24)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func gueltigeID(id string) bool {
	if len(id) != 48 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

func (s *Speicher) uploadOrdner(id string) string { return filepath.Join(s.wurzel, "teile", id) }

func (s *Speicher) BeginneUpload(eimer, schluessel, typ string, koepfe map[string]string, besitzer string) (*Upload, error) {
	if !gueltigerSchluessel(schluessel) {
		return nil, errUngueltigSchl
	}
	if !s.GibtEimer(eimer) {
		return nil, errKeinEimer
	}
	u := &Upload{ID: neueID(), Eimer: eimer, Schluessel: schluessel, Begonnen: time.Now().UTC(), Typ: typ, Koepfe: koepfe, Besitzer: besitzer}
	if err := os.MkdirAll(s.uploadOrdner(u.ID), 0o750); err != nil {
		return nil, err
	}
	b, _ := json.Marshal(u)
	return u, schreibeAtomar(s.tmp(), filepath.Join(s.uploadOrdner(u.ID), "upload.json"), b)
}

func (s *Speicher) Upload(eimer, schluessel, id string) (*Upload, error) {
	if !gueltigeID(id) {
		return nil, errKeinUpload
	}
	b, err := os.ReadFile(filepath.Join(s.uploadOrdner(id), "upload.json"))
	if err != nil {
		return nil, errKeinUpload
	}
	var u Upload
	if err := json.Unmarshal(b, &u); err != nil || u.Eimer != eimer || u.Schluessel != schluessel {
		return nil, errKeinUpload
	}
	return &u, nil
}

func (s *Speicher) Uploads(eimer string) []*Upload {
	eintraege, _ := os.ReadDir(filepath.Join(s.wurzel, "teile"))
	var l []*Upload
	for _, e := range eintraege {
		b, err := os.ReadFile(filepath.Join(s.uploadOrdner(e.Name()), "upload.json"))
		if err != nil {
			continue
		}
		var u Upload
		if json.Unmarshal(b, &u) == nil && u.Eimer == eimer {
			l = append(l, &u)
		}
	}
	sort.Slice(l, func(i, j int) bool { return l[i].Schluessel < l[j].Schluessel })
	return l
}

func (s *Speicher) SchreibeTeil(u *Upload, nummer int, r io.Reader, groesse, maxGroesse int64, pruefeSha string, pruefeMd5 []byte) (*Teil, error) {
	tmp, md, n, err := s.schreibeTmp(r, groesse, maxGroesse, pruefeSha, pruefeMd5)
	if err != nil {
		return nil, err
	}
	t := &Teil{Nummer: nummer, Groesse: n, ETag: hex.EncodeToString(md), Geaendert: time.Now().UTC()}
	ordner := s.uploadOrdner(u.ID)
	if _, err := os.Stat(ordner); err != nil {
		os.Remove(tmp)
		return nil, errKeinUpload
	}
	b, _ := json.Marshal(t)
	name := filepath.Join(ordner, fmt.Sprintf("teil-%05d", nummer))
	if err := schreibeAtomar(s.tmp(), name+".json", b); err != nil {
		os.Remove(tmp)
		return nil, err
	}
	if err := os.Rename(tmp, name); err != nil {
		os.Remove(tmp)
		return nil, err
	}
	return t, nil
}

func (s *Speicher) Teile(u *Upload) []*Teil {
	eintraege, _ := os.ReadDir(s.uploadOrdner(u.ID))
	var l []*Teil
	for _, e := range eintraege {
		if !strings.HasPrefix(e.Name(), "teil-") || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.uploadOrdner(u.ID), e.Name()))
		if err != nil {
			continue
		}
		var t Teil
		if json.Unmarshal(b, &t) == nil {
			l = append(l, &t)
		}
	}
	sort.Slice(l, func(i, j int) bool { return l[i].Nummer < l[j].Nummer })
	return l
}

type GewuenschterTeil struct {
	Nummer int
	ETag   string
}

func (s *Speicher) SchliesseUpload(u *Upload, wunsch []GewuenschterTeil, maxGroesse int64) (*Objekt, error) {
	vorhanden := map[int]*Teil{}
	for _, t := range s.Teile(u) {
		vorhanden[t.Nummer] = t
	}
	if len(wunsch) == 0 {
		return nil, errFalscherTeil
	}
	f, err := os.CreateTemp(s.tmp(), "obj-")
	if err != nil {
		return nil, err
	}
	weg := func() { f.Close(); os.Remove(f.Name()) }
	m := md5.New()
	alle := md5.New()
	var summe int64
	letzte := 0
	for i, w := range wunsch {
		if w.Nummer <= letzte {
			weg()
			return nil, errReihenfolge
		}
		letzte = w.Nummer
		t, ok := vorhanden[w.Nummer]
		if !ok || strings.Trim(w.ETag, `"`) != t.ETag {
			weg()
			return nil, errFalscherTeil
		}
		if i < len(wunsch)-1 && t.Groesse < minTeil {
			weg()
			return nil, errZuKlein
		}
		summe += t.Groesse
		if summe > maxGroesse {
			weg()
			return nil, errZuGross
		}
		teil, err := os.Open(filepath.Join(s.uploadOrdner(u.ID), fmt.Sprintf("teil-%05d", t.Nummer)))
		if err != nil {
			weg()
			return nil, err
		}
		_, err = io.Copy(io.MultiWriter(f, m), teil)
		teil.Close()
		if err != nil {
			weg()
			return nil, err
		}
		roh, _ := hex.DecodeString(t.ETag)
		alle.Write(roh)
	}
	if err := f.Sync(); err != nil {
		weg()
		return nil, err
	}
	f.Close()
	o := &Objekt{
		Schluessel: u.Schluessel, Groesse: summe,
		ETag:      fmt.Sprintf("%s-%d", hex.EncodeToString(alle.Sum(nil)), len(wunsch)),
		Geaendert: time.Now().UTC(), Typ: u.Typ, Koepfe: u.Koepfe,
	}
	if err := s.uebernehme(u.Eimer, f.Name(), o); err != nil {
		return nil, err
	}
	os.RemoveAll(s.uploadOrdner(u.ID))
	return o, nil
}

func (s *Speicher) BrichAb(u *Upload) error {
	return os.RemoveAll(s.uploadOrdner(u.ID))
}

// RaeumeAuf entfernt Uploads, die laenger als alter liegen.
func (s *Speicher) RaeumeAuf(alter time.Duration) int {
	eintraege, _ := os.ReadDir(filepath.Join(s.wurzel, "teile"))
	n := 0
	for _, e := range eintraege {
		b, err := os.ReadFile(filepath.Join(s.uploadOrdner(e.Name()), "upload.json"))
		var u Upload
		if err != nil || json.Unmarshal(b, &u) != nil || time.Since(u.Begonnen) > alter {
			if gueltigeID(e.Name()) {
				os.RemoveAll(s.uploadOrdner(e.Name()))
				n++
			}
		}
	}
	return n
}

// Belegung liefert Anzahl und Groesse je Eimer.
func (s *Speicher) Belegung() map[string][2]int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m := map[string][2]int64{}
	for n, e := range s.eimer {
		var g int64
		for _, o := range e.objekte {
			g += o.Groesse
		}
		m[n] = [2]int64{int64(len(e.objekte)), g}
	}
	return m
}

func schreibeAtomar(tmpOrdner, ziel string, inhalt []byte) error {
	f, err := os.CreateTemp(tmpOrdner, "meta-")
	if err != nil {
		return err
	}
	if _, err := f.Write(inhalt); err != nil {
		f.Close()
		os.Remove(f.Name())
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(f.Name())
		return err
	}
	f.Close()
	if err := os.Rename(f.Name(), ziel); err != nil {
		os.Remove(f.Name())
		return err
	}
	return nil
}

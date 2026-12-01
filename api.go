package main

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const s3NS = "http://s3.amazonaws.com/doc/2006-03-01/"

// Schluessel ist ein Zugang. Eimer leer oder "*" heisst: alle Eimer, dazu
// das Recht, Eimer anzulegen und zu loeschen.
type Schluessel struct {
	Zugriff   string   `json:"zugriff"`
	Geheimnis string   `json:"geheimnis"`
	Eimer     []string `json:"eimer"`
	NurLesen  bool     `json:"nur_lesen"`
}

func (k *Schluessel) alle() bool {
	return len(k.Eimer) == 0 || enthaelt(k.Eimer, "*")
}

func (k *Schluessel) darf(eimer string) bool {
	return k.alle() || enthaelt(k.Eimer, eimer)
}

type Server struct {
	speicher   *Speicher
	zugaenge   map[string]*Schluessel
	region     string
	maxGroesse int64
}

func (s *Server) schluessel(zugriff string) *Schluessel { return s.zugaenge[zugriff] }

type antwortSchreiber struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (a *antwortSchreiber) WriteHeader(c int) { a.status = c; a.ResponseWriter.WriteHeader(c) }
func (a *antwortSchreiber) Write(b []byte) (int, error) {
	if a.status == 0 {
		a.status = 200
	}
	n, err := a.ResponseWriter.Write(b)
	a.bytes += int64(n)
	return n, err
}

func anfrageID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return strings.ToUpper(hex.EncodeToString(b))
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	id := anfrageID()
	a := &antwortSchreiber{ResponseWriter: w}
	a.Header().Set("x-amz-request-id", id)
	a.Header().Set("Server", "Storr")
	zugriff := "-"
	gesundheit := r.URL.Path == "/storr/gesund" || strings.HasPrefix(r.URL.Path, "/minio/health/")
	defer func() {
		if p := recover(); p != nil {
			log.Printf("Absturz in %s %s: %v", r.Method, r.URL.Path, p)
			if a.status == 0 {
				schreibeFehler(a, r, fehlerIntern, id)
			}
		}
		if gesundheit {
			return
		}
		log.Printf("%s %s %s %d %d %s %s", zugriff, r.Method, r.URL.Path, a.status, a.bytes, time.Since(start).Round(time.Millisecond), id)
	}()

	// Gesundheit ohne Unterschrift, fuer Docker und Caddy.
	if gesundheit {
		a.WriteHeader(http.StatusOK)
		return
	}

	u, f := s.pruefeAnfrage(r)
	if f != nil {
		schreibeFehler(a, r, f, id)
		return
	}
	zugriff = u.Schluessel.Zugriff
	r = r.WithContext(context.WithValue(r.Context(), unterschriftSchluessel{}, u))

	eimer, schluessel := zerlegePfad(r.URL.Path)
	if eimer != "" && !u.Schluessel.darf(eimer) {
		schreibeFehler(a, r, fehlerZugriff, id)
		return
	}
	if u.Schluessel.NurLesen && r.Method != http.MethodGet && r.Method != http.MethodHead {
		schreibeFehler(a, r, fehlerZugriff, id)
		return
	}

	var fe *S3Fehler
	switch {
	case eimer == "":
		fe = s.dienst(a, r, u)
	case schluessel == "":
		fe = s.eimer(a, r, u, eimer)
	default:
		fe = s.objekt(a, r, u, eimer, schluessel)
	}
	if fe != nil {
		schreibeFehler(a, r, fe, id)
	}
}

func zerlegePfad(p string) (eimer, schluessel string) {
	p = strings.TrimPrefix(p, "/")
	eimer, schluessel, _ = strings.Cut(p, "/")
	return eimer, schluessel
}

func schreibeXML(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	w.Write([]byte(xml.Header))
	xml.NewEncoder(w).Encode(v)
}

func ausFehler(err error) *S3Fehler {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errKeinEimer):
		return fehlerKeinEimer
	case errors.Is(err, errEimerDa):
		return fehlerEimerDa
	case errors.Is(err, errEimerVoll):
		return fehlerEimerVoll
	case errors.Is(err, errKeinObjekt):
		return fehlerKeinObjekt
	case errors.Is(err, errKeinUpload):
		return fehlerKeinUpload
	case errors.Is(err, errFalscherTeil):
		return fehlerTeil
	case errors.Is(err, errReihenfolge):
		return fehlerReihenfolge
	case errors.Is(err, errZuKlein):
		return fehlerZuKlein
	case errors.Is(err, errZuGross):
		return fehlerZuGross
	case errors.Is(err, errPruefsumme):
		return fehlerSha
	case errors.Is(err, errUngueltigName):
		return fehlerEimerName
	case errors.Is(err, errUngueltigSchl):
		return fehlerSchluesselName
	case errors.Is(err, errSignaturStueck):
		return fehlerStueckSignatur
	case errors.Is(err, errStueck), errors.Is(err, io.ErrUnexpectedEOF):
		return fehlerUnvollstaendig
	}
	log.Printf("Fehler: %v", err)
	return fehlerIntern
}

// ---- Dienst ----

type listeEimerAntwort struct {
	XMLName xml.Name `xml:"ListAllMyBucketsResult"`
	NS      string   `xml:"xmlns,attr"`
	Owner   besitzer `xml:"Owner"`
	Buckets struct {
		Bucket []eimerEintrag `xml:"Bucket"`
	} `xml:"Buckets"`
}

type besitzer struct {
	ID          string `xml:"ID"`
	DisplayName string `xml:"DisplayName"`
}

type eimerEintrag struct {
	Name         string `xml:"Name"`
	CreationDate string `xml:"CreationDate"`
}

func (s *Server) dienst(w http.ResponseWriter, r *http.Request, u *Unterschrift) *S3Fehler {
	if r.Method != http.MethodGet {
		return fehlerMethode
	}
	var a listeEimerAntwort
	a.NS = s3NS
	a.Owner = besitzer{ID: u.Schluessel.Zugriff, DisplayName: u.Schluessel.Zugriff}
	for _, e := range s.speicher.Eimer() {
		if u.Schluessel.darf(e.Name) {
			a.Buckets.Bucket = append(a.Buckets.Bucket, eimerEintrag{Name: e.Name, CreationDate: e.Angelegt.Format(time.RFC3339)})
		}
	}
	schreibeXML(w, 200, a)
	return nil
}

// ---- Eimer ----

func (s *Server) eimer(w http.ResponseWriter, r *http.Request, u *Unterschrift, name string) *S3Fehler {
	q := r.URL.Query()
	unter := ""
	for k := range q {
		if _, ok := ohneEinstellung[k]; ok {
			unter = k
		}
	}
	switch r.Method {
	case http.MethodHead:
		if !s.speicher.GibtEimer(name) {
			return fehlerKeinEimer
		}
		w.Header().Set("x-amz-bucket-region", s.region)
		w.WriteHeader(200)
		return nil
	case http.MethodPut:
		if unter != "" || len(q) > 0 {
			return fehlerNichtUnterstuetzt
		}
		if !u.Schluessel.darf(name) {
			return fehlerZugriff
		}
		io.Copy(io.Discard, io.LimitReader(r.Body, 64<<10)) // optionale LocationConstraint
		if err := s.speicher.LegeEimerAn(name); err != nil {
			return ausFehler(err)
		}
		w.Header().Set("Location", "/"+name)
		w.WriteHeader(200)
		return nil
	case http.MethodDelete:
		if len(q) > 0 {
			return fehlerNichtUnterstuetzt
		}
		if !u.Schluessel.alle() {
			return fehlerZugriff
		}
		if err := s.speicher.LoescheEimer(name); err != nil {
			return ausFehler(err)
		}
		w.WriteHeader(204)
		return nil
	case http.MethodPost:
		if _, ok := q["delete"]; ok {
			return s.loescheMehrere(w, r, name)
		}
		return fehlerNichtUnterstuetzt
	case http.MethodGet:
	default:
		return fehlerMethode
	}

	if !s.speicher.GibtEimer(name) {
		return fehlerKeinEimer
	}
	if _, ok := q["location"]; ok {
		region := s.region
		if region == "us-east-1" {
			region = "" // so antwortet AWS fuer die Standardregion
		}
		schreibeXML(w, 200, struct {
			XMLName xml.Name `xml:"LocationConstraint"`
			NS      string   `xml:"xmlns,attr"`
			Wert    string   `xml:",chardata"`
		}{NS: s3NS, Wert: region})
		return nil
	}
	if _, ok := q["uploads"]; ok {
		return s.listeUploads(w, name)
	}
	switch unter {
	case "versioning":
		schreibeXML(w, 200, struct {
			XMLName xml.Name `xml:"VersioningConfiguration"`
			NS      string   `xml:"xmlns,attr"`
		}{NS: s3NS})
		return nil
	case "notification":
		schreibeXML(w, 200, struct {
			XMLName xml.Name `xml:"NotificationConfiguration"`
			NS      string   `xml:"xmlns,attr"`
		}{NS: s3NS})
		return nil
	case "":
	default:
		return ohneEinstellung[unter]
	}
	for k := range q {
		switch k {
		case "list-type", "prefix", "delimiter", "max-keys", "continuation-token", "start-after",
			"marker", "encoding-type", "fetch-owner", "metadata":
		default:
			if !strings.HasPrefix(k, "X-Amz-") && !strings.HasPrefix(k, "x-id") {
				return fehlerNichtUnterstuetzt
			}
		}
	}
	return s.liste(w, r, name)
}

type objektEintrag struct {
	Key          string    `xml:"Key"`
	LastModified string    `xml:"LastModified"`
	ETag         string    `xml:"ETag"`
	Size         int64     `xml:"Size"`
	StorageClass string    `xml:"StorageClass"`
	Owner        *besitzer `xml:"Owner,omitempty"`
}

type praefixEintrag struct {
	Prefix string `xml:"Prefix"`
}

type listeAntwort struct {
	XMLName               xml.Name         `xml:"ListBucketResult"`
	NS                    string           `xml:"xmlns,attr"`
	Name                  string           `xml:"Name"`
	Prefix                string           `xml:"Prefix"`
	Delimiter             string           `xml:"Delimiter,omitempty"`
	MaxKeys               int              `xml:"MaxKeys"`
	EncodingType          string           `xml:"EncodingType,omitempty"`
	IsTruncated           bool             `xml:"IsTruncated"`
	Marker                *string          `xml:"Marker,omitempty"`
	NextMarker            string           `xml:"NextMarker,omitempty"`
	KeyCount              *int             `xml:"KeyCount,omitempty"`
	ContinuationToken     string           `xml:"ContinuationToken,omitempty"`
	NextContinuationToken string           `xml:"NextContinuationToken,omitempty"`
	StartAfter            string           `xml:"StartAfter,omitempty"`
	Contents              []objektEintrag  `xml:"Contents"`
	CommonPrefixes        []praefixEintrag `xml:"CommonPrefixes"`
}

func (s *Server) liste(w http.ResponseWriter, r *http.Request, name string) *S3Fehler {
	q := r.URL.Query()
	v2 := q.Get("list-type") == "2"
	max := 1000
	if v := q.Get("max-keys"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return fehlerArgument
		}
		if n < max {
			max = n
		}
	}
	url := q.Get("encoding-type") == "url"
	kod := func(s string) string {
		if url {
			return kodiere(s, false)
		}
		return s
	}
	praefix, trenner := q.Get("prefix"), q.Get("delimiter")
	ab := ""
	var a listeAntwort
	if v2 {
		ab = q.Get("start-after")
		if t := q.Get("continuation-token"); t != "" {
			b, err := base64.RawURLEncoding.DecodeString(t)
			if err != nil {
				return fehlerArgument
			}
			ab = string(b)
			a.ContinuationToken = t
		}
		a.StartAfter = kod(q.Get("start-after"))
	} else {
		ab = q.Get("marker")
		m := kod(ab)
		a.Marker = &m
	}
	l, err := s.speicher.Liste(name, praefix, trenner, ab, max)
	if err != nil {
		return ausFehler(err)
	}
	a.NS, a.Name, a.Prefix, a.Delimiter, a.MaxKeys, a.IsTruncated = s3NS, name, kod(praefix), kod(trenner), max, l.Gekappt
	if url {
		a.EncodingType = "url"
	}
	for _, o := range l.Objekte {
		e := objektEintrag{Key: kod(o.Schluessel), LastModified: o.Geaendert.Format("2006-01-02T15:04:05.000Z"), ETag: `"` + o.ETag + `"`, Size: o.Groesse, StorageClass: "STANDARD"}
		if !v2 || q.Get("fetch-owner") == "true" {
			e.Owner = &besitzer{ID: "storr", DisplayName: "storr"}
		}
		a.Contents = append(a.Contents, e)
	}
	for _, p := range l.Praefixe {
		a.CommonPrefixes = append(a.CommonPrefixes, praefixEintrag{Prefix: kod(p)})
	}
	if v2 {
		n := len(l.Objekte) + len(l.Praefixe)
		a.KeyCount = &n
		if l.Gekappt {
			a.NextContinuationToken = base64.RawURLEncoding.EncodeToString([]byte(l.Naechste))
		}
	} else if l.Gekappt && trenner != "" {
		a.NextMarker = kod(l.Naechste)
	}
	schreibeXML(w, 200, a)
	return nil
}

func (s *Server) loescheMehrere(w http.ResponseWriter, r *http.Request, name string) *S3Fehler {
	var anfrage struct {
		Quiet  bool `xml:"Quiet"`
		Object []struct {
			Key string `xml:"Key"`
		} `xml:"Object"`
	}
	inhalt, f := s.koerper(r, 2<<20)
	if f != nil {
		return f
	}
	if err := xml.Unmarshal(inhalt, &anfrage); err != nil || len(anfrage.Object) > 1000 {
		return fehlerXML
	}
	type geloescht struct {
		Key string `xml:"Key"`
	}
	type fehlerEintrag struct {
		Key     string `xml:"Key"`
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
	}
	var a struct {
		XMLName xml.Name        `xml:"DeleteResult"`
		NS      string          `xml:"xmlns,attr"`
		Deleted []geloescht     `xml:"Deleted"`
		Error   []fehlerEintrag `xml:"Error"`
	}
	a.NS = s3NS
	for _, o := range anfrage.Object {
		if err := s.speicher.Loesche(name, o.Key); err != nil {
			fe := ausFehler(err)
			a.Error = append(a.Error, fehlerEintrag{Key: o.Key, Code: fe.Code, Message: fe.Meldung})
			continue
		}
		if !anfrage.Quiet {
			a.Deleted = append(a.Deleted, geloescht{Key: o.Key})
		}
	}
	schreibeXML(w, 200, a)
	return nil
}

func (s *Server) listeUploads(w http.ResponseWriter, name string) *S3Fehler {
	type eintrag struct {
		Key       string `xml:"Key"`
		UploadId  string `xml:"UploadId"`
		Initiated string `xml:"Initiated"`
	}
	var a struct {
		XMLName     xml.Name  `xml:"ListMultipartUploadsResult"`
		NS          string    `xml:"xmlns,attr"`
		Bucket      string    `xml:"Bucket"`
		IsTruncated bool      `xml:"IsTruncated"`
		Upload      []eintrag `xml:"Upload"`
	}
	a.NS, a.Bucket = s3NS, name
	for _, u := range s.speicher.Uploads(name) {
		a.Upload = append(a.Upload, eintrag{Key: u.Schluessel, UploadId: u.ID, Initiated: u.Begonnen.Format(time.RFC3339)})
	}
	schreibeXML(w, 200, a)
	return nil
}

// ---- Objekte ----

// Koepfe, die mit dem Objekt gespeichert und beim Lesen zurueckgegeben werden.
var gespeicherteKoepfe = []string{"Content-Disposition", "Content-Encoding", "Content-Language", "Cache-Control", "Expires"}

func metadatenAus(h http.Header) (typ string, koepfe map[string]string) {
	typ = h.Get("Content-Type")
	koepfe = map[string]string{}
	for _, k := range gespeicherteKoepfe {
		if v := h.Get(k); v != "" {
			koepfe[k] = v
		}
	}
	for k, v := range h {
		if l := strings.ToLower(k); strings.HasPrefix(l, "x-amz-meta-") && len(v) > 0 {
			koepfe[l] = v[0]
		}
	}
	if len(koepfe) == 0 {
		koepfe = nil
	}
	return typ, koepfe
}

func (s *Server) objekt(w http.ResponseWriter, r *http.Request, u *Unterschrift, eimer, schluessel string) *S3Fehler {
	q := r.URL.Query()
	upload := q.Get("uploadId")
	for _, k := range []string{"tagging", "acl", "retention", "legal-hold", "torrent", "restore", "select", "attributes"} {
		if _, ok := q[k]; ok {
			if k == "tagging" && r.Method == http.MethodGet {
				schreibeXML(w, 200, struct {
					XMLName xml.Name `xml:"Tagging"`
					NS      string   `xml:"xmlns,attr"`
					TagSet  string   `xml:"TagSet"`
				}{NS: s3NS})
				return nil
			}
			return fehlerNichtUnterstuetzt
		}
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if upload != "" {
			return s.listeTeile(w, eimer, schluessel, upload)
		}
		return s.lies(w, r, eimer, schluessel)
	case http.MethodPut:
		if upload != "" {
			return s.teil(w, r, u, eimer, schluessel, upload)
		}
		if r.Header.Get("X-Amz-Copy-Source") != "" {
			return s.kopiere(w, r, u, eimer, schluessel)
		}
		return s.schreibe(w, r, u, eimer, schluessel)
	case http.MethodDelete:
		if upload != "" {
			up, err := s.speicher.Upload(eimer, schluessel, upload)
			if err != nil {
				return ausFehler(err)
			}
			s.speicher.BrichAb(up)
			w.WriteHeader(204)
			return nil
		}
		if err := s.speicher.Loesche(eimer, schluessel); err != nil {
			return ausFehler(err)
		}
		w.WriteHeader(204)
		return nil
	case http.MethodPost:
		if _, ok := q["uploads"]; ok {
			typ, koepfe := metadatenAus(r.Header)
			up, err := s.speicher.BeginneUpload(eimer, schluessel, typ, koepfe, u.Schluessel.Zugriff)
			if err != nil {
				return ausFehler(err)
			}
			schreibeXML(w, 200, struct {
				XMLName  xml.Name `xml:"InitiateMultipartUploadResult"`
				NS       string   `xml:"xmlns,attr"`
				Bucket   string   `xml:"Bucket"`
				Key      string   `xml:"Key"`
				UploadId string   `xml:"UploadId"`
			}{NS: s3NS, Bucket: eimer, Key: schluessel, UploadId: up.ID})
			return nil
		}
		if upload != "" {
			return s.schliesse(w, r, eimer, schluessel, upload)
		}
		return fehlerNichtUnterstuetzt
	}
	return fehlerMethode
}

func setzeKoepfe(w http.ResponseWriter, o *Objekt) {
	h := w.Header()
	typ := o.Typ
	if typ == "" {
		typ = "application/octet-stream"
	}
	h.Set("Content-Type", typ)
	h.Set("ETag", `"`+o.ETag+`"`)
	h.Set("Last-Modified", o.Geaendert.Format(http.TimeFormat))
	h.Set("Accept-Ranges", "bytes")
	for k, v := range o.Koepfe {
		h.Set(k, v)
	}
	// Ein gespeichertes Objekt soll im Browser nie als Seite des Dienstes laufen.
	// sandbox entzieht HTML oder SVG Skripte und Herkunft.
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "sandbox; default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'")
}

func (s *Server) lies(w http.ResponseWriter, r *http.Request, eimer, schluessel string) *S3Fehler {
	o, f, err := s.speicher.Oeffne(eimer, schluessel)
	if err != nil {
		return ausFehler(err)
	}
	defer f.Close()
	setzeKoepfe(w, o)
	q := r.URL.Query()
	for p, k := range map[string]string{
		"response-content-type": "Content-Type", "response-content-disposition": "Content-Disposition",
		"response-cache-control": "Cache-Control", "response-content-encoding": "Content-Encoding",
		"response-content-language": "Content-Language", "response-expires": "Expires",
	} {
		if v := q.Get(p); v != "" {
			w.Header().Set(k, v)
		}
	}
	// Bedingungen pruefen, bevor ServeContent die Range auswertet.
	etag := `"` + o.ETag + `"`
	if v := r.Header.Get("If-Match"); v != "" && v != "*" && !etagPasst(v, etag) {
		return &S3Fehler{412, "PreconditionFailed", "Bedingung nicht erfuellt."}
	}
	if v := r.Header.Get("If-None-Match"); v != "" && (v == "*" || etagPasst(v, etag)) {
		w.WriteHeader(http.StatusNotModified)
		return nil
	}
	if v := r.Header.Get("If-Unmodified-Since"); v != "" {
		if t, err := http.ParseTime(v); err == nil && o.Geaendert.Truncate(time.Second).After(t) {
			return &S3Fehler{412, "PreconditionFailed", "Bedingung nicht erfuellt."}
		}
	}
	if v := r.Header.Get("If-Modified-Since"); v != "" {
		if t, err := http.ParseTime(v); err == nil && !o.Geaendert.Truncate(time.Second).After(t) {
			w.WriteHeader(http.StatusNotModified)
			return nil
		}
	}
	r.Header.Del("If-Match")
	r.Header.Del("If-None-Match")
	r.Header.Del("If-Modified-Since")
	r.Header.Del("If-Unmodified-Since")
	if rg := r.Header.Get("Range"); rg != "" && !bereichGueltig(rg, o.Groesse) {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", o.Groesse))
		return fehlerBereich
	}
	http.ServeContent(w, r, "", time.Time{}, f)
	return nil
}

func etagPasst(liste, etag string) bool {
	for _, e := range strings.Split(liste, ",") {
		e = strings.TrimSpace(e)
		if e == etag || `"`+e+`"` == etag {
			return true
		}
	}
	return false
}

// bereichGueltig prueft "bytes=a-b"; mehrere Bereiche lehnt S3 ohnehin ab.
func bereichGueltig(rg string, groesse int64) bool {
	spec, ok := strings.CutPrefix(rg, "bytes=")
	if !ok || strings.Contains(spec, ",") {
		return false
	}
	a, b, ok := strings.Cut(spec, "-")
	if !ok {
		return false
	}
	if a == "" {
		n, err := strconv.ParseInt(b, 10, 64)
		return err == nil && n > 0
	}
	n, err := strconv.ParseInt(a, 10, 64)
	return err == nil && n < groesse
}

// koerper liefert den entschluesselten Inhalt als Leser und prueft ihn.
func (s *Server) inhalt(r *http.Request, u *Unterschrift) (io.Reader, int64, string, *S3Fehler) {
	groesse := r.ContentLength
	switch u.Nutzlast {
	case gestueckelt, gestueckeltOffen:
		d := r.Header.Get("X-Amz-Decoded-Content-Length")
		n, err := strconv.ParseInt(d, 10, 64)
		if err != nil || n < 0 {
			return nil, 0, "", fehlerLaenge
		}
		return neuStueckLeser(r.Body, u), n, "", nil
	case ohneNutzlast:
		return r.Body, groesse, "", nil
	default:
		return r.Body, groesse, u.Nutzlast, nil
	}
}

func inhaltMd5(r *http.Request) ([]byte, *S3Fehler) {
	v := r.Header.Get("Content-MD5")
	if v == "" {
		return nil, nil
	}
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil || len(b) != md5.Size {
		return nil, &S3Fehler{400, "InvalidDigest", "Content-MD5 ist ungueltig."}
	}
	return b, nil
}

func (s *Server) koerper(r *http.Request, max int64) ([]byte, *S3Fehler) {
	u, _ := r.Context().Value(unterschriftSchluessel{}).(*Unterschrift)
	var leser io.Reader = r.Body
	sha := ""
	if u != nil {
		l, _, h, f := s.inhalt(r, u)
		if f != nil {
			return nil, f
		}
		leser, sha = l, h
	}
	b, err := io.ReadAll(io.LimitReader(leser, max+1))
	if err != nil {
		return nil, ausFehler(err)
	}
	if int64(len(b)) > max {
		return nil, fehlerZuGross
	}
	if sha != "" && sha != shaHex(b) {
		return nil, fehlerSha
	}
	return b, nil
}

type unterschriftSchluessel struct{}

func (s *Server) schreibe(w http.ResponseWriter, r *http.Request, u *Unterschrift, eimer, schluessel string) *S3Fehler {
	leser, groesse, sha, f := s.inhalt(r, u)
	if f != nil {
		return f
	}
	if groesse < 0 {
		return fehlerLaenge
	}
	md, f := inhaltMd5(r)
	if f != nil {
		return f
	}
	typ, koepfe := metadatenAus(r.Header)
	o, err := s.speicher.Schreibe(eimer, schluessel, leser, groesse, s.maxGroesse, typ, koepfe, sha, md)
	if err != nil {
		return ausFehler(err)
	}
	w.Header().Set("ETag", `"`+o.ETag+`"`)
	w.WriteHeader(200)
	return nil
}

func (s *Server) kopiere(w http.ResponseWriter, r *http.Request, u *Unterschrift, eimer, schluessel string) *S3Fehler {
	quelle, err := url.PathUnescape(r.Header.Get("X-Amz-Copy-Source"))
	if err != nil {
		return fehlerArgument
	}
	quelle, _, _ = strings.Cut(quelle, "?versionId=")
	vonEimer, vonSchl := zerlegePfad("/" + strings.TrimPrefix(quelle, "/"))
	if vonEimer == "" || vonSchl == "" {
		return fehlerArgument
	}
	if !u.Schluessel.darf(vonEimer) {
		return fehlerZugriff
	}
	ersetzen := r.Header.Get("X-Amz-Metadata-Directive") == "REPLACE"
	typ, koepfe := metadatenAus(r.Header)
	o, err := s.speicher.Kopiere(vonEimer, vonSchl, eimer, schluessel, typ, koepfe, ersetzen)
	if err != nil {
		return ausFehler(err)
	}
	schreibeXML(w, 200, struct {
		XMLName      xml.Name `xml:"CopyObjectResult"`
		NS           string   `xml:"xmlns,attr"`
		LastModified string   `xml:"LastModified"`
		ETag         string   `xml:"ETag"`
	}{NS: s3NS, LastModified: o.Geaendert.Format("2006-01-02T15:04:05.000Z"), ETag: `"` + o.ETag + `"`})
	return nil
}

func (s *Server) teil(w http.ResponseWriter, r *http.Request, u *Unterschrift, eimer, schluessel, id string) *S3Fehler {
	if r.Header.Get("X-Amz-Copy-Source") != "" {
		return fehlerNichtUnterstuetzt
	}
	nummer, err := strconv.Atoi(r.URL.Query().Get("partNumber"))
	if err != nil || nummer < 1 || nummer > 10000 {
		return fehlerArgument
	}
	up, err := s.speicher.Upload(eimer, schluessel, id)
	if err != nil {
		return ausFehler(err)
	}
	leser, groesse, sha, f := s.inhalt(r, u)
	if f != nil {
		return f
	}
	if groesse < 0 {
		return fehlerLaenge
	}
	md, f := inhaltMd5(r)
	if f != nil {
		return f
	}
	t, err := s.speicher.SchreibeTeil(up, nummer, leser, groesse, s.maxGroesse, sha, md)
	if err != nil {
		return ausFehler(err)
	}
	w.Header().Set("ETag", `"`+t.ETag+`"`)
	w.WriteHeader(200)
	return nil
}

func (s *Server) listeTeile(w http.ResponseWriter, eimer, schluessel, id string) *S3Fehler {
	up, err := s.speicher.Upload(eimer, schluessel, id)
	if err != nil {
		return ausFehler(err)
	}
	type teil struct {
		PartNumber   int    `xml:"PartNumber"`
		LastModified string `xml:"LastModified"`
		ETag         string `xml:"ETag"`
		Size         int64  `xml:"Size"`
	}
	var a struct {
		XMLName     xml.Name `xml:"ListPartsResult"`
		NS          string   `xml:"xmlns,attr"`
		Bucket      string   `xml:"Bucket"`
		Key         string   `xml:"Key"`
		UploadId    string   `xml:"UploadId"`
		IsTruncated bool     `xml:"IsTruncated"`
		Part        []teil   `xml:"Part"`
	}
	a.NS, a.Bucket, a.Key, a.UploadId = s3NS, eimer, schluessel, id
	for _, t := range s.speicher.Teile(up) {
		a.Part = append(a.Part, teil{t.Nummer, t.Geaendert.Format("2006-01-02T15:04:05.000Z"), `"` + t.ETag + `"`, t.Groesse})
	}
	schreibeXML(w, 200, a)
	return nil
}

func (s *Server) schliesse(w http.ResponseWriter, r *http.Request, eimer, schluessel, id string) *S3Fehler {
	up, err := s.speicher.Upload(eimer, schluessel, id)
	if err != nil {
		return ausFehler(err)
	}
	inhalt, f := s.koerper(r, 4<<20)
	if f != nil {
		return f
	}
	var anfrage struct {
		Part []struct {
			PartNumber int    `xml:"PartNumber"`
			ETag       string `xml:"ETag"`
		} `xml:"Part"`
	}
	if err := xml.Unmarshal(inhalt, &anfrage); err != nil {
		return fehlerXML
	}
	wunsch := make([]GewuenschterTeil, len(anfrage.Part))
	for i, p := range anfrage.Part {
		wunsch[i] = GewuenschterTeil{p.PartNumber, p.ETag}
	}
	o, err := s.speicher.SchliesseUpload(up, wunsch, s.maxGroesse)
	if err != nil {
		return ausFehler(err)
	}
	schreibeXML(w, 200, struct {
		XMLName  xml.Name `xml:"CompleteMultipartUploadResult"`
		NS       string   `xml:"xmlns,attr"`
		Location string   `xml:"Location"`
		Bucket   string   `xml:"Bucket"`
		Key      string   `xml:"Key"`
		ETag     string   `xml:"ETag"`
	}{NS: s3NS, Location: "/" + eimer + "/" + schluessel, Bucket: eimer, Key: schluessel, ETag: `"` + o.ETag + `"`})
	return nil
}

func shaHex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

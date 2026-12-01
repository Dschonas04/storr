package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// AWS Signature Version 4, so wie S3 sie verlangt.
//
// Unterstuetzt werden die beiden Wege, auf denen S3-Klienten unterschreiben:
// der Authorization-Kopf und die vorsignierte Adresse (X-Amz-* in der Query).
// Version 2 gibt es bewusst nicht, sie ist seit Jahren abgekuendigt.

const (
	algorithmus      = "AWS4-HMAC-SHA256"
	ohneNutzlast     = "UNSIGNED-PAYLOAD"
	gestueckelt      = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"
	gestueckeltOffen = "STREAMING-UNSIGNED-PAYLOAD-TRAILER"
	leererHash       = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	zeitFormat       = "20060102T150405Z"
	maxAbweichung    = 15 * time.Minute
	maxGueltigkeit   = 7 * 24 * time.Hour
)

// Unterschrift beschreibt eine gepruefte Anfrage.
type Unterschrift struct {
	Schluessel *Schluessel
	Zeit       time.Time
	Bereich    string // Datum/Region/s3/aws4_request
	Signatur   string // fuer die Kette der Stueck-Signaturen
	Nutzlast   string // Wert von x-amz-content-sha256
	Signierer  []byte // abgeleiteter Schluessel, fuer die Stuecke
}

// pruefeAnfrage prueft die Unterschrift einer Anfrage und liefert den Schluessel.
func (s *Server) pruefeAnfrage(r *http.Request) (*Unterschrift, *S3Fehler) {
	jetzt := time.Now().UTC()
	if kopf := r.Header.Get("Authorization"); kopf != "" {
		return s.pruefeKopf(r, kopf, jetzt)
	}
	if r.URL.Query().Get("X-Amz-Algorithm") != "" {
		return s.pruefeVorsigniertZu(r, jetzt)
	}
	return nil, fehlerZugriff
}

func (s *Server) pruefeKopf(r *http.Request, kopf string, jetzt time.Time) (*Unterschrift, *S3Fehler) {
	if !strings.HasPrefix(kopf, algorithmus+" ") {
		return nil, fehlerAlgorithmus
	}
	teile := map[string]string{}
	for _, t := range strings.Split(strings.TrimPrefix(kopf, algorithmus+" "), ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(t), "=")
		if !ok {
			return nil, fehlerKopf
		}
		teile[k] = v
	}
	zugriff, bereich, ok := zerlegeBerechtigung(teile["Credential"])
	if !ok || teile["SignedHeaders"] == "" || teile["Signature"] == "" {
		return nil, fehlerKopf
	}
	zeitText := r.Header.Get("X-Amz-Date")
	if zeitText == "" {
		zeitText = r.Header.Get("Date")
	}
	zeit, err := time.Parse(zeitFormat, zeitText)
	if err != nil {
		return nil, fehlerKopf
	}
	if d := jetzt.Sub(zeit); d > maxAbweichung || d < -maxAbweichung {
		return nil, fehlerZeit
	}
	if !strings.HasPrefix(bereich, zeit.Format("20060102")+"/") {
		return nil, fehlerKopf
	}
	nutzlast := r.Header.Get("X-Amz-Content-Sha256")
	if nutzlast == "" {
		// Ohne den Kopf rechnen Klienten mit dem Hash der leeren Nutzlast nicht,
		// AWS verlangt ihn fuer S3 aber. Wir tun es auch.
		return nil, fehlerKopf
	}
	if nutzlast != ohneNutzlast && nutzlast != gestueckelt && nutzlast != gestueckeltOffen && !istHash(nutzlast) {
		return nil, fehlerNichtUnterstuetzt
	}
	sch := s.schluessel(zugriff)
	if sch == nil {
		return nil, fehlerUnbekannterSchluessel
	}
	signiert := strings.Split(teile["SignedHeaders"], ";")
	if !enthaelt(signiert, "host") {
		return nil, fehlerKopf
	}
	kanonisch := kanonischeAnfrage(r, kanonischeQuery(r.URL.Query(), ""), signiert, nutzlast)
	signierer := ableiten(sch.Geheimnis, bereich)
	erwartet := signiere(signierer, zuSignieren(zeit, bereich, kanonisch))
	if subtle.ConstantTimeCompare([]byte(erwartet), []byte(teile["Signature"])) != 1 {
		return nil, fehlerSignatur
	}
	return &Unterschrift{Schluessel: sch, Zeit: zeit, Bereich: bereich, Signatur: erwartet, Nutzlast: nutzlast, Signierer: signierer}, nil
}

func (s *Server) pruefeVorsigniertZu(r *http.Request, jetzt time.Time) (*Unterschrift, *S3Fehler) {
	q := r.URL.Query()
	if q.Get("X-Amz-Algorithm") != algorithmus {
		return nil, fehlerAlgorithmus
	}
	zugriff, bereich, ok := zerlegeBerechtigung(q.Get("X-Amz-Credential"))
	if !ok {
		return nil, fehlerKopf
	}
	zeit, err := time.Parse(zeitFormat, q.Get("X-Amz-Date"))
	if err != nil {
		return nil, fehlerKopf
	}
	sekunden, err := strconv.Atoi(q.Get("X-Amz-Expires"))
	if err != nil || sekunden < 1 || time.Duration(sekunden)*time.Second > maxGueltigkeit {
		return nil, fehlerKopf
	}
	if jetzt.Before(zeit.Add(-maxAbweichung)) || jetzt.After(zeit.Add(time.Duration(sekunden)*time.Second)) {
		return nil, fehlerAbgelaufen
	}
	if !strings.HasPrefix(bereich, zeit.Format("20060102")+"/") {
		return nil, fehlerKopf
	}
	sch := s.schluessel(zugriff)
	if sch == nil {
		return nil, fehlerUnbekannterSchluessel
	}
	signiert := strings.Split(q.Get("X-Amz-SignedHeaders"), ";")
	if !enthaelt(signiert, "host") {
		return nil, fehlerKopf
	}
	nutzlast := ohneNutzlast
	if v := q.Get("X-Amz-Content-Sha256"); v != "" {
		nutzlast = v
	}
	if nutzlast != ohneNutzlast && !istHash(nutzlast) {
		return nil, fehlerNichtUnterstuetzt
	}
	kanonisch := kanonischeAnfrage(r, kanonischeQuery(q, "X-Amz-Signature"), signiert, nutzlast)
	signierer := ableiten(sch.Geheimnis, bereich)
	erwartet := signiere(signierer, zuSignieren(zeit, bereich, kanonisch))
	if subtle.ConstantTimeCompare([]byte(erwartet), []byte(q.Get("X-Amz-Signature"))) != 1 {
		return nil, fehlerSignatur
	}
	return &Unterschrift{Schluessel: sch, Zeit: zeit, Bereich: bereich, Signatur: erwartet, Nutzlast: nutzlast, Signierer: signierer}, nil
}

// zerlegeBerechtigung trennt "ZUGRIFF/20261201/us-east-1/s3/aws4_request".
func zerlegeBerechtigung(c string) (zugriff, bereich string, ok bool) {
	zugriff, bereich, ok = strings.Cut(c, "/")
	if !ok || zugriff == "" {
		return "", "", false
	}
	t := strings.Split(bereich, "/")
	if len(t) != 4 || len(t[0]) != 8 || t[2] != "s3" || t[3] != "aws4_request" {
		return "", "", false
	}
	return zugriff, bereich, true
}

func kanonischeAnfrage(r *http.Request, query string, signiert []string, nutzlast string) string {
	var b strings.Builder
	b.WriteString(r.Method)
	b.WriteByte('\n')
	b.WriteString(kodiere(r.URL.Path, false))
	b.WriteByte('\n')
	b.WriteString(query)
	b.WriteByte('\n')
	for _, k := range signiert {
		b.WriteString(k)
		b.WriteByte(':')
		b.WriteString(kopfWert(r, k))
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	b.WriteString(strings.Join(signiert, ";"))
	b.WriteByte('\n')
	b.WriteString(nutzlast)
	return b.String()
}

func kopfWert(r *http.Request, name string) string {
	switch name {
	case "host":
		return r.Host
	case "content-length":
		// Go nimmt den Kopf aus der Map und legt ihn in ContentLength ab.
		if v := r.Header.Get("Content-Length"); v != "" {
			return v
		}
		if r.ContentLength >= 0 {
			return strconv.FormatInt(r.ContentLength, 10)
		}
		return ""
	}
	werte := r.Header.Values(name)
	for i, v := range werte {
		werte[i] = strings.Join(strings.Fields(v), " ")
	}
	return strings.Join(werte, ",")
}

func kanonischeQuery(q url.Values, ohne string) string {
	schluessel := make([]string, 0, len(q))
	for k := range q {
		if k != ohne {
			schluessel = append(schluessel, k)
		}
	}
	sort.Strings(schluessel)
	var teile []string
	for _, k := range schluessel {
		werte := append([]string(nil), q[k]...)
		sort.Strings(werte)
		for _, v := range werte {
			teile = append(teile, kodiere(k, true)+"="+kodiere(v, true))
		}
	}
	return strings.Join(teile, "&")
}

// kodiere kodiert nach den Regeln von AWS: alles ausser A-Z a-z 0-9 - _ . ~
// wird zu %XX; der Schraegstrich bleibt im Pfad stehen.
func kodiere(s string, schraegstrich bool) string {
	const hexa = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z', '0' <= c && c <= '9', c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(c)
		case c == '/' && !schraegstrich:
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hexa[c>>4])
			b.WriteByte(hexa[c&15])
		}
	}
	return b.String()
}

func zuSignieren(zeit time.Time, bereich, kanonisch string) string {
	h := sha256.Sum256([]byte(kanonisch))
	return algorithmus + "\n" + zeit.Format(zeitFormat) + "\n" + bereich + "\n" + hex.EncodeToString(h[:])
}

func ableiten(geheimnis, bereich string) []byte {
	t := strings.Split(bereich, "/")
	k := hmacSha([]byte("AWS4"+geheimnis), t[0])
	k = hmacSha(k, t[1])
	k = hmacSha(k, t[2])
	return hmacSha(k, t[3])
}

func signiere(schluessel []byte, text string) string {
	return hex.EncodeToString(hmacSha(schluessel, text))
}

func hmacSha(k []byte, text string) []byte {
	m := hmac.New(sha256.New, k)
	m.Write([]byte(text))
	return m.Sum(nil)
}

func istHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func enthaelt(liste []string, s string) bool {
	for _, v := range liste {
		if v == s {
			return true
		}
	}
	return false
}

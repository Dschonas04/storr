package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	awsZ = "AKIAIOSFODNN7EXAMPLE"
	awsG = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
)

func testServer() *Server {
	return &Server{zugaenge: map[string]*Schluessel{awsZ: {Zugriff: awsZ, Geheimnis: awsG}}, region: "us-east-1", maxGroesse: 1 << 30}
}

// Beispiel "GET Object" aus der AWS-Dokumentation zu Signature V4.
func TestAWSBeispiel(t *testing.T) {
	r := httptest.NewRequest("GET", "http://examplebucket.s3.amazonaws.com/test.txt", nil)
	r.Header.Set("Range", "bytes=0-9")
	r.Header.Set("X-Amz-Content-Sha256", leererHash)
	r.Header.Set("X-Amz-Date", "20130524T000000Z")
	kopf := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
	s := testServer()
	zeit := time.Date(2013, 5, 24, 0, 5, 0, 0, time.UTC)
	if _, f := s.pruefeKopf(r, kopf, zeit); f != nil {
		t.Fatalf("gueltige Signatur abgelehnt: %v", f)
	}
	// Jede Aenderung muss auffallen.
	r.Header.Set("Range", "bytes=0-99")
	if _, f := s.pruefeKopf(r, kopf, zeit); f != fehlerSignatur {
		t.Fatalf("veraenderter Kopf: %v", f)
	}
	r.Header.Set("Range", "bytes=0-9")
	if _, f := s.pruefeKopf(r, kopf, zeit.Add(time.Hour)); f != fehlerZeit {
		t.Fatalf("alte Anfrage: %v", f)
	}
	r.URL.Path = "/test2.txt"
	if _, f := s.pruefeKopf(r, kopf, zeit); f != fehlerSignatur {
		t.Fatalf("anderer Pfad: %v", f)
	}
}

// Beispiel "GET mit vorsignierter Adresse" aus der AWS-Dokumentation.
func TestAWSVorsigniert(t *testing.T) {
	r := httptest.NewRequest("GET", "http://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404", nil)
	s := testServer()
	if _, f := s.pruefeVorsigniertZu(r, time.Date(2013, 5, 24, 12, 0, 0, 0, time.UTC)); f != nil {
		t.Fatalf("gueltig abgelehnt: %v", f)
	}
	if _, f := s.pruefeVorsigniertZu(r, time.Date(2013, 5, 26, 0, 0, 0, 0, time.UTC)); f != fehlerAbgelaufen {
		t.Fatalf("abgelaufen: %v", f)
	}
}

func stueckKoerper(signierer []byte, zeit time.Time, bereich, start string, stuecke [][]byte) []byte {
	var b bytes.Buffer
	vorher := start
	for _, s := range append(stuecke, nil) {
		h := sha256.Sum256(s)
		text := "AWS4-HMAC-SHA256-PAYLOAD\n" + zeit.Format(zeitFormat) + "\n" + bereich + "\n" + vorher + "\n" + leererHash + "\n" + hex.EncodeToString(h[:])
		sig := signiere(signierer, text)
		fmt.Fprintf(&b, "%x;chunk-signature=%s\r\n", len(s), sig)
		b.Write(s)
		b.WriteString("\r\n")
		vorher = sig
	}
	return b.Bytes()
}

func TestStuecke(t *testing.T) {
	zeit := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	bereich := "20261201/us-east-1/s3/aws4_request"
	sg := ableiten(awsG, bereich)
	u := &Unterschrift{Zeit: zeit, Bereich: bereich, Signatur: strings.Repeat("a", 64), Nutzlast: gestueckelt, Signierer: sg}
	stuecke := [][]byte{bytes.Repeat([]byte("x"), 65536), []byte("ende")}
	koerper := stueckKoerper(sg, zeit, bereich, u.Signatur, stuecke)

	b, err := io.ReadAll(neuStueckLeser(bytes.NewReader(koerper), u))
	if err != nil || string(b) != string(stuecke[0])+"ende" {
		t.Fatalf("gueltig: %v %d", err, len(b))
	}
	// ein Byte im Inhalt veraendert
	kaputt := bytes.Replace(koerper, []byte("ende"), []byte("endE"), 1)
	if _, err := io.ReadAll(neuStueckLeser(bytes.NewReader(kaputt), u)); err != errSignaturStueck {
		t.Fatalf("veraenderter Inhalt: %v", err)
	}
	// abgeschnitten
	if _, err := io.ReadAll(neuStueckLeser(bytes.NewReader(koerper[:len(koerper)-90]), u)); err == nil {
		t.Fatal("abgeschnitten angenommen")
	}
	// Stueck aus anderer Kette
	u2 := *u
	u2.Signatur = strings.Repeat("b", 64)
	if _, err := io.ReadAll(neuStueckLeser(bytes.NewReader(koerper), &u2)); err != errSignaturStueck {
		t.Fatalf("fremde Kette: %v", err)
	}
}

func TestKodiere(t *testing.T) {
	for ein, aus := range map[string]string{"/a b/ü+&=~": "/a%20b/%C3%BC%2B%26%3D~", "/x/../y": "/x/../y"} {
		if k := kodiere(ein, false); k != aus {
			t.Errorf("%q -> %q, erwartet %q", ein, k, aus)
		}
	}
}

func TestPfadeBleibenImOrdner(t *testing.T) {
	s, err := OeffneSpeicher(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.LegeEimerAn("ein"); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"../x", "..", "a/b", "A", "ab", "-ab", "a..b"} {
		if s.LegeEimerAn(n) == nil {
			t.Errorf("Eimer %q angenommen", n)
		}
	}
	for _, k := range []string{"../../etc/passwd", "/abs", "x\x00y"} {
		_, err := s.Schreibe("ein", k, strings.NewReader("1"), 1, 10, "", nil, "", nil)
		if k == "x\x00y" {
			if err == nil {
				t.Error("NUL angenommen")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(s.pfad("ein", k), s.wurzel+"/eimer/ein/") {
			t.Errorf("%q landet ausserhalb", k)
		}
	}
	// Nach Neustart ist alles wieder da.
	s2, err := OeffneSpeicher(s.wurzel)
	if err != nil {
		t.Fatal(err)
	}
	if o, err := s2.Kopf("ein", "../../etc/passwd"); err != nil || o.Groesse != 1 {
		t.Fatalf("nach Neustart: %v", err)
	}
	if _, err := s2.Schreibe("ein", "zu", strings.NewReader("12345678901"), -1, 10, "", nil, "", nil); err != errZuGross {
		t.Fatalf("zu gross: %v", err)
	}
	if _, err := s2.Schreibe("ein", "sha", strings.NewReader("abc"), 3, 10, "", nil, strings.Repeat("0", 64), nil); err != errPruefsumme {
		t.Fatalf("falscher hash: %v", err)
	}
	if _, err := s2.Kopf("ein", "sha"); err != errKeinObjekt {
		t.Fatal("bei falschem Hash trotzdem gespeichert")
	}
}

func TestLangeZeile(t *testing.T) {
	u := &Unterschrift{Nutzlast: gestueckeltOffen}
	lang := strings.Repeat("a", 1<<20)
	if _, err := io.ReadAll(neuStueckLeser(strings.NewReader(lang), u)); err != errStueck {
		t.Fatalf("lange Zeile: %v", err)
	}
}

package main

import (
	"bufio"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"
)

// Gestueckelte Uploads (aws-chunked).
//
// Klienten, die den Hash der Nutzlast nicht vorab kennen, schicken den Koerper
// in Stuecken. Bei STREAMING-AWS4-HMAC-SHA256-PAYLOAD traegt jedes Stueck eine
// eigene Signatur, die an die vorherige gekettet ist; wer die Kette bricht,
// faellt auf. Bei STREAMING-UNSIGNED-PAYLOAD-TRAILER ist nur der Kopf
// unterschrieben, das ist erlaubt, weil der Weg per TLS laeuft.

const maxStueck = 64 << 20

var errStueck = errors.New("fehlerhaftes Stueck")

type stueckLeser struct {
	r         *bufio.Reader
	signiert  bool
	signierer []byte
	zeit      time.Time
	bereich   string
	vorher    string
	rest      int64
	hash      []byte // erwartete Signatur des laufenden Stuecks
	pruefer   hashSchreiber
	fertig    bool
}

type hashSchreiber interface {
	io.Writer
	Sum([]byte) []byte
	Reset()
}

func neuStueckLeser(r io.Reader, u *Unterschrift) *stueckLeser {
	return &stueckLeser{
		r:         bufio.NewReaderSize(r, 64<<10),
		signiert:  u.Nutzlast == gestueckelt,
		signierer: u.Signierer,
		zeit:      u.Zeit,
		bereich:   u.Bereich,
		vorher:    u.Signatur,
		rest:      -1,
		pruefer:   sha256.New(),
	}
}

func (s *stueckLeser) Read(p []byte) (int, error) {
	if s.fertig {
		return 0, io.EOF
	}
	if s.rest <= 0 {
		if s.rest == 0 {
			if err := s.stueckEnde(); err != nil {
				return 0, err
			}
		}
		if err := s.stueckKopf(); err != nil {
			return 0, err
		}
		if s.fertig {
			return 0, io.EOF
		}
	}
	if int64(len(p)) > s.rest {
		p = p[:s.rest]
	}
	n, err := s.r.Read(p)
	s.pruefer.Write(p[:n])
	s.rest -= int64(n)
	if err == io.EOF {
		return n, io.ErrUnexpectedEOF
	}
	return n, err
}

func (s *stueckLeser) zeile() (string, error) {
	// ReadSlice liest hoechstens den Puffer (64 KiB) und legt nichts neu an.
	z, err := s.r.ReadSlice('\n')
	if err != nil || len(z) > 4096 {
		return "", errStueck
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(z), "\n"), "\r"), nil
}

func (s *stueckLeser) stueckKopf() error {
	z, err := s.zeile()
	if err != nil {
		return err
	}
	groesseText, sig, _ := strings.Cut(z, ";")
	groesse, err := strconv.ParseInt(groesseText, 16, 64)
	if err != nil || groesse < 0 || groesse > maxStueck {
		return errStueck
	}
	if s.signiert {
		sig, ok := strings.CutPrefix(sig, "chunk-signature=")
		if !ok || !istHash(sig) {
			return errStueck
		}
		s.hash = []byte(sig)
	}
	s.pruefer.Reset()
	s.rest = groesse
	if groesse == 0 {
		if err := s.pruefeStueck(); err != nil {
			return err
		}
		return s.abschluss()
	}
	return nil
}

func (s *stueckLeser) stueckEnde() error {
	z, err := s.zeile()
	if err != nil || z != "" {
		return errStueck
	}
	return s.pruefeStueck()
}

func (s *stueckLeser) pruefeStueck() error {
	if !s.signiert {
		return nil
	}
	text := "AWS4-HMAC-SHA256-PAYLOAD\n" + s.zeit.Format(zeitFormat) + "\n" + s.bereich + "\n" +
		s.vorher + "\n" + leererHash + "\n" + hex.EncodeToString(s.pruefer.Sum(nil))
	erwartet := signiere(s.signierer, text)
	if subtle.ConstantTimeCompare([]byte(erwartet), s.hash) != 1 {
		return errSignaturStueck
	}
	s.vorher = erwartet
	return nil
}

// abschluss liest nach dem leeren Stueck die Trailer bis zur Leerzeile.
func (s *stueckLeser) abschluss() error {
	s.fertig = true
	if s.signiert {
		// Ohne Trailer folgt genau ein CRLF.
		z, err := s.zeile()
		if err != nil && err != errStueck {
			return err
		}
		if z != "" {
			return errStueck
		}
		return nil
	}
	for i := 0; i < 32; i++ {
		z, err := s.zeile()
		if err != nil {
			// Manche Klienten lassen die abschliessende Leerzeile weg.
			return nil
		}
		if z == "" {
			return nil
		}
	}
	return errStueck
}

var errSignaturStueck = errors.New("Stueck-Signatur passt nicht")

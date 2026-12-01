// Storr ist ein kleiner S3-kompatibler Objektspeicher fuer das Homelab.
//
// Er kann, was Anwendungen wie Nexora und Werkzeuge wie mc oder rclone
// brauchen: Eimer, Objekte, Auflisten, Multipart-Uploads, Kopieren,
// vorsignierte Adressen. Er kann bewusst nicht: Versionierung, Richtlinien,
// Replikation, Verschluesselung auf dem Server. Ablage ist ein Ordner.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

var version = "entwicklung"

func main() {
	pruefe := flag.Bool("gesund", false, "fragt den laufenden Dienst ab (fuer den Docker-Healthcheck)")
	zeigeVersion := flag.Bool("version", false, "zeigt die Version")
	flag.Parse()
	adresse := umgebung("STORR_ADRESSE", ":9000")
	if *zeigeVersion {
		fmt.Println("storr", version)
		return
	}
	if *pruefe {
		os.Exit(gesund(adresse))
	}

	daten := umgebung("STORR_DATEN", "/daten")
	region := umgebung("STORR_REGION", "us-east-1")
	maxGroesse := int64(5 << 30)
	if v := os.Getenv("STORR_MAX_GROESSE"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			log.Fatalf("STORR_MAX_GROESSE: %q ist keine Zahl", v)
		}
		maxGroesse = n
	}

	zugaenge, err := ladeZugaenge()
	if err != nil {
		log.Fatal(err)
	}
	sp, err := OeffneSpeicher(daten)
	if err != nil {
		log.Fatalf("Speicher %s: %v", daten, err)
	}
	for n, b := range sp.Belegung() {
		log.Printf("Eimer %s: %d Objekte, %d Bytes", n, b[0], b[1])
	}

	s := &Server{speicher: sp, zugaenge: zugaenge, region: region, maxGroesse: maxGroesse}
	srv := &http.Server{
		Addr:              adresse,
		Handler:           s,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}

	go func() {
		for range time.Tick(time.Hour) {
			if n := sp.RaeumeAuf(7 * 24 * time.Hour); n > 0 {
				log.Printf("%d liegengebliebene Uploads entfernt", n)
			}
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		srv.Shutdown(c)
	}()
	log.Printf("Storr %s lauscht auf %s, Daten in %s, %d Zugaenge", version, adresse, daten, len(zugaenge))
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func umgebung(name, vorgabe string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return vorgabe
}

// ladeZugaenge liest den Hauptzugang aus STORR_ZUGRIFF/STORR_GEHEIMNIS und
// weitere aus der JSON-Datei STORR_SCHLUESSEL.
func ladeZugaenge() (map[string]*Schluessel, error) {
	m := map[string]*Schluessel{}
	if z := os.Getenv("STORR_ZUGRIFF"); z != "" {
		g := os.Getenv("STORR_GEHEIMNIS")
		if len(g) < 16 {
			return nil, errors.New("STORR_GEHEIMNIS fehlt oder ist kuerzer als 16 Zeichen")
		}
		m[z] = &Schluessel{Zugriff: z, Geheimnis: g}
	}
	if pfad := os.Getenv("STORR_SCHLUESSEL"); pfad != "" {
		b, err := os.ReadFile(pfad)
		if err != nil {
			return nil, fmt.Errorf("STORR_SCHLUESSEL: %w", err)
		}
		var l []*Schluessel
		if err := json.Unmarshal(b, &l); err != nil {
			return nil, fmt.Errorf("STORR_SCHLUESSEL: %w", err)
		}
		for _, k := range l {
			if k.Zugriff == "" || len(k.Geheimnis) < 16 {
				return nil, fmt.Errorf("STORR_SCHLUESSEL: Zugang %q unvollstaendig (Geheimnis mind. 16 Zeichen)", k.Zugriff)
			}
			if _, da := m[k.Zugriff]; da {
				return nil, fmt.Errorf("STORR_SCHLUESSEL: Zugang %q doppelt", k.Zugriff)
			}
			m[k.Zugriff] = k
		}
	}
	if len(m) == 0 {
		return nil, errors.New("kein Zugang: STORR_ZUGRIFF/STORR_GEHEIMNIS oder STORR_SCHLUESSEL setzen")
	}
	return m, nil
}

func gesund(adresse string) int {
	host := adresse
	if len(host) > 0 && host[0] == ':' {
		host = "127.0.0.1" + host
	}
	c := http.Client{Timeout: 5 * time.Second}
	r, err := c.Get("http://" + host + "/storr/gesund")
	if err != nil || r.StatusCode != 200 {
		return 1
	}
	return 0
}

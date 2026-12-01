// Abgleich mit echten Klienten: minio-go (den Nexora nutzt) gegen einen
// laufenden Storr. Eigenes Modul, damit Storr selbst ohne Abhaengigkeiten bleibt.
//
//	STORR_TEST_ADRESSE=127.0.0.1:19000 go test ./...
package kompat

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

const (
	hauptZ = "nexora-admin"
	hauptG = "geheimnis-fuer-den-test-0123456789"
	schauZ = "nexora-schau"
	schauG = "schau-geheimnis-0123456789"
)

func adresse(t *testing.T) string {
	a := os.Getenv("STORR_TEST_ADRESSE")
	if a == "" {
		t.Skip("STORR_TEST_ADRESSE nicht gesetzt")
	}
	return a
}

func klient(t *testing.T, ziel, z, g string, sicher bool, region string) *minio.Client {
	o := &minio.Options{Creds: credentials.NewStaticV4(z, g, ""), Secure: sicher, Region: region, BucketLookup: minio.BucketLookupPath}
	if sicher {
		o.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	}
	c, err := minio.New(ziel, o)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// tlsVorne steht wie Caddy vor Storr: TLS, Host bleibt erhalten.
func tlsVorne(t *testing.T, ziel string) string {
	u, _ := url.Parse("http://" + ziel)
	p := httputil.NewSingleHostReverseProxy(u)
	alt := p.Director
	p.Director = func(r *http.Request) { h := r.Host; alt(r); r.Host = h }
	s := httptest.NewTLSServer(p)
	t.Cleanup(s.Close)
	return strings.TrimPrefix(s.URL, "https://")
}

func zufall(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func lies(t *testing.T, c *minio.Client, eimer, k string) []byte {
	o, err := c.GetObject(context.Background(), eimer, k, minio.GetObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	b, err := io.ReadAll(o)
	if err != nil {
		t.Fatalf("lesen %s: %v", k, err)
	}
	return b
}

func TestWieNexora(t *testing.T) {
	ziel := adresse(t)
	for _, fall := range []struct {
		name   string
		sicher bool
	}{{"http", false}, {"tls", true}} {
		t.Run(fall.name, func(t *testing.T) {
			ctx := context.Background()
			z := ziel
			if fall.sicher {
				z = tlsVorne(t, ziel)
			}
			// Region leer wie bei Nexora: minio-go fragt dann ?location ab.
			c := klient(t, z, hauptZ, hauptG, fall.sicher, "")
			eimer := "nexora-" + fall.name
			da, err := c.BucketExists(ctx, eimer)
			if err != nil {
				t.Fatal(err)
			}
			if !da {
				if err := c.MakeBucket(ctx, eimer, minio.MakeBucketOptions{}); err != nil {
					t.Fatal(err)
				}
			}
			for _, groesse := range []int{0, 10, 70000, 6 << 20} {
				inhalt := zufall(groesse)
				k := "anhang/" + time.Now().Format("150405.000000")
				info, err := c.PutObject(ctx, eimer, k, bytes.NewReader(inhalt), int64(len(inhalt)), minio.PutObjectOptions{ContentType: "image/png"})
				if err != nil {
					t.Fatalf("put %d: %v", groesse, err)
				}
				if info.Size != int64(groesse) {
					t.Fatalf("groesse %d != %d", info.Size, groesse)
				}
				if !bytes.Equal(lies(t, c, eimer, k), inhalt) {
					t.Fatalf("inhalt %d verschieden", groesse)
				}
				st, err := c.StatObject(ctx, eimer, k, minio.StatObjectOptions{})
				if err != nil || st.ContentType != "image/png" {
					t.Fatalf("stat: %v %q", err, st.ContentType)
				}
				if err := c.RemoveObject(ctx, eimer, k, minio.RemoveObjectOptions{}); err != nil {
					t.Fatal(err)
				}
			}
			// Unbekannte Groesse: minio-go laedt in Teilen hoch.
			gross := zufall(37 << 20)
			if _, err := c.PutObject(ctx, eimer, "gross.bin", bytes.NewReader(gross), -1, minio.PutObjectOptions{PartSize: 16 << 20}); err != nil {
				t.Fatalf("multipart: %v", err)
			}
			if !bytes.Equal(lies(t, c, eimer, "gross.bin"), gross) {
				t.Fatal("multipart inhalt verschieden")
			}
			// Bereich
			o, _ := c.GetObject(ctx, eimer, "gross.bin", minio.GetObjectOptions{})
			teil := make([]byte, 100)
			if _, err := o.ReadAt(teil, 20<<20); err != nil {
				t.Fatal(err)
			}
			o.Close()
			if !bytes.Equal(teil, gross[20<<20:20<<20+100]) {
				t.Fatal("bereich falsch")
			}
			// fehlendes Objekt
			_, err = c.StatObject(ctx, eimer, "gibtsnicht", minio.StatObjectOptions{})
			if minio.ToErrorResponse(err).Code != "NoSuchKey" {
				t.Fatalf("fehlend: %v", err)
			}
			if err := c.RemoveObject(ctx, eimer, "gibtsnicht", minio.RemoveObjectOptions{}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestListenKopierenLoeschen(t *testing.T) {
	ctx := context.Background()
	c := klient(t, adresse(t), hauptZ, hauptG, false, "us-east-1")
	eimer := "liste"
	c.MakeBucket(ctx, eimer, minio.MakeBucketOptions{})
	namen := []string{"a.txt", "ordner/1", "ordner/2", "ordner/unter/3", "z ü+&=.txt"}
	for _, n := range namen {
		if _, err := c.PutObject(ctx, eimer, n, strings.NewReader(n), int64(len(n)), minio.PutObjectOptions{}); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
	}
	var alle []string
	for o := range c.ListObjects(ctx, eimer, minio.ListObjectsOptions{Recursive: true, MaxKeys: 2}) {
		if o.Err != nil {
			t.Fatal(o.Err)
		}
		alle = append(alle, o.Key)
	}
	if strings.Join(alle, "|") != strings.Join(namen, "|") {
		t.Fatalf("liste %v", alle)
	}
	var oben []string
	for o := range c.ListObjects(ctx, eimer, minio.ListObjectsOptions{}) {
		oben = append(oben, o.Key)
	}
	sort.Strings(oben)
	if strings.Join(oben, "|") != "a.txt|ordner/|z ü+&=.txt" {
		t.Fatalf("oben %v", oben)
	}
	var v1 []string
	for o := range c.ListObjects(ctx, eimer, minio.ListObjectsOptions{UseV1: true, Recursive: true, Prefix: "ordner/"}) {
		v1 = append(v1, o.Key)
	}
	if len(v1) != 3 {
		t.Fatalf("v1 %v", v1)
	}
	if _, err := c.CopyObject(ctx, minio.CopyDestOptions{Bucket: eimer, Object: "kopie"}, minio.CopySrcOptions{Bucket: eimer, Object: "z ü+&=.txt"}); err != nil {
		t.Fatal(err)
	}
	if string(lies(t, c, eimer, "kopie")) != "z ü+&=.txt" {
		t.Fatal("kopie")
	}
	// vorsignierte Adresse
	u, err := c.PresignedGetObject(ctx, eimer, "a.txt", time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := http.Get(u.String())
	if err != nil || r.StatusCode != 200 {
		t.Fatalf("presigned %v %v", err, r.Status)
	}
	b, _ := io.ReadAll(r.Body)
	if string(b) != "a.txt" {
		t.Fatal("presigned inhalt")
	}
	gefaelscht := strings.Replace(u.String(), "a.txt", "kopie", 1)
	if r, _ := http.Get(gefaelscht); r.StatusCode != 403 {
		t.Fatalf("gefaelscht: %d", r.StatusCode)
	}
	// viele auf einmal loeschen
	ch := make(chan minio.ObjectInfo)
	go func() {
		defer close(ch)
		for _, n := range append(namen, "kopie") {
			ch <- minio.ObjectInfo{Key: n}
		}
	}()
	for e := range c.RemoveObjects(ctx, eimer, ch, minio.RemoveObjectsOptions{}) {
		t.Fatal(e.Err)
	}
	if err := c.RemoveBucket(ctx, eimer); err != nil {
		t.Fatal(err)
	}
}

func TestRechte(t *testing.T) {
	ctx := context.Background()
	ziel := adresse(t)
	haupt := klient(t, ziel, hauptZ, hauptG, false, "us-east-1")
	haupt.MakeBucket(ctx, "nexora-schau", minio.MakeBucketOptions{})
	haupt.MakeBucket(ctx, "geheim", minio.MakeBucketOptions{})
	haupt.PutObject(ctx, "geheim", "x", strings.NewReader("x"), 1, minio.PutObjectOptions{})

	schau := klient(t, ziel, schauZ, schauG, false, "")
	if _, err := schau.PutObject(ctx, "nexora-schau", "ok", strings.NewReader("ok"), 2, minio.PutObjectOptions{}); err != nil {
		t.Fatalf("eigener eimer: %v", err)
	}
	if _, err := schau.GetObject(ctx, "geheim", "x", minio.GetObjectOptions{}); err == nil {
		o, _ := schau.GetObject(ctx, "geheim", "x", minio.GetObjectOptions{})
		if _, err := o.Stat(); minio.ToErrorResponse(err).Code != "AccessDenied" {
			t.Fatalf("fremder eimer lesbar: %v", err)
		}
	}
	eimer, _ := schau.ListBuckets(ctx)
	if len(eimer) != 1 || eimer[0].Name != "nexora-schau" {
		t.Fatalf("sichtbare eimer %v", eimer)
	}
	falsch := klient(t, ziel, hauptZ, "falsch-falsch-falsch-123", false, "us-east-1")
	if _, err := falsch.ListBuckets(ctx); minio.ToErrorResponse(err).Code != "SignatureDoesNotMatch" {
		t.Fatalf("falsches geheimnis: %v", err)
	}
	if r, _ := http.Get("http://" + ziel + "/geheim/x"); r.StatusCode != 403 {
		t.Fatalf("ohne unterschrift: %d", r.StatusCode)
	}
}

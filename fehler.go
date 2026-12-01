package main

import (
	"encoding/xml"
	"net/http"
)

// S3Fehler ist eine Fehlerantwort im Format, das S3-Klienten erwarten.
type S3Fehler struct {
	Status  int
	Code    string
	Meldung string
}

func (f *S3Fehler) Error() string { return f.Code + ": " + f.Meldung }

var (
	fehlerZugriff               = &S3Fehler{403, "AccessDenied", "Zugriff verweigert."}
	fehlerAlgorithmus           = &S3Fehler{400, "AuthorizationHeaderMalformed", "Nur AWS4-HMAC-SHA256 wird unterstuetzt."}
	fehlerKopf                  = &S3Fehler{400, "AuthorizationHeaderMalformed", "Die Unterschrift ist unvollstaendig."}
	fehlerZeit                  = &S3Fehler{403, "RequestTimeTooSkewed", "Die Uhrzeit weicht zu stark ab."}
	fehlerAbgelaufen            = &S3Fehler{403, "AccessDenied", "Die Adresse ist abgelaufen."}
	fehlerUnbekannterSchluessel = &S3Fehler{403, "InvalidAccessKeyId", "Unbekannter Zugriffsschluessel."}
	fehlerSignatur              = &S3Fehler{403, "SignatureDoesNotMatch", "Die Signatur passt nicht."}
	fehlerNichtUnterstuetzt     = &S3Fehler{501, "NotImplemented", "Das kann Storr nicht."}
	fehlerKeinEimer             = &S3Fehler{404, "NoSuchBucket", "Den Eimer gibt es nicht."}
	fehlerEimerDa               = &S3Fehler{409, "BucketAlreadyOwnedByYou", "Den Eimer gibt es schon."}
	fehlerEimerVoll             = &S3Fehler{409, "BucketNotEmpty", "Der Eimer ist nicht leer."}
	fehlerEimerName             = &S3Fehler{400, "InvalidBucketName", "Ungueltiger Eimername."}
	fehlerKeinObjekt            = &S3Fehler{404, "NoSuchKey", "Das Objekt gibt es nicht."}
	fehlerSchluesselName        = &S3Fehler{400, "KeyTooLongError", "Ungueltiger Schluessel."}
	fehlerKeinUpload            = &S3Fehler{404, "NoSuchUpload", "Den Upload gibt es nicht."}
	fehlerTeil                  = &S3Fehler{400, "InvalidPart", "Ein Teil fehlt oder passt nicht."}
	fehlerReihenfolge           = &S3Fehler{400, "InvalidPartOrder", "Die Teile sind nicht aufsteigend."}
	fehlerZuKlein               = &S3Fehler{400, "EntityTooSmall", "Ein Teil ist zu klein."}
	fehlerZuGross               = &S3Fehler{400, "EntityTooLarge", "Das Objekt ist zu gross."}
	fehlerPruefsumme            = &S3Fehler{400, "BadDigest", "Die Pruefsumme passt nicht."}
	fehlerSha                   = &S3Fehler{400, "XAmzContentSHA256Mismatch", "Der Inhalt passt nicht zur Signatur."}
	fehlerUnvollstaendig        = &S3Fehler{400, "IncompleteBody", "Der Inhalt ist unvollstaendig."}
	fehlerLaenge                = &S3Fehler{411, "MissingContentLength", "Die Laenge fehlt."}
	fehlerXML                   = &S3Fehler{400, "MalformedXML", "Das XML ist fehlerhaft."}
	fehlerArgument              = &S3Fehler{400, "InvalidArgument", "Ungueltiger Wert."}
	fehlerBereich               = &S3Fehler{416, "InvalidRange", "Der Bereich liegt ausserhalb."}
	fehlerMethode               = &S3Fehler{405, "MethodNotAllowed", "Diese Methode geht hier nicht."}
	fehlerIntern                = &S3Fehler{500, "InternalError", "Interner Fehler."}
	fehlerStueckSignatur        = &S3Fehler{403, "SignatureDoesNotMatch", "Eine Stueck-Signatur passt nicht."}
)

// Antworten fuer Unterressourcen, die Storr nicht hat, die Klienten wie mc
// oder rclone aber abfragen. Sie verhalten sich wie ein S3 ohne diese
// Einstellung, statt mit NotImplemented abzubrechen.
var ohneEinstellung = map[string]*S3Fehler{
	"policy":       {404, "NoSuchBucketPolicy", "Keine Richtlinie gesetzt."},
	"lifecycle":    {404, "NoSuchLifecycleConfiguration", "Kein Lebenszyklus gesetzt."},
	"tagging":      {404, "NoSuchTagSet", "Keine Tags gesetzt."},
	"cors":         {404, "NoSuchCORSConfiguration", "Kein CORS gesetzt."},
	"encryption":   {404, "ServerSideEncryptionConfigurationNotFoundError", "Keine Verschluesselung gesetzt."},
	"object-lock":  {404, "ObjectLockConfigurationNotFoundError", "Keine Objektsperre gesetzt."},
	"replication":  {404, "ReplicationConfigurationNotFoundError", "Keine Replikation gesetzt."},
	"website":      {404, "NoSuchWebsiteConfiguration", "Keine Webseite gesetzt."},
	"notification": nil, // leere Konfiguration, siehe api.go
	"versioning":   nil,
}

type fehlerXMLAntwort struct {
	XMLName   xml.Name `xml:"Error"`
	Code      string   `xml:"Code"`
	Message   string   `xml:"Message"`
	Resource  string   `xml:"Resource"`
	RequestID string   `xml:"RequestId"`
}

func schreibeFehler(w http.ResponseWriter, r *http.Request, f *S3Fehler, id string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(f.Status)
	if r.Method == http.MethodHead {
		return
	}
	w.Write([]byte(xml.Header))
	xml.NewEncoder(w).Encode(fehlerXMLAntwort{Code: f.Code, Message: f.Meldung, Resource: r.URL.Path, RequestID: id})
}

//! Fehlerantworten im Format, das S3-Klienten erwarten.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3Fehler {
    pub status: u16,
    pub code: &'static str,
    pub meldung: &'static str,
}

impl fmt::Display for S3Fehler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.meldung)
    }
}

const fn f(status: u16, code: &'static str, meldung: &'static str) -> S3Fehler {
    S3Fehler {
        status,
        code,
        meldung,
    }
}

pub const ZUGRIFF: S3Fehler = f(403, "AccessDenied", "Zugriff verweigert.");
pub const ALGORITHMUS: S3Fehler = f(
    400,
    "AuthorizationHeaderMalformed",
    "Nur AWS4-HMAC-SHA256 wird unterstützt.",
);
pub const KOPF: S3Fehler = f(
    400,
    "AuthorizationHeaderMalformed",
    "Die Unterschrift ist unvollständig.",
);
pub const ZEIT: S3Fehler = f(
    403,
    "RequestTimeTooSkewed",
    "Die Uhrzeit weicht zu stark ab.",
);
pub const ABGELAUFEN: S3Fehler = f(403, "AccessDenied", "Die Adresse ist abgelaufen.");
pub const UNBEKANNT: S3Fehler = f(403, "InvalidAccessKeyId", "Unbekannter Zugriffsschlüssel.");
pub const SIGNATUR: S3Fehler = f(403, "SignatureDoesNotMatch", "Die Signatur passt nicht.");
pub const STUECK_SIGNATUR: S3Fehler = f(
    403,
    "SignatureDoesNotMatch",
    "Eine Stück-Signatur passt nicht.",
);
pub const NICHT_UNTERSTUETZT: S3Fehler = f(501, "NotImplemented", "Das kann Storr nicht.");
pub const KEIN_EIMER: S3Fehler = f(404, "NoSuchBucket", "Den Eimer gibt es nicht.");
pub const EIMER_DA: S3Fehler = f(409, "BucketAlreadyOwnedByYou", "Den Eimer gibt es schon.");
pub const EIMER_VOLL: S3Fehler = f(409, "BucketNotEmpty", "Der Eimer ist nicht leer.");
pub const EIMER_NAME: S3Fehler = f(400, "InvalidBucketName", "Ungültiger Eimername.");
pub const KEIN_OBJEKT: S3Fehler = f(404, "NoSuchKey", "Das Objekt gibt es nicht.");
pub const SCHLUESSEL_NAME: S3Fehler = f(400, "KeyTooLongError", "Ungültiger Schlüssel.");
pub const KEIN_UPLOAD: S3Fehler = f(404, "NoSuchUpload", "Den Upload gibt es nicht.");
pub const TEIL: S3Fehler = f(400, "InvalidPart", "Ein Teil fehlt oder passt nicht.");
pub const REIHENFOLGE: S3Fehler = f(400, "InvalidPartOrder", "Die Teile sind nicht aufsteigend.");
pub const ZU_KLEIN: S3Fehler = f(400, "EntityTooSmall", "Ein Teil ist zu klein.");
pub const ZU_GROSS: S3Fehler = f(400, "EntityTooLarge", "Das Objekt ist zu groß.");
pub const SHA: S3Fehler = f(
    400,
    "XAmzContentSHA256Mismatch",
    "Der Inhalt passt nicht zur Signatur.",
);
pub const MD5: S3Fehler = f(400, "BadDigest", "Content-MD5 passt nicht.");
pub const MD5_FORM: S3Fehler = f(400, "InvalidDigest", "Content-MD5 ist ungültig.");
pub const UNVOLLSTAENDIG: S3Fehler = f(400, "IncompleteBody", "Der Inhalt ist unvollständig.");
pub const LAENGE: S3Fehler = f(411, "MissingContentLength", "Die Länge fehlt.");
pub const XML: S3Fehler = f(400, "MalformedXML", "Das XML ist fehlerhaft.");
pub const ARGUMENT: S3Fehler = f(400, "InvalidArgument", "Ungültiger Wert.");
pub const BEREICH: S3Fehler = f(416, "InvalidRange", "Der Bereich liegt außerhalb.");
pub const BEDINGUNG: S3Fehler = f(412, "PreconditionFailed", "Bedingung nicht erfüllt.");
pub const METHODE: S3Fehler = f(405, "MethodNotAllowed", "Diese Methode geht hier nicht.");
pub const PFAD: S3Fehler = f(400, "InvalidURI", "Der Pfad ist ungültig.");
pub const INTERN: S3Fehler = f(500, "InternalError", "Interner Fehler.");

/// Antworten für Einstellungen, die Storr nicht hat, die Klienten wie mc oder
/// rclone aber abfragen: so, als wäre die Einstellung einfach nicht gesetzt.
pub fn ohne_einstellung(name: &str) -> Option<S3Fehler> {
    Some(match name {
        "policy" => f(404, "NoSuchBucketPolicy", "Keine Richtlinie gesetzt."),
        "lifecycle" => f(
            404,
            "NoSuchLifecycleConfiguration",
            "Kein Lebenszyklus gesetzt.",
        ),
        "tagging" => f(404, "NoSuchTagSet", "Keine Tags gesetzt."),
        "cors" => f(404, "NoSuchCORSConfiguration", "Kein CORS gesetzt."),
        "encryption" => f(
            404,
            "ServerSideEncryptionConfigurationNotFoundError",
            "Keine Verschlüsselung gesetzt.",
        ),
        "object-lock" => f(
            404,
            "ObjectLockConfigurationNotFoundError",
            "Keine Objektsperre gesetzt.",
        ),
        "replication" => f(
            404,
            "ReplicationConfigurationNotFoundError",
            "Keine Replikation gesetzt.",
        ),
        "website" => f(404, "NoSuchWebsiteConfiguration", "Keine Webseite gesetzt."),
        _ => return None,
    })
}

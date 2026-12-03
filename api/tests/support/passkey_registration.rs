//! A passkey registration as a browser returns it, for tests that enrol one
//! through the real WebAuthn verification: a P-256 key, "none" attestation.
use serde_json::{Value, json};

/// A minimal CBOR encoder for the attestation object a "none" attestation
/// returns: unsigned and negative integers, byte and text strings, maps.
mod cbor {
    fn head(major: u8, value: u64, out: &mut Vec<u8>) {
        let major = major << 5;
        match value {
            0..=23 => out.push(major | value as u8),
            24..=0xff => out.extend([major | 24, value as u8]),
            0x100..=0xffff => {
                out.push(major | 25);
                out.extend((value as u16).to_be_bytes());
            }
            _ => {
                out.push(major | 26);
                out.extend((value as u32).to_be_bytes());
            }
        }
    }
    pub fn int(value: i64, out: &mut Vec<u8>) {
        if value >= 0 {
            head(0, value as u64, out);
        } else {
            head(1, (-1 - value) as u64, out);
        }
    }
    pub fn bytes(value: &[u8], out: &mut Vec<u8>) {
        head(2, value.len() as u64, out);
        out.extend_from_slice(value);
    }
    pub fn text(value: &str, out: &mut Vec<u8>) {
        head(3, value.len() as u64, out);
        out.extend_from_slice(value.as_bytes());
    }
    pub fn map(len: u64, out: &mut Vec<u8>) {
        head(5, len, out);
    }
}

/// What `navigator.credentials.create` returns for a new P-256 passkey with a
/// "none" attestation, answering `challenge` on `origin`.
pub fn passkey_registration(origin: &str, rp_id: &str, challenge: &str, cred_id: &[u8]) -> Value {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use p256::ecdsa::SigningKey;
    use sha2::{Digest, Sha256};

    let key = SigningKey::from_slice(&[7u8; 32]).expect("signing key");
    let point = key.verifying_key().to_sec1_point(false);
    let point = point.as_bytes();
    let (x, y) = (&point[1..33], &point[33..65]);

    let mut cose = Vec::new();
    cbor::map(5, &mut cose);
    cbor::int(1, &mut cose); // kty: EC2
    cbor::int(2, &mut cose);
    cbor::int(3, &mut cose); // alg: ES256
    cbor::int(-7, &mut cose);
    cbor::int(-1, &mut cose); // crv: P-256
    cbor::int(1, &mut cose);
    cbor::int(-2, &mut cose);
    cbor::bytes(x, &mut cose);
    cbor::int(-3, &mut cose);
    cbor::bytes(y, &mut cose);

    let mut auth_data = Sha256::digest(rp_id.as_bytes()).to_vec();
    auth_data.push(0x45); // user present, user verified, attested credential data
    auth_data.extend_from_slice(&0u32.to_be_bytes());
    auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
    auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(cred_id);
    auth_data.extend_from_slice(&cose);

    let mut attestation = Vec::new();
    cbor::map(3, &mut attestation);
    cbor::text("fmt", &mut attestation);
    cbor::text("none", &mut attestation);
    cbor::text("attStmt", &mut attestation);
    cbor::map(0, &mut attestation);
    cbor::text("authData", &mut attestation);
    cbor::bytes(&auth_data, &mut attestation);

    let client_data = json!({
        "type": "webauthn.create",
        "challenge": challenge,
        "origin": origin,
        "crossOrigin": false,
    })
    .to_string();
    json!({
        "id": URL_SAFE_NO_PAD.encode(cred_id),
        "rawId": URL_SAFE_NO_PAD.encode(cred_id),
        "response": {
            "attestationObject": URL_SAFE_NO_PAD.encode(&attestation),
            "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data.as_bytes()),
        },
        "type": "public-key",
        "extensions": {},
    })
}

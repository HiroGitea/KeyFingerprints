use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::EncodedPoint;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use rsa::BigUint;
use rsa::RsaPublicKey;
use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaVerifyingKey};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum JwtError {
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("malformed jwt")]
    Malformed,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("unsupported algorithm: {0}")]
    UnsupportedAlg(String),
    #[error("matching JWK not found")]
    KeyNotFound,
    #[error("claim validation failed: {0}")]
    InvalidClaim(String),
    #[error("token expired")]
    Expired,
}

/// Pure-Rust ES256 (ECDSA P-256 + SHA-256) JWT keypair for OIDC ID/Access tokens.
#[derive(Clone)]
pub struct Es256KeyPair {
    kid: String,
    signing: SigningKey,
    verifying: VerifyingKey,
}

impl Es256KeyPair {
    pub fn generate() -> Self {
        let signing = SigningKey::random(&mut OsRng);
        Self::from_signing_key(signing)
    }

    pub fn from_seed(seed: &[u8]) -> Self {
        let mut attempt = 0u32;
        loop {
            let mut h = Sha256::new();
            h.update(b"kf-oidc-es256-v1:");
            h.update(seed);
            h.update(attempt.to_be_bytes());
            let bytes = h.finalize();
            if let Ok(signing) = SigningKey::from_bytes(&bytes) {
                return Self::from_signing_key(signing);
            }
            attempt = attempt.wrapping_add(1);
        }
    }

    fn from_signing_key(signing: SigningKey) -> Self {
        let verifying = VerifyingKey::from(&signing);
        let point = verifying.to_encoded_point(false);
        let mut h = Sha256::new();
        h.update(point.as_bytes());
        let kid = URL_SAFE_NO_PAD.encode(&h.finalize()[..12]);
        Self {
            kid,
            signing,
            verifying,
        }
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }

    pub fn jwks_json(&self) -> serde_json::Value {
        let pt = self.verifying.to_encoded_point(false);
        let x = URL_SAFE_NO_PAD.encode(pt.x().expect("uncompressed P-256 X"));
        let y = URL_SAFE_NO_PAD.encode(pt.y().expect("uncompressed P-256 Y"));
        serde_json::json!({
            "keys": [{
                "kty": "EC",
                "crv": "P-256",
                "x": x,
                "y": y,
                "kid": self.kid,
                "alg": "ES256",
                "use": "sig"
            }]
        })
    }

    pub fn sign<T: Serialize>(&self, claims: &T) -> Result<String, JwtError> {
        let header = serde_json::json!({
            "alg": "ES256",
            "typ": "JWT",
            "kid": self.kid
        });
        let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
        let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims)?);
        let signing_input = format!("{h_b64}.{p_b64}");
        let sig: Signature = self.signing.sign(signing_input.as_bytes());
        let s_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        Ok(format!("{signing_input}.{s_b64}"))
    }

    pub fn verify<T: DeserializeOwned>(&self, token: &str, now: u64) -> Result<T, JwtError> {
        let mut parts = token.split('.');
        let h_b64 = parts.next().ok_or(JwtError::Malformed)?;
        let p_b64 = parts.next().ok_or(JwtError::Malformed)?;
        let s_b64 = parts.next().ok_or(JwtError::Malformed)?;
        if parts.next().is_some() {
            return Err(JwtError::Malformed);
        }

        let sig_bytes = URL_SAFE_NO_PAD
            .decode(s_b64)
            .map_err(|_| JwtError::Malformed)?;
        let sig = Signature::from_slice(&sig_bytes).map_err(|_| JwtError::InvalidSignature)?;
        let signing_input = format!("{h_b64}.{p_b64}");
        self.verifying
            .verify(signing_input.as_bytes(), &sig)
            .map_err(|_| JwtError::InvalidSignature)?;

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(p_b64)
            .map_err(|_| JwtError::Malformed)?;
        let val: serde_json::Value = serde_json::from_slice(&payload_bytes)?;
        if let Some(exp) = val.get("exp").and_then(|v| v.as_u64())
            && now >= exp
        {
            return Err(JwtError::Expired);
        }
        Ok(serde_json::from_value(val)?)
    }
}

/// Cryptographically verify an upstream OIDC ID Token (RS256 or ES256) against a JWKS document,
/// validating signature, `exp`, `iss`, `aud`, and `nonce`.
pub fn verify_upstream_id_token(
    token: &str,
    jwks: &serde_json::Value,
    expected_issuer: Option<&str>,
    expected_audience: &str,
    expected_nonce: Option<&str>,
    now: u64,
) -> Result<serde_json::Value, JwtError> {
    let mut parts = token.split('.');
    let h_b64 = parts.next().ok_or(JwtError::Malformed)?;
    let p_b64 = parts.next().ok_or(JwtError::Malformed)?;
    let s_b64 = parts.next().ok_or(JwtError::Malformed)?;
    if parts.next().is_some() {
        return Err(JwtError::Malformed);
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(h_b64)
        .map_err(|_| JwtError::Malformed)?;
    let header_val: serde_json::Value = serde_json::from_slice(&header_bytes)?;
    let alg = header_val
        .get("alg")
        .and_then(|v| v.as_str())
        .ok_or(JwtError::Malformed)?;
    let kid = header_val.get("kid").and_then(|v| v.as_str());

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(s_b64)
        .map_err(|_| JwtError::Malformed)?;
    let signing_input = format!("{h_b64}.{p_b64}");

    let keys = jwks
        .get("keys")
        .and_then(|v| v.as_array())
        .ok_or(JwtError::KeyNotFound)?;

    let matching_keys: Vec<&serde_json::Value> = keys
        .iter()
        .filter(|k| {
            let kid_ok = match kid {
                Some(want) => k.get("kid").and_then(|v| v.as_str()) == Some(want),
                None => true,
            };
            let use_ok = k
                .get("use")
                .and_then(|v| v.as_str())
                .is_none_or(|u| u == "sig");
            kid_ok && use_ok
        })
        .collect();

    if matching_keys.is_empty() {
        return Err(JwtError::KeyNotFound);
    }

    let mut verified = false;
    for jwk in matching_keys {
        match alg {
            "ES256" => {
                if jwk.get("kty").and_then(|v| v.as_str()) != Some("EC")
                    || jwk.get("crv").and_then(|v| v.as_str()) != Some("P-256")
                {
                    continue;
                }
                let (Some(x_b64), Some(y_b64)) = (
                    jwk.get("x").and_then(|v| v.as_str()),
                    jwk.get("y").and_then(|v| v.as_str()),
                ) else {
                    continue;
                };
                let (Ok(x), Ok(y)) = (URL_SAFE_NO_PAD.decode(x_b64), URL_SAFE_NO_PAD.decode(y_b64))
                else {
                    continue;
                };
                if x.len() != 32 || y.len() != 32 {
                    continue;
                }
                let mut uncompressed = Vec::with_capacity(65);
                uncompressed.push(0x04);
                uncompressed.extend_from_slice(&x);
                uncompressed.extend_from_slice(&y);
                let Ok(ep) = EncodedPoint::from_bytes(&uncompressed) else {
                    continue;
                };
                let Ok(vk) = VerifyingKey::from_encoded_point(&ep) else {
                    continue;
                };
                let Ok(sig) = Signature::from_slice(&sig_bytes) else {
                    continue;
                };
                if vk.verify(signing_input.as_bytes(), &sig).is_ok() {
                    verified = true;
                    break;
                }
            }
            "RS256" => {
                if jwk.get("kty").and_then(|v| v.as_str()) != Some("RSA") {
                    continue;
                }
                let (Some(n_b64), Some(e_b64)) = (
                    jwk.get("n").and_then(|v| v.as_str()),
                    jwk.get("e").and_then(|v| v.as_str()),
                ) else {
                    continue;
                };
                let (Ok(n_bytes), Ok(e_bytes)) =
                    (URL_SAFE_NO_PAD.decode(n_b64), URL_SAFE_NO_PAD.decode(e_b64))
                else {
                    continue;
                };
                let n = BigUint::from_bytes_be(&n_bytes);
                let e = BigUint::from_bytes_be(&e_bytes);
                let Ok(pub_key) = RsaPublicKey::new(n, e) else {
                    continue;
                };
                let vk = RsaVerifyingKey::<Sha256>::new(pub_key);
                let Ok(sig) = RsaSignature::try_from(sig_bytes.as_slice()) else {
                    continue;
                };
                if vk.verify(signing_input.as_bytes(), &sig).is_ok() {
                    verified = true;
                    break;
                }
            }
            other => return Err(JwtError::UnsupportedAlg(other.to_string())),
        }
    }

    if !verified {
        return Err(JwtError::InvalidSignature);
    }

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(p_b64)
        .map_err(|_| JwtError::Malformed)?;
    let claims: serde_json::Value = serde_json::from_slice(&payload_bytes)?;

    // Validate exp (required on OIDC ID tokens)
    let exp = claims
        .get("exp")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| JwtError::InvalidClaim("missing exp".into()))?;
    if now >= exp {
        return Err(JwtError::Expired);
    }

    // Validate iss if configured
    if let Some(want_iss) = expected_issuer {
        let got_iss = claims
            .get("iss")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .trim_end_matches('/');
        if got_iss != want_iss.trim_end_matches('/') {
            return Err(JwtError::InvalidClaim(format!(
                "issuer mismatch: expected '{want_iss}', got '{got_iss}'"
            )));
        }
    }

    // Validate aud (string or array of strings containing expected_audience)
    let aud_ok = match claims.get("aud") {
        Some(serde_json::Value::String(s)) => s == expected_audience,
        Some(serde_json::Value::Array(arr)) => {
            arr.iter().any(|v| v.as_str() == Some(expected_audience))
        }
        _ => false,
    };
    if !aud_ok {
        return Err(JwtError::InvalidClaim(format!(
            "audience does not include '{expected_audience}'"
        )));
    }

    // Validate nonce if broker sent one
    if let Some(want_nonce) = expected_nonce {
        let got_nonce = claims.get("nonce").and_then(|v| v.as_str());
        if got_nonce != Some(want_nonce) {
            return Err(JwtError::InvalidClaim("nonce mismatch".into()));
        }
    }

    Ok(claims)
}

pub fn decode_jwt_payload_unverified(token: &str) -> Result<serde_json::Value, JwtError> {
    let payload_b64 = token.split('.').nth(1).ok_or(JwtError::Malformed)?;
    let bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| JwtError::Malformed)?;
    Ok(serde_json::from_slice(&bytes)?)
}

pub fn pkce_s256(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

pub fn verify_pkce_s256(verifier: &str, expected_challenge: &str) -> bool {
    let computed = pkce_s256(verifier);
    use subtle::ConstantTimeEq;
    computed
        .as_bytes()
        .ct_eq(expected_challenge.as_bytes())
        .into()
}

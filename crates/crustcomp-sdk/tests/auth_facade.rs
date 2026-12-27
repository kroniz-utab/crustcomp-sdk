#![allow(clippy::unwrap_used)]

use crustcomp_sdk::auth::{
    AuthConfig, AuthError, Authenticator, DigestAlgorithm, DigestQop, UserPassEntry,
    compute_digest_ha1, compute_digest_response,
};

// HS256 with "test-secret-not-real": {"sub":"facade","exp":4102444800} and {"sub":"facade"}.
const WITH_EXP: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJmYWNhZGUiLCJleHAiOjQxMDI0NDQ4MDB9.tSH1M6DKZ_o9DcbxupVyWJ4r3gYlSbQgvfQXcu3HAfM";
const WITHOUT_EXP: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJmYWNhZGUifQ.7PbyDOkvBW0Ak0Nm6dcyQ78X17B3Ggm0N4j40ZBjBgI";

#[test]
fn facade_rejects_a_jwt_without_exp() {
    let cfg = AuthConfig {
        jwt_hs256_secret: "test-secret-not-real".into(),
        ..Default::default()
    };
    let auth = Authenticator::from_config(true, &cfg).unwrap();
    assert_eq!(auth.verify_jwt(WITH_EXP).unwrap().subject, "facade");
    assert!(matches!(
        auth.verify_jwt(WITHOUT_EXP),
        Err(AuthError::InvalidCredentials(_))
    ));
}

#[test]
fn facade_rejects_a_replayed_digest_header() {
    let ha1 = compute_digest_ha1(DigestAlgorithm::Sha256, "user", "fdsnws", "test-password");
    let cfg = AuthConfig {
        users: vec![UserPassEntry {
            username: "user".into(),
            password_hash: format!("digest_sha256:fdsnws:{ha1}"),
            ..Default::default()
        }],
        ..Default::default()
    };
    let auth = Authenticator::from_config(true, &cfg).unwrap();
    let challenge = auth.digest_challenge(None, false).unwrap();
    let response = compute_digest_response(
        DigestAlgorithm::Sha256,
        &ha1,
        "GET",
        "/q",
        &challenge.nonce,
        Some(DigestQop {
            qop: "auth",
            nc: "00000001",
            cnonce: "c",
        }),
    );
    let header = format!(
        "Digest username=\"user\", realm=\"fdsnws\", nonce=\"{}\", uri=\"/q\", \
         algorithm=SHA-256, qop=auth, nc=00000001, cnonce=\"c\", response=\"{response}\", \
         opaque=\"{}\"",
        challenge.nonce, challenge.opaque
    );
    assert_eq!(
        auth.verify_digest(&header, "GET", "/q").unwrap().subject,
        "user"
    );
    assert!(matches!(
        auth.verify_digest(&header, "GET", "/q"),
        Err(AuthError::StaleNonce(_))
    ));
}

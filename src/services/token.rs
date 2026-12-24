//! 以 JWE（`dir` + `A256GCM`）加密的 JWT。
//!
//! 簽發與驗證都在本服務，因此使用單一對稱金鑰；GCM 會驗證完整性，
//! 沒有金鑰就無法讀取、竄改或偽造 token，不需要另外簽章。
//! Token 內含 `uid`、`sub`、`roles` 與 `permissions`，授權檢查可直接完成而免查資料庫。

use std::time::{Duration, SystemTime};

use josekit::jwe::alg::direct::{DirectJweDecrypter, DirectJweEncrypter};
use josekit::jwe::{Dir, JweHeader};
use josekit::jwt::{self, JwtPayload, JwtPayloadValidator};
use josekit::{JoseError, Value};
use uuid::Uuid;

pub const TTL_SECS: u64 = 60 * 60;
pub const KEY_LEN: usize = 32;

const CONTENT_ENCRYPTION: &str = "A256GCM";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenClaims {
    pub user_id: Uuid,
    pub account: String,
    pub roles: Vec<String>,
    pub permissions: Vec<String>,
}

pub struct TokenCipher {
    encrypter: DirectJweEncrypter,
    decrypter: DirectJweDecrypter,
}

impl TokenCipher {
    pub fn new(key: &[u8; KEY_LEN]) -> Result<Self, JoseError> {
        Ok(Self {
            encrypter: Dir.encrypter_from_bytes(key)?,
            decrypter: Dir.decrypter_from_bytes(key)?,
        })
    }

    pub fn issue(&self, claims: &TokenClaims) -> Result<String, JoseError> {
        self.issue_until(claims, SystemTime::now() + Duration::from_secs(TTL_SECS))
    }

    fn issue_until(&self, claims: &TokenClaims, expires_at: SystemTime) -> Result<String, JoseError> {
        let mut header = JweHeader::new();
        header.set_token_type("JWT");
        header.set_content_encryption(CONTENT_ENCRYPTION);
        let mut payload = JwtPayload::new();
        payload.set_subject(&claims.account);
        payload.set_claim("uid", Some(Value::String(claims.user_id.to_string())))?;
        payload.set_claim("roles", Some(string_array(&claims.roles)))?;
        payload.set_claim("permissions", Some(string_array(&claims.permissions)))?;
        payload.set_expires_at(&expires_at);
        jwt::encode_with_encrypter(&payload, &header, &self.encrypter)
    }

    /// 解密並檢查期限，回傳使用者身份與內嵌的 roles / permissions。
    pub fn verify(&self, token: &str) -> Option<TokenClaims> {
        // 演算法由伺服器決定，不接受 token 標頭指定的其他加密方式。
        let (payload, _) = jwt::decode_with_decrypter_selector(token, |header| {
            Ok((header.content_encryption() == Some(CONTENT_ENCRYPTION))
                .then_some(&self.decrypter as _))
        })
        .ok()?;
        // validator 會略過不存在的 exp，因此另外要求它必須存在。
        payload.expires_at()?;
        JwtPayloadValidator::new().validate(&payload).ok()?;

        let account = payload.subject()?.to_owned();
        let user_id = payload.claim("uid")?.as_str()?.parse::<Uuid>().ok()?;
        let roles = parse_string_array(payload.claim("roles")?)?;
        let permissions = parse_string_array(payload.claim("permissions")?)?;

        Some(TokenClaims {
            user_id,
            account,
            roles,
            permissions,
        })
    }
}

fn string_array(values: &[String]) -> Value {
    Value::Array(values.iter().cloned().map(Value::String).collect())
}

fn parse_string_array(value: &Value) -> Option<Vec<String>> {
    let items = value.as_array()?;
    items
        .iter()
        .map(|item| item.as_str().map(str::to_owned))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cipher(byte: u8) -> TokenCipher {
        TokenCipher::new(&[byte; KEY_LEN]).unwrap()
    }

    fn sample_claims() -> TokenClaims {
        TokenClaims {
            user_id: Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap(),
            account: "alice".to_owned(),
            roles: vec!["admin".to_owned()],
            permissions: vec!["roles:read".to_owned(), "roles:write".to_owned()],
        }
    }

    #[test]
    fn round_trip_is_encrypted_compact_jwe() {
        let claims = sample_claims();
        let token = cipher(1).issue(&claims).unwrap();
        assert_eq!(token.split('.').count(), 5);
        let header = jwt::decode_header(&token).unwrap();
        assert_eq!(header.claim("alg").unwrap(), "dir");
        assert_eq!(header.claim("enc").unwrap(), "A256GCM");
        assert!(header.claim("sub").is_none());
        assert_eq!(cipher(1).verify(&token), Some(claims.clone()));
        // 每次使用不同的隨機 IV。
        assert_ne!(
            token.split('.').nth(2),
            cipher(1).issue(&claims).unwrap().split('.').nth(2)
        );
    }

    #[test]
    fn other_key_is_rejected() {
        let token = cipher(1).issue(&sample_claims()).unwrap();
        assert_eq!(cipher(2).verify(&token), None);
    }

    #[test]
    fn tampering_is_rejected() {
        let token = cipher(1).issue(&sample_claims()).unwrap();
        let parts: Vec<&str> = token.split('.').collect();
        // 標頭、IV、密文、tag 任一部分被改動都必須失敗。
        for i in [0, 2, 3, 4] {
            let first = if parts[i].starts_with('A') { "B" } else { "A" };
            let changed = format!("{first}{}", &parts[i][1..]);
            let mut forged = parts.clone();
            forged[i] = &changed;
            assert_eq!(cipher(1).verify(&forged.join(".")), None, "part {i}");
        }
    }

    #[test]
    fn expired_or_missing_claims_are_rejected() {
        let cipher = cipher(1);
        let past = SystemTime::now() - Duration::from_secs(1);
        let expired = cipher.issue_until(&sample_claims(), past).unwrap();
        assert_eq!(cipher.verify(&expired), None);

        // 缺少 exp 或 RBAC claims（例如舊版僅含 sub 的 token）必須拒絕。
        let mut header = JweHeader::new();
        header.set_content_encryption(CONTENT_ENCRYPTION);
        let mut payload = JwtPayload::new();
        payload.set_subject("alice");
        let no_exp = jwt::encode_with_encrypter(&payload, &header, &cipher.encrypter).unwrap();
        assert_eq!(cipher.verify(&no_exp), None);

        payload.set_expires_at(&(SystemTime::now() + Duration::from_secs(60)));
        let missing_rbac = jwt::encode_with_encrypter(&payload, &header, &cipher.encrypter).unwrap();
        assert_eq!(cipher.verify(&missing_rbac), None);
    }

    #[test]
    fn signed_jwt_is_rejected() {
        // 舊版 HS256 JWT 的三段格式。
        assert_eq!(cipher(1).verify("eyJhbGciOiJIUzI1NiJ9.e30.AAAA"), None);
    }
}

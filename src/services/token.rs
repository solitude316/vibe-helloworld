//! 以 JWE（`dir` + `A256GCM`）加密的 JWT。
//!
//! 簽發與驗證都在本服務，因此使用單一對稱金鑰；GCM 會驗證完整性，
//! 沒有金鑰就無法讀取、竄改或偽造 token，不需要另外簽章。

use std::time::{Duration, SystemTime};

use josekit::jwe::alg::direct::{DirectJweDecrypter, DirectJweEncrypter};
use josekit::jwe::{Dir, JweHeader};
use josekit::jwt::{self, JwtPayload, JwtPayloadValidator};
use josekit::JoseError;

pub const TTL_SECS: u64 = 60 * 60;
pub const KEY_LEN: usize = 32;

const CONTENT_ENCRYPTION: &str = "A256GCM";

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

    pub fn issue(&self, account: &str) -> Result<String, JoseError> {
        self.issue_until(account, SystemTime::now() + Duration::from_secs(TTL_SECS))
    }

    fn issue_until(&self, account: &str, expires_at: SystemTime) -> Result<String, JoseError> {
        let mut header = JweHeader::new();
        header.set_token_type("JWT");
        header.set_content_encryption(CONTENT_ENCRYPTION);
        let mut payload = JwtPayload::new();
        payload.set_subject(account);
        payload.set_expires_at(&expires_at);
        jwt::encode_with_encrypter(&payload, &header, &self.encrypter)
    }

    /// 解密並檢查期限，回傳帳號。
    pub fn verify(&self, token: &str) -> Option<String> {
        // 演算法由伺服器決定，不接受 token 標頭指定的其他加密方式。
        let (payload, _) = jwt::decode_with_decrypter_selector(token, |header| {
            Ok((header.content_encryption() == Some(CONTENT_ENCRYPTION))
                .then_some(&self.decrypter as _))
        })
        .ok()?;
        // validator 會略過不存在的 exp，因此另外要求它必須存在。
        payload.expires_at()?;
        JwtPayloadValidator::new().validate(&payload).ok()?;
        payload.subject().map(str::to_owned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cipher(byte: u8) -> TokenCipher {
        TokenCipher::new(&[byte; KEY_LEN]).unwrap()
    }

    #[test]
    fn round_trip_is_encrypted_compact_jwe() {
        let token = cipher(1).issue("alice").unwrap();
        assert_eq!(token.split('.').count(), 5);
        let header = jwt::decode_header(&token).unwrap();
        assert_eq!(header.claim("alg").unwrap(), "dir");
        assert_eq!(header.claim("enc").unwrap(), "A256GCM");
        assert!(header.claim("sub").is_none());
        assert_eq!(cipher(1).verify(&token).as_deref(), Some("alice"));
        // 每次使用不同的隨機 IV。
        assert_ne!(
            token.split('.').nth(2),
            cipher(1).issue("alice").unwrap().split('.').nth(2)
        );
    }

    #[test]
    fn other_key_is_rejected() {
        let token = cipher(1).issue("alice").unwrap();
        assert_eq!(cipher(2).verify(&token), None);
    }

    #[test]
    fn tampering_is_rejected() {
        let token = cipher(1).issue("alice").unwrap();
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
    fn expired_or_missing_exp_is_rejected() {
        let cipher = cipher(1);
        let past = SystemTime::now() - Duration::from_secs(1);
        let expired = cipher.issue_until("alice", past).unwrap();
        assert_eq!(cipher.verify(&expired), None);

        let mut header = JweHeader::new();
        header.set_content_encryption(CONTENT_ENCRYPTION);
        let mut payload = JwtPayload::new();
        payload.set_subject("alice");
        let no_exp = jwt::encode_with_encrypter(&payload, &header, &cipher.encrypter).unwrap();
        assert_eq!(cipher.verify(&no_exp), None);
    }

    #[test]
    fn signed_jwt_is_rejected() {
        // 舊版 HS256 JWT 的三段格式。
        assert_eq!(cipher(1).verify("eyJhbGciOiJIUzI1NiJ9.e30.AAAA"), None);
    }
}

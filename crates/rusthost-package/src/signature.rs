//! Publisher keys and minisign signatures. Only prehashed Ed25519 is accepted.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};

#[cfg(feature = "container")]
use crate::problem::Problems;

/// Base64 length of an Ed25519 minisign key, and the start that names the
/// algorithm.
const KEY_LENGTH: usize = 56;
const KEY_PREFIX: &str = "RW";

/// A complete minisign public key. The short key ID is never used to decide
/// whether two keys are the same.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PublisherKey(String);

impl PublisherKey {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Check a signature over `content`.
    ///
    /// # Errors
    /// Fails for any signature that this key did not make over these bytes.
    #[cfg(feature = "container")]
    pub fn verify(&self, content: &[u8], signature: &str, file: &str) -> Result<(), Problems> {
        let invalid = |error: minisign_verify::Error| {
            Problems::one(
                "signature-invalid",
                file,
                format!("the signature is not valid: {error}"),
            )
        };
        let key = minisign_verify::PublicKey::from_base64(&self.0).map_err(invalid)?;
        let signature = minisign_verify::Signature::decode(signature).map_err(invalid)?;
        key.verify(content, &signature, false).map_err(invalid)
    }

    /// The short ID that minisign prints.
    #[must_use]
    pub fn short_id(&self) -> Option<String> {
        short_id(&self.0)
    }
}

/// The short ID of the key that a signature claims to be from: a hint for
/// finding the key, not proof of anything.
#[must_use]
pub fn claimed_key_id(signature: &str) -> Option<String> {
    signature.lines().nth(1).and_then(short_id)
}

/// Two algorithm bytes, then the ID in little-endian order.
fn short_id(base64: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(12);
    for group in base64.as_bytes().chunks(4).take(4) {
        let mut bits = 0_u32;
        for character in group {
            bits = (bits << 6) | sextet(*character)?;
        }
        let [_, first, second, third] = bits.to_be_bytes();
        bytes.extend([first, second, third]);
    }
    let id: [u8; 8] = bytes.get(2..10)?.try_into().ok()?;
    Some(format!("{:016X}", u64::from_le_bytes(id)))
}

fn sextet(character: u8) -> Option<u32> {
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        .iter()
        .position(|known| *known == character)
        .and_then(|index| u32::try_from(index).ok())
}

impl FromStr for PublisherKey {
    type Err = String;

    /// Accepts the key itself or the content of a `.pub` file.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let key = text
            .lines()
            .map(str::trim)
            .rfind(|line| !line.is_empty())
            .unwrap_or_default();
        Self::try_from(key.to_owned())
    }
}

impl TryFrom<String> for PublisherKey {
    type Error = String;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        // Exactly 42 bytes in canonical base64: Ed, key ID and public key.
        // The manifest-only build also validates the algorithm and alphabet.
        let invalid = || {
            "this is not a minisign Ed25519 public key; it has 56 characters and starts with RW"
                .to_owned()
        };
        if text.len() != KEY_LENGTH
            || !text.starts_with(KEY_PREFIX)
            || !matches!(text.as_bytes().get(2), Some(b'Q'..=b'T'))
            || !text.bytes().all(|byte| sextet(byte).is_some())
        {
            return Err(invalid());
        }
        #[cfg(feature = "container")]
        minisign_verify::PublicKey::from_base64(&text).map_err(|_error| invalid())?;
        Ok(Self(text))
    }
}

impl From<PublisherKey> for String {
    fn from(key: PublisherKey) -> Self {
        key.0
    }
}

impl fmt::Display for PublisherKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

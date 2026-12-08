//! Hybrid recipient encryption for cross-device vault key transfer.
//! HPKE binds caller-supplied associated data and a LocalPass suite identifier.

use crate::{AccountKey, Error, Result, SymmetricKey};
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use zeroize::Zeroizing;

type Hybrid = hpke::kem::XWingRejectNonContrib;
type Cipher = hpke::aead::ChaCha20Poly1305;
type Kdf = hpke::kdf::HkdfSha256;
const INFO: &[u8] = b"localpass/device-share/v3/XWing-ChaCha20Poly1305";
/// Serialized X-Wing encapsulation key size.
pub const PUBLIC_BYTES: usize = 1216;

/// Device-specific recipient secret. Derived independently of all classical device keys.
pub struct DeviceRecipient(<Hybrid as Kem>::PrivateKey);

impl DeviceRecipient {
    /// Recover the same recipient after an offline unlock or account restore.
    ///
    /// # Errors
    /// Returns an error if subkey derivation fails.
    pub fn derive(account: &AccountKey, device_id: &[u8; 16]) -> Result<Self> {
        use std::fmt::Write;
        let mut label = String::from("localpass/v1/device-xwing/");
        for byte in device_id {
            write!(label, "{byte:02x}").expect("writing to a String succeeds");
        }
        let seed = account.derive_subkey(&label)?;
        let key = <Hybrid as Kem>::PrivateKey::from_bytes(seed.as_bytes())
            .map_err(|_| Error::DecryptionFailed)?;
        Ok(Self(key))
    }

    /// Export the public half for authenticated enrollment.
    #[must_use]
    pub fn public(&self) -> [u8; PUBLIC_BYTES] {
        Hybrid::sk_to_pk(&self.0).to_bytes().into()
    }

    /// Open a hybrid envelope with its application context.
    ///
    /// # Errors
    /// Returns an opaque error on malformed data or authentication failure.
    pub fn open(&self, blob: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        type Enc = <Hybrid as Kem>::EncappedKey;
        let (enc, ciphertext) = blob
            .split_at_checked(Enc::size())
            .ok_or(Error::DecryptionFailed)?;
        let enc = Enc::from_bytes(enc).map_err(|_| Error::DecryptionFailed)?;
        hpke::single_shot_open::<Cipher, Kdf, Hybrid>(
            &OpModeR::Base,
            &self.0,
            &enc,
            INFO,
            ciphertext,
            aad,
        )
        .map_err(|_| Error::DecryptionFailed)
    }

    /// Import an authenticated 32-byte vault key.
    ///
    /// # Errors
    /// Returns an opaque error on authentication failure or incorrect key size.
    pub fn open_key(&self, blob: &[u8], aad: &[u8]) -> Result<SymmetricKey> {
        let bytes = Zeroizing::new(self.open(blob, aad)?);
        let key = bytes
            .as_slice()
            .try_into()
            .map_err(|_| Error::DecryptionFailed)?;
        Ok(SymmetricKey::from_bytes(key))
    }
}

/// Seal to an authenticated hybrid recipient.
///
/// # Errors
/// Returns an error for malformed or unusable public keys.
pub fn seal(recipient: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let key = <Hybrid as Kem>::PublicKey::from_bytes(recipient)
        .map_err(|_| Error::InvalidPublicKey("invalid hybrid recipient"))?;
    let (enc, ciphertext) =
        hpke::single_shot_seal::<Cipher, Kdf, Hybrid>(&OpModeS::Base, &key, INFO, plaintext, aad)
            .map_err(|_| Error::InvalidPublicKey("hybrid encapsulation failed"))?;
    let mut blob = enc.to_bytes().to_vec();
    blob.extend_from_slice(&ciphertext);
    Ok(blob)
}

/// Seal a vault key without exporting its bytes to the caller.
///
/// # Errors
/// Returns an error for an invalid recipient.
pub fn seal_key(recipient: &[u8], key: &SymmetricKey, aad: &[u8]) -> Result<Vec<u8>> {
    seal(recipient, key.as_bytes(), aad)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_independent_go_hpke_vault_key_segment() {
        // Produced with Go 1.27.4 crypto/hpke, MLKEM768X25519, HKDFSHA256
        // and ChaCha20Poly1305. All fixture inputs are public test values.
        let account = AccountKey::from_inner(SymmetricKey::from_bytes([0x42; 32]));
        let recipient = DeviceRecipient::derive(&account, &[0; 16]).unwrap();
        let aad = b"localpass/v1/share/vault-key|00000000000000000000000000000001|00000000000000000000000000000000";
        let blob = include_bytes!("../tests/vectors/lps3-go-hpke.bin");
        assert_eq!(
            recipient.open_key(blob, aad).unwrap().as_bytes(),
            &[0x17; 32]
        );
        assert!(recipient.open_key(blob, b"different context").is_err());
        let other = DeviceRecipient::derive(&account, &[1; 16]).unwrap();
        assert!(other.open_key(blob, aad).is_err());
    }
}

//! Adapt the handshake framework's byte buffers to RustCrypto ML-KEM.
//! Secret keys are stored as 64-byte seeds. Network public keys pass through
//! RustCrypto's checked decoder before encapsulation.

use clatter::{
    KeyPair,
    bytearray::{ByteArray, HeapArray, SensitiveByteArray},
    error::{KemError, KemResult},
    traits::{CryptoComponent, Kem, Rng},
};
use ml_kem::{
    DecapsulationKey768, EncapsulationKey768,
    kem::{Decapsulate, KeyExport, TryKeyInit},
};
use zeroize::Zeroizing;

#[derive(Clone)]
pub(super) struct MlKem768;

impl CryptoComponent for MlKem768 {
    fn name() -> &'static str {
        "MLKEM768"
    }
}

impl Kem for MlKem768 {
    type SecretKey = SensitiveByteArray<[u8; 64]>;
    type PubKey = HeapArray<1184>;
    type Ct = HeapArray<1088>;
    type Ss = SensitiveByteArray<[u8; 32]>;

    fn genkey_rng<R: Rng>(rng: &mut R) -> KemResult<KeyPair<Self::PubKey, Self::SecretKey>> {
        let mut seed = Zeroizing::new(ml_kem::Seed::default());
        rng.try_fill_bytes(&mut seed[..])
            .map_err(|_| KemError::KeyGeneration)?;
        let dk = DecapsulationKey768::from_seed(*seed);
        Ok(KeyPair::new(
            Self::PubKey::from_slice(&dk.encapsulation_key().to_bytes()),
            Self::SecretKey::from_slice(&seed),
        ))
    }

    fn encapsulate<R: Rng>(pk: &[u8], rng: &mut R) -> KemResult<(Self::Ct, Self::Ss)> {
        let ek = EncapsulationKey768::new_from_slice(pk).map_err(|_| KemError::Input)?;
        let mut coins = Zeroizing::new(ml_kem::B32::default());
        rng.try_fill_bytes(&mut coins[..])
            .map_err(|_| KemError::Encapsulation)?;
        let (ct, shared) = ek.encapsulate_deterministic(&coins);
        let secret = Zeroizing::new(shared);
        Ok((Self::Ct::from_slice(&ct), Self::Ss::from_slice(&secret[..])))
    }

    fn decapsulate(ct: &[u8], sk: &[u8]) -> KemResult<Self::Ss> {
        let seed = <&ml_kem::Seed>::try_from(sk).map_err(|_| KemError::Input)?;
        let dk = DecapsulationKey768::from_seed(*seed);
        let ciphertext = ct.try_into().map_err(|_| KemError::Input)?;
        let secret = Zeroizing::new(dk.decapsulate(ciphertext));
        Ok(Self::Ss::from_slice(&secret[..]))
    }
}

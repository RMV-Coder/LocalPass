//! The hybrid suite requires a contributory classical exchange.

use clatter::{
    KeyPair,
    bytearray::ByteArray,
    crypto::dh::X25519 as Upstream,
    error::{DhError, DhResult},
    traits::{CryptoComponent, Dh, Rng},
};
use subtle::ConstantTimeEq;

#[derive(Clone)]
pub(super) struct X25519;

impl CryptoComponent for X25519 {
    fn name() -> &'static str {
        Upstream::name()
    }
}

impl Dh for X25519 {
    type PrivateKey = <Upstream as Dh>::PrivateKey;
    type PubKey = <Upstream as Dh>::PubKey;
    type Output = <Upstream as Dh>::Output;

    fn genkey_rng<R: Rng>(rng: &mut R) -> DhResult<KeyPair<Self::PubKey, Self::PrivateKey>> {
        Upstream::genkey_rng(rng)
    }

    fn pubkey(key: &Self::PrivateKey) -> Self::PubKey {
        Upstream::pubkey(key)
    }

    fn dh(key: &Self::PrivateKey, peer: &Self::PubKey) -> DhResult<Self::Output> {
        let shared = Upstream::dh(key, peer)?;
        if bool::from(shared.as_slice().ct_eq(&[0u8; 32])) {
            return Err(DhError::KeyGeneration);
        }
        Ok(shared)
    }
}

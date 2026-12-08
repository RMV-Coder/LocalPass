# Hybrid device transfers

This draft implements issue #71 on top of the RSA repair. It changes device enrollment, vault-key distribution and nearby synchronization. A locally stored vault opens using the existing account credentials. A new transfer requires upgraded peers and a fresh out-of-band fingerprint comparison.

## Identity and recovery

LPDEV2 uses unpadded base64url over device ID (16 bytes), Ed25519 public key (32), legacy X25519 public key (32), X-Wing recipient public key (1216) and big-endian IEEE CRC32 (4). The fingerprint takes the first eight bytes of BLAKE3 over the v2 domain label and all four identity fields, in order. The CRC detects transcription mistakes. The out-of-band comparison authenticates the identity.

Unlock derives the 32-byte recipient seed from the existing random AccountKey using the HKDF label localpass/v1/device-xwing/ followed by the lowercase hex device ID. Account recovery reproduces the same recipient when it restores the same AccountKey and device ID. The legacy X25519 private key contributes no entropy to that seed. New peer pins are written transactionally. Legacy records retain their historical signing identity and require re-pairing for transfers.

## Vault shares

LPS3 retains signed sender, recipient and vault binding. Each encrypted segment contains the serialized X-Wing encapsulation followed by HPKE ciphertext. The suite uses XWingRejectNonContrib, HKDF-SHA-256 and ChaCha20-Poly1305 with fixed info and separate application AAD for the vault key and vault name. The sender signs the complete share using the new signature context. A recipient authenticates the share before decapsulation. An outstanding classical share must be reissued by an upgraded sender. Existing backups, captured classical transfers and already distributed keys need separate exposure and rotation decisions.

## Nearby sync

The only accepted handshake uses Clatter's four-message hybridXX pattern, X25519, ephemeral and static ML-KEM-768, ChaChaPoly and SHA-256. Each connection generates fresh handshake keys. The prologue is localpass/v2/lan-sync/hybridXX-768. The existing Ed25519 device proof signs the role, the current handshake hash and a domain-separated SHA-256 digest of both connection-specific static public keys. The fourth message completes key confirmation before application data. A peer without a v2 pin is refused. New handshakes accept frames of up to 8192 bytes under the existing deadline. The record limit remains 65535 bytes including the tag.

## Independent review

Review the identity fingerprint strength and out-of-band workflow, HPKE wire profile, signing contexts, handshake ordering and identity disclosure, source of randomness, recipient derivation, old-profile recovery and denial of downgrade. Review Clatter's hybridXX implementation and the RustCrypto ML-KEM adapter. The Clatter project reports no formal audit. Go 1.27.4 crypto/hpke decrypted a LocalPass-produced vault-key segment, and the Rust test suite opens a fixed Go-produced segment with the application AAD. Independent validation of the outer share signature and of the four-message nearby profile remains part of review. Physically scan a full-size v2 QR code on supported devices before release. Device and SSH signatures remain classical.

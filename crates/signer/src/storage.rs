//! Password-encrypted storage for signer identities and wallet shares.
//!
//! The file starts with the `MPCW1` format marker, a 16-byte salt, and a 24-byte nonce.
//! The rest of the file contains the encrypted JSON and its authentication tag.
//! The caller supplies the record purpose as authenticated associated data on save and load.

use anyhow::{Context, Result, anyhow, ensure};
use argon2::Argon2;
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use rand::{RngCore, rngs::OsRng};
use serde::{Serialize, de::DeserializeOwned};
use std::{fs, io::Write, path::Path};
use zeroize::Zeroizing;

/// Format marker at the start of each encrypted record.
const MAGIC: &[u8] = b"MPCW1";

/// Length in bytes of the random Argon2 salt.
const SALT_SIZE: usize = 16;

/// Length in bytes of the XChaCha20-Poly1305 nonce.
const NONCE_SIZE: usize = 24;

/// Encrypts a local record and publishes it at the target path without replacing an existing file.
///
/// Use a distinct `purpose` for each record type so a wallet share file cannot be opened as an
/// identity file, or vice versa.
pub(super) fn save<T: Serialize>(
    path: &Path,
    password: &[u8],
    purpose: &[u8],
    value: &T,
) -> Result<()> {
    // The salt makes key derivation specific to this file. The nonce is used for encryption.
    let mut salt = [0; SALT_SIZE];
    let mut nonce = [0; NONCE_SIZE];
    OsRng.try_fill_bytes(&mut salt)?;
    OsRng.try_fill_bytes(&mut nonce)?;
    let plaintext = Zeroizing::new(serde_json::to_vec(value)?);
    let ciphertext = derive_cipher(password, &salt)?
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: purpose,
            },
        )
        .map_err(|_| anyhow!("local encryption failed"))?;
    // Stage the encrypted bytes beside the destination so the finished file can be installed in place.
    let parent = path.parent().context("storage path must have a parent")?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(MAGIC)?;
    file.write_all(&salt)?;
    file.write_all(&nonce)?;
    file.write_all(&ciphertext)?;
    // Flush the encrypted file to disk before making it available at the destination path.
    file.as_file().sync_all()?;
    file.persist_noclobber(path)
        .with_context(|| format!("saving {}", path.display()))?;
    Ok(())
}

/// Unlocks a local record and authenticates its purpose before deserializing the plaintext.
///
/// The password and purpose must match the values supplied when the record was saved.
pub(super) fn load<T: DeserializeOwned>(path: &Path, password: &[u8], purpose: &[u8]) -> Result<T> {
    let contents = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let header_size = MAGIC.len() + SALT_SIZE + NONCE_SIZE;
    ensure!(
        contents.starts_with(MAGIC) && contents.len() >= header_size,
        "invalid encrypted file"
    );
    // The salt and nonce are public header fields. The encrypted payload follows them.
    let salt = &contents[MAGIC.len()..MAGIC.len() + SALT_SIZE];
    let nonce = &contents[MAGIC.len() + SALT_SIZE..header_size];
    // Clear the decrypted JSON buffer on drop, including when deserialization fails.
    let plaintext = Zeroizing::new(
        derive_cipher(password, salt)?
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: &contents[header_size..],
                    aad: purpose,
                },
            )
            .map_err(|_| anyhow!("could not unlock {}", path.display()))?,
    );
    Ok(serde_json::from_slice(&plaintext)?)
}

/// Derives a 32-byte encryption key with Argon2 and clears the temporary key buffer on drop.
fn derive_cipher(password: &[u8], salt: &[u8]) -> Result<XChaCha20Poly1305> {
    ensure!(!password.is_empty(), "passphrase must not be empty");
    let mut derived_key = Zeroizing::new([0; 32]);
    Argon2::default()
        .hash_password_into(password, salt, derived_key.as_mut())
        .map_err(|error| anyhow!("local key derivation failed: {error}"))?;
    Ok(XChaCha20Poly1305::new((&*derived_key).into()))
}

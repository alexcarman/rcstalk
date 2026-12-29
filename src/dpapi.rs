//! Chiffrement des secrets locaux (session, cookies…) : seul ce PC, ce compte, peut
//! déchiffrer. Sur Windows, DPAPI (liée au compte Windows) ; sur Linux, AES-256-GCM avec
//! une clé aléatoire posée dans le dossier de configuration de RCSTalk (0600, ce
//! utilisateur seulement).

#[cfg(windows)]
mod dpapi_windows {
    use std::ptr;

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };

    fn take(blob: CRYPT_INTEGER_BLOB) -> Vec<u8> {
        // SAFETY : blob rempli par Windows, libéré par LocalFree après copie.
        if blob.pbData.is_null() {
            return Vec::new();
        }
        unsafe {
            let v = if blob.cbData == 0 {
                Vec::new()
            } else {
                std::slice::from_raw_parts(blob.pbData, blob.cbData as usize).to_vec()
            };
            LocalFree(blob.pbData.cast());
            v
        }
    }

    pub fn protect(data: &[u8]) -> Option<Vec<u8>> {
        let input = CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr().cast_mut(),
        };
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        // SAFETY : pointeurs valides le temps de l'appel.
        let ok = unsafe {
            CryptProtectData(
                &input,
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        (ok != 0).then(|| take(out))
    }

    pub fn unprotect(data: &[u8]) -> Option<Vec<u8>> {
        let input = CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr().cast_mut(),
        };
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        // SAFETY : pointeurs valides le temps de l'appel.
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        (ok != 0).then(|| take(out))
    }
}

#[cfg(not(windows))]
mod dpapi_linux {
    use std::io::Write;
    use std::sync::OnceLock;

    use aes_gcm::aead::{Aead, KeyInit};
    use aes_gcm::{Aes256Gcm, Nonce};
    use rand::RngCore;

    /// Clé aléatoire (32 octets), posée à côté des réglages, lisible que par ce utilisateur.
    fn key() -> Option<[u8; 32]> {
        static KEY: OnceLock<Option<[u8; 32]>> = OnceLock::new();
        *KEY.get_or_init(|| {
            let path = dirs::config_dir().map(|d| d.join("RCSTalk").join("key"))?;
            let _ = std::fs::create_dir_all(path.parent()?);
            use std::os::unix::fs::OpenOptionsExt;
            // Première instance : clé aléatoire, créée fermée (0600).
            if let Ok(mut file) = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path) {
                let mut key = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut key);
                return file.write_all(&key).is_ok().then(|| key);
            }
            let key = std::fs::read(&path).ok()?;
            (key.len() == 32).then(|| key.try_into().unwrap())
        })
    }

    /// nonce (12 octets) ‖ texte chiffré + étiquette d'authentification.
    pub fn protect(data: &[u8]) -> Option<Vec<u8>> {
        let key = key()?;
        let cipher = Aes256Gcm::new(&key.into());
        let mut nonce = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce);
        let sealed = cipher.encrypt(Nonce::from_slice(&nonce), data).ok()?;
        Some([nonce.to_vec(), sealed].concat())
    }

    /// Trop court, pas de clé, ou étiquette invalides : rien.
    pub fn unprotect(data: &[u8]) -> Option<Vec<u8>> {
        if data.len() <= 12 {
            return None;
        }
        let key = key()?;
        let cipher = Aes256Gcm::new(&key.into());
        cipher.decrypt(Nonce::from_slice(&data[..12]), &data[12..]).ok()
    }
}

#[cfg(windows)]
pub use dpapi_windows::{protect, unprotect};
#[cfg(not(windows))]
pub use dpapi_linux::{protect, unprotect};

#[cfg(test)]
mod tests {
    #[test]
    fn aller_retour() {
        let clair = b"{\"essai\":\"session\"}";
        let chiffre = super::protect(clair).expect("chiffrement");
        assert_ne!(chiffre.as_slice(), clair.as_slice());
        assert_eq!(super::unprotect(&chiffre).expect("déchiffrement"), clair);
        assert!(super::unprotect(b"pas chiffre").is_none());
    }
}
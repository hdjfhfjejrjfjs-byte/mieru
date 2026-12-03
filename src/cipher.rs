use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use parking_lot::{Mutex, RwLock};
use pbkdf2::pbkdf2_hmac;
use rand::Rng;
use sha2::{Digest, Sha256};

use crate::error::MieruError;
use crate::pattern::{NoncePattern, NonceType};
use crate::rng::{to_common64_set, to_printable_char};

pub const KEY_ITER: u32 = 64;
pub const KEY_REFRESH_INTERVAL_SECS: i64 = 120;
pub const DEFAULT_KEY_LEN: usize = 32;
pub const DEFAULT_NONCE_SIZE: usize = 24;
pub const DEFAULT_OVERHEAD: usize = 16;
pub const NONCE_PREFIX_LEN_FOR_USER_HINT: usize = 16;
pub const NONCE_SUFFIX_LEN_FOR_USER_HINT: usize = 4;
pub const MAX_USER_NAME_LEN: usize = 64;

pub fn current_unix_nanos() -> i128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i128)
        .unwrap_or(0)
}

pub fn current_unix_secs() -> i64 {
    (current_unix_nanos() / 1_000_000_000) as i64
}

/// Computes `SHA256(password || [0x00] || username)` without mutating caller buffers.
pub fn hash_password(password: &[u8], username: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(password);
    hasher.update([0x00]);
    hasher.update(username.as_bytes());
    hasher.finalize().into()
}

/// Rounds `unix_ns` to the nearest 120-second boundary (halfway +60s rounds up),
/// returning `[rounded - 120, rounded, rounded + 120]`.
pub fn epoch_buckets_from_unix_nanos(unix_ns: i128) -> [i64; 3] {
    let interval_ns: i128 = (KEY_REFRESH_INTERVAL_SECS as i128) * 1_000_000_000;
    let rem = unix_ns.rem_euclid(interval_ns);
    let rounded_ns = if rem * 2 >= interval_ns {
        unix_ns - rem + interval_ns
    } else {
        unix_ns - rem
    };
    let rounded_sec = (rounded_ns / 1_000_000_000) as i64;
    [
        rounded_sec - KEY_REFRESH_INTERVAL_SECS,
        rounded_sec,
        rounded_sec + KEY_REFRESH_INTERVAL_SECS,
    ]
}

pub fn salt_for_epoch_sec(epoch_sec: i64) -> [u8; 32] {
    Sha256::digest((epoch_sec as u64).to_be_bytes()).into()
}

pub fn derive_key_for_epoch(hashed_password: &[u8; 32], epoch_sec: i64) -> [u8; 32] {
    let salt = salt_for_epoch_sec(epoch_sec);
    let mut key = [0u8; DEFAULT_KEY_LEN];
    pbkdf2_hmac::<Sha256>(hashed_password, &salt, KEY_ITER, &mut key);
    key
}

pub fn derive_three_keys(hashed_password: &[u8; 32], unix_ns: i128) -> [[u8; 32]; 3] {
    let buckets = epoch_buckets_from_unix_nanos(unix_ns);
    [
        derive_key_for_epoch(hashed_password, buckets[0]),
        derive_key_for_epoch(hashed_password, buckets[1]),
        derive_key_for_epoch(hashed_password, buckets[2]),
    ]
}

pub fn compute_user_hint(username: &str, nonce_prefix_16: &[u8]) -> [u8; 4] {
    let mut hasher = Sha256::new();
    hasher.update(username.as_bytes());
    hasher.update(&nonce_prefix_16[..NONCE_PREFIX_LEN_FOR_USER_HINT]);
    let digest = hasher.finalize();
    [digest[0], digest[1], digest[2], digest[3]]
}

pub fn check_user_from_hint(username: &str, nonce: &[u8]) -> bool {
    if username.is_empty()
        || username.len() > MAX_USER_NAME_LEN
        || nonce.len() < NONCE_PREFIX_LEN_FOR_USER_HINT + NONCE_SUFFIX_LEN_FOR_USER_HINT
    {
        return false;
    }
    let want = compute_user_hint(username, &nonce[..NONCE_PREFIX_LEN_FOR_USER_HINT]);
    nonce[nonce.len() - NONCE_SUFFIX_LEN_FOR_USER_HINT..] == want
}

pub fn increase_nonce_be(nonce: &mut [u8; DEFAULT_NONCE_SIZE]) {
    for i in (0..DEFAULT_NONCE_SIZE).rev() {
        nonce[i] = nonce[i].wrapping_add(1);
        if nonce[i] != 0 {
            break;
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct BlockContext {
    pub user_name: String,
}

struct CipherMutableState {
    enable_implicit_nonce: bool,
    implicit_nonce: Option<[u8; DEFAULT_NONCE_SIZE]>,
    ctx: BlockContext,
    nonce_pattern: Option<NoncePattern>,
    nonce_pattern_applied: bool,
}

/// XChaCha20-Poly1305 cipher supporting both stateless per-datagram UDP nonces
/// and stateful 192-bit BE implicit TCP stream nonces (`pkg/cipher.BlockCipher`).
pub struct BlockCipher {
    aead: XChaCha20Poly1305,
    key: [u8; DEFAULT_KEY_LEN],
    state: Mutex<CipherMutableState>,
}

impl BlockCipher {
    pub fn new(key: [u8; DEFAULT_KEY_LEN], stateless: bool) -> Arc<Self> {
        let aead = XChaCha20Poly1305::new(Key::from_slice(&key));
        Arc::new(Self {
            aead,
            key,
            state: Mutex::new(CipherMutableState {
                enable_implicit_nonce: !stateless,
                implicit_nonce: None,
                ctx: BlockContext::default(),
                nonce_pattern: None,
                nonce_pattern_applied: false,
            }),
        })
    }

    pub fn from_password(
        username: &str,
        password: &[u8],
        stateless: bool,
        nonce_pattern: Option<NoncePattern>,
    ) -> Result<Arc<Self>, MieruError> {
        if username.len() > MAX_USER_NAME_LEN {
            return Err(MieruError::Config(format!(
                "username length {} exceeds {MAX_USER_NAME_LEN}",
                username.len()
            )));
        }
        let hashed = hash_password(password, username);
        Self::from_hashed_password(username, &hashed, stateless, nonce_pattern)
    }

    pub fn from_hashed_password(
        username: &str,
        hashed_password: &[u8; 32],
        stateless: bool,
        nonce_pattern: Option<NoncePattern>,
    ) -> Result<Arc<Self>, MieruError> {
        let buckets = epoch_buckets_from_unix_nanos(current_unix_nanos());
        let key = derive_key_for_epoch(hashed_password, buckets[1]);
        let cipher = Self::new(key, stateless);
        {
            let mut g = cipher.state.lock();
            g.ctx.user_name = username.to_string();
            g.nonce_pattern = nonce_pattern;
        }
        Ok(cipher)
    }

    pub fn nonce_size(&self) -> usize {
        DEFAULT_NONCE_SIZE
    }

    pub fn overhead(&self) -> usize {
        DEFAULT_OVERHEAD
    }

    pub fn is_stateless(&self) -> bool {
        !self.state.lock().enable_implicit_nonce
    }

    pub fn user_name(&self) -> String {
        self.state.lock().ctx.user_name.clone()
    }

    pub fn set_user_name(&self, user_name: String) {
        self.state.lock().ctx.user_name = user_name;
    }

    /// Sets the `NoncePattern` associated with the cipher block.
    /// The caller needs to make sure the `NoncePattern` is valid.
    pub fn set_nonce_pattern(&self, pattern: Option<NoncePattern>) {
        self.state.lock().nonce_pattern = pattern;
    }

    pub fn set_implicit_nonce_mode(&self, enable: bool) {
        let mut g = self.state.lock();
        g.enable_implicit_nonce = enable;
        if !enable {
            g.implicit_nonce = None;
        }
    }

    pub fn clone_cipher(&self) -> Arc<Self> {
        let g = self.state.lock();
        let aead = XChaCha20Poly1305::new(Key::from_slice(&self.key));
        Arc::new(Self {
            aead,
            key: self.key,
            state: Mutex::new(CipherMutableState {
                enable_implicit_nonce: g.enable_implicit_nonce,
                implicit_nonce: g.implicit_nonce,
                ctx: g.ctx.clone(),
                nonce_pattern: g.nonce_pattern.clone(),
                nonce_pattern_applied: false,
            }),
        })
    }

    /// Clones key/context/pattern for TCP server send direction with cleared `implicit_nonce`.
    pub fn clone_for_fresh_implicit_send(&self) -> Arc<Self> {
        let g = self.state.lock();
        let aead = XChaCha20Poly1305::new(Key::from_slice(&self.key));
        Arc::new(Self {
            aead,
            key: self.key,
            state: Mutex::new(CipherMutableState {
                enable_implicit_nonce: true,
                implicit_nonce: None,
                ctx: g.ctx.clone(),
                nonce_pattern: g.nonce_pattern.clone(),
                nonce_pattern_applied: false,
            }),
        })
    }

    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, MieruError> {
        let mut g = self.state.lock();
        let need_send_nonce = !g.enable_implicit_nonce || g.implicit_nonce.is_none();
        let nonce = if g.enable_implicit_nonce {
            if let Some(cur) = &mut g.implicit_nonce {
                increase_nonce_be(cur);
                *cur
            } else {
                let mut fresh = Self::generate_nonce_locked(&mut g)?;
                Self::apply_user_hint(&g.ctx.user_name, &mut fresh);
                g.implicit_nonce = Some(fresh);
                fresh
            }
        } else {
            let mut fresh = Self::generate_nonce_locked(&mut g)?;
            Self::apply_user_hint(&g.ctx.user_name, &mut fresh);
            fresh
        };

        let ct = self
            .aead
            .encrypt(XNonce::from_slice(&nonce), plaintext)
            .map_err(|_| MieruError::Crypto("XChaCha20-Poly1305 seal failed".into()))?;

        if need_send_nonce {
            let mut out = Vec::with_capacity(DEFAULT_NONCE_SIZE + ct.len());
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&ct);
            Ok(out)
        } else {
            Ok(ct)
        }
    }

    pub fn encrypt_with_nonce(
        &self,
        nonce: &[u8; DEFAULT_NONCE_SIZE],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, MieruError> {
        let g = self.state.lock();
        if g.enable_implicit_nonce {
            return Err(MieruError::Crypto(
                "encrypt_with_nonce unsupported when implicit nonce is enabled".into(),
            ));
        }
        drop(g);
        self.aead
            .encrypt(XNonce::from_slice(nonce), plaintext)
            .map_err(|_| MieruError::Crypto("XChaCha20-Poly1305 seal failed".into()))
    }

    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, MieruError> {
        let mut g = self.state.lock();
        if g.enable_implicit_nonce {
            if let Some(cur) = &mut g.implicit_nonce {
                increase_nonce_be(cur);
                let nonce = *cur;
                self.aead
                    .decrypt(XNonce::from_slice(&nonce), ciphertext)
                    .map_err(|_| MieruError::Crypto("XChaCha20-Poly1305 open failed".into()))
            } else {
                if ciphertext.len() < DEFAULT_NONCE_SIZE + DEFAULT_OVERHEAD {
                    return Err(MieruError::Crypto("ciphertext shorter than nonce+tag".into()));
                }
                let mut nonce = [0u8; DEFAULT_NONCE_SIZE];
                nonce.copy_from_slice(&ciphertext[..DEFAULT_NONCE_SIZE]);
                let pt = self
                    .aead
                    .decrypt(XNonce::from_slice(&nonce), &ciphertext[DEFAULT_NONCE_SIZE..])
                    .map_err(|_| MieruError::Crypto("XChaCha20-Poly1305 open failed".into()))?;
                g.implicit_nonce = Some(nonce);
                Ok(pt)
            }
        } else {
            drop(g);
            self.decrypt_stateless(ciphertext)
        }
    }

    pub fn decrypt_with_nonce(
        &self,
        nonce: &[u8; DEFAULT_NONCE_SIZE],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, MieruError> {
        let g = self.state.lock();
        if g.enable_implicit_nonce {
            return Err(MieruError::Crypto(
                "decrypt_with_nonce unsupported when implicit nonce is enabled".into(),
            ));
        }
        drop(g);
        self.aead
            .decrypt(XNonce::from_slice(nonce), ciphertext)
            .map_err(|_| MieruError::Crypto("XChaCha20-Poly1305 open failed".into()))
    }

    pub fn decrypt_stateless(&self, ciphertext: &[u8]) -> Result<Vec<u8>, MieruError> {
        if ciphertext.len() < DEFAULT_NONCE_SIZE + DEFAULT_OVERHEAD {
            return Err(MieruError::Crypto("ciphertext shorter than nonce+tag".into()));
        }
        self.aead
            .decrypt(
                XNonce::from_slice(&ciphertext[..DEFAULT_NONCE_SIZE]),
                &ciphertext[DEFAULT_NONCE_SIZE..],
            )
            .map_err(|_| MieruError::Crypto("XChaCha20-Poly1305 open failed".into()))
    }

    fn apply_user_hint(user_name: &str, nonce: &mut [u8; DEFAULT_NONCE_SIZE]) {
        if user_name.is_empty() {
            return;
        }
        let hint = compute_user_hint(user_name, &nonce[..NONCE_PREFIX_LEN_FOR_USER_HINT]);
        nonce[DEFAULT_NONCE_SIZE - NONCE_SUFFIX_LEN_FOR_USER_HINT..].copy_from_slice(&hint);
    }

    fn generate_nonce_locked(
        g: &mut CipherMutableState,
    ) -> Result<[u8; DEFAULT_NONCE_SIZE], MieruError> {
        let mut rng = rand::thread_rng();
        let mut nonce = [0u8; DEFAULT_NONCE_SIZE];
        rng.fill(&mut nonce);

        let Some(pattern) = &g.nonce_pattern else {
            return Ok(nonce);
        };
        let apply_all_udp = pattern.apply_to_all_udp_packet.unwrap_or(false);
        if !g.enable_implicit_nonce && g.nonce_pattern_applied && !apply_all_udp {
            return Ok(nonce);
        }
        let ntype = pattern
            .r#type
            .and_then(NonceType::from_i32)
            .unwrap_or(NonceType::Random);
        let max_l = pattern.max_len.unwrap_or(0).clamp(0, 12) as usize;
        let min_l = pattern.min_len.unwrap_or(0).clamp(0, max_l as i32) as usize;
        let rewrite_len = if min_l == max_l {
            min_l
        } else {
            rng.gen_range(min_l..=max_l)
        };
        match ntype {
            NonceType::Random => {}
            NonceType::Printable => {
                to_printable_char(&mut nonce, 0, rewrite_len);
            }
            NonceType::PrintableSubset => {
                to_common64_set(&mut nonce, 0, rewrite_len);
            }
            NonceType::Fixed => {
                if !pattern.custom_hex_strings.is_empty() {
                    let idx = rng.gen_range(0..pattern.custom_hex_strings.len());
                    if let Ok(prefix) = hex::decode(&pattern.custom_hex_strings[idx]) {
                        let copy_len = prefix.len().min(DEFAULT_NONCE_SIZE);
                        nonce[..copy_len].copy_from_slice(&prefix[..copy_len]);
                    }
                }
            }
        }
        g.nonce_pattern_applied = true;
        Ok(nonce)
    }
}

#[derive(Debug, Clone)]
pub struct RegisteredUser {
    pub name: String,
    pub hashed_password: [u8; 32],
    pub allow_private_ip: bool,
    pub allow_loopback_ip: bool,
}

struct CachedUserEpochs {
    center_epoch_sec: i64,
    ciphers: [Arc<BlockCipher>; 3],
}

/// Server multi-user discovery registry with 4-byte SHA256 user-hint filtering
/// and source-IP fast-path cache (`pkg/protocol/serveruser.Registry`).
pub struct ServerUserRegistry {
    users: RwLock<HashMap<String, RegisteredUser>>,
    epoch_cache: Mutex<HashMap<String, CachedUserEpochs>>,
    source_cache: RwLock<HashMap<IpAddr, String>>,
    hint_mandatory: bool,
}

impl ServerUserRegistry {
    pub fn new(users: Vec<RegisteredUser>, hint_mandatory: bool) -> Arc<Self> {
        let mut map = HashMap::with_capacity(users.len());
        for u in users {
            map.insert(u.name.clone(), u);
        }
        Arc::new(Self {
            users: RwLock::new(map),
            epoch_cache: Mutex::new(HashMap::new()),
            source_cache: RwLock::new(HashMap::new()),
            hint_mandatory,
        })
    }

    pub fn update_users(&self, users: Vec<RegisteredUser>) {
        let mut map = HashMap::with_capacity(users.len());
        for u in users {
            map.insert(u.name.clone(), u);
        }
        *self.users.write() = map;
        self.epoch_cache.lock().clear();
        self.source_cache.write().clear();
    }

    pub fn record_authenticated_source(&self, source_ip: Option<IpAddr>, user_name: &str) {
        if let Some(ip) = source_ip
            && !user_name.is_empty()
        {
            self.source_cache.write().insert(ip, user_name.to_string());
        }
    }

    fn user_ciphers(&self, user: &RegisteredUser) -> [Arc<BlockCipher>; 3] {
        let buckets = epoch_buckets_from_unix_nanos(current_unix_nanos());
        let mut cache = self.epoch_cache.lock();
        if let Some(entry) = cache.get(&user.name)
            && entry.center_epoch_sec == buckets[1]
        {
            return entry.ciphers.clone();
        }
        let ciphers = buckets.map(|sec| {
            let key = derive_key_for_epoch(&user.hashed_password, sec);
            let c = BlockCipher::new(key, true);
            c.set_user_name(user.name.clone());
            c
        });
        cache.insert(
            user.name.clone(),
            CachedUserEpochs {
                center_epoch_sec: buckets[1],
                ciphers: ciphers.clone(),
            },
        );
        ciphers
    }

    pub fn discover(
        &self,
        encrypted_meta: &[u8],
        source_ip: Option<IpAddr>,
        clone_mutable: bool,
    ) -> Result<(Arc<BlockCipher>, Vec<u8>, RegisteredUser), MieruError> {
        if encrypted_meta.len() < DEFAULT_NONCE_SIZE + DEFAULT_OVERHEAD {
            return Err(MieruError::Crypto("encrypted metadata too short".into()));
        }
        let nonce = &encrypted_meta[..DEFAULT_NONCE_SIZE];
        let users_guard = self.users.read();

        if let Some(ip) = source_ip
            && let Some(cached_name) = self.source_cache.read().get(&ip).cloned()
            && let Some(u) = users_guard.get(&cached_name)
            && (!self.hint_mandatory || check_user_from_hint(&u.name, nonce))
        {
            for c in self.user_ciphers(u) {
                if let Ok(pt) = c.decrypt_stateless(encrypted_meta) {
                    let ret = if clone_mutable { c.clone_cipher() } else { c };
                    return Ok((ret, pt, u.clone()));
                }
            }
        }

        // First pass: check users matching the 4-byte SHA256 user hint.
        for u in users_guard.values() {
            if check_user_from_hint(&u.name, nonce) {
                for c in self.user_ciphers(u) {
                    if let Ok(pt) = c.decrypt_stateless(encrypted_meta) {
                        let ret = if clone_mutable { c.clone_cipher() } else { c };
                        return Ok((ret, pt, u.clone()));
                    }
                }
            }
        }

        // Fallback pass when hint is not mandatory (e.g. empty username).
        if !self.hint_mandatory {
            for u in users_guard.values() {
                if check_user_from_hint(&u.name, nonce) {
                    continue;
                }
                for c in self.user_ciphers(u) {
                    if let Ok(pt) = c.decrypt_stateless(encrypted_meta) {
                        let ret = if clone_mutable { c.clone_cipher() } else { c };
                        return Ok((ret, pt, u.clone()));
                    }
                }
            }
        }

        Err(MieruError::Crypto(
            "unable to decrypt metadata from registered users".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_password_does_not_modify_shared_backing_slice() {
        let backing = b"secret-passwordSENTINEL".to_vec();
        let raw_pw = &backing[..15];
        let digest = hash_password(raw_pw, "alice");
        assert_eq!(&backing[15..], b"SENTINEL");

        let expected: [u8; 32] = Sha256::digest(b"secret-password\x00alice").into();
        assert_eq!(digest, expected);
    }

    #[test]
    fn decrypt_with_nonce_rejects_when_implicit_nonce_enabled() {
        let cipher = BlockCipher::new([0x42; DEFAULT_KEY_LEN], false);
        let err = cipher
            .decrypt_with_nonce(&[0u8; DEFAULT_NONCE_SIZE], &[0u8; 32])
            .expect_err("implicit-nonce cipher must reject decrypt_with_nonce");
        assert!(err.to_string().contains("decrypt_with_nonce"));
    }
}

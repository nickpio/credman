//! Local-filesystem storage. All filenames are anchored to a private no-follow directory handle.
//! An uncleared pending intent is an explicit recovery gate, never automatic replay permission.
use super::*;
use crate::crypto::{self, KdfParams, VaultKey, NONCE_LEN, SALT_LEN};
use sha2::{Digest, Sha256};
use crate::platform::{Dir, Open};
use std::fs::File;
use std::io::{Cursor, Read, Write};
use std::path::Path;

const MAGIC: &[u8; 8] = b"CMAGENT2";
const INTENT_MAGIC: &[u8; 8] = b"CMPEND02";
const STATE: &str = "state.v2";
const PENDING: &str = "pending.v2";
const RECOVERY: &str = "recovery.v2";
const MAX_IMAGE: usize = 32 * 1024 * 1024;
const HEADER_V2: u32 = 2;
const HEADER_V3: u32 = 3;
/// Clock high-water is persisted at least this often. A restart can miss a rollback smaller than this gap.
const CLOCK_PERSIST_INTERVAL: Time = 60;

#[derive(Clone, Copy, PartialEq, Eq)]
enum FaultPoint { TempWrite, IntentWrite, AfterIntent, AfterRename, DirectorySync, RecoveryBeforeRename, RecoveryAfterRename }

#[cfg(test)]
thread_local! {
    static INITIAL_PUBLICATION_FAULT: std::cell::Cell<Option<FaultPoint>> = const { std::cell::Cell::new(None) };
}

/// No Debug: this retains keys, current encrypted evidence and staged plaintext state.
pub(crate) struct DurableVault {
    app: Application,
    store: Store,
    frozen: bool,
}

struct Store {
    dir: Dir,
    _lock: File,
    key: VaultKey,
    salt: [u8; SALT_LEN],
    kdf: KdfParams,
    current_image: Option<Vec<u8>>,
    blocked: bool,
    persisted_last_time: Option<Time>,
    persisted_frozen: bool,
    #[cfg(test)]
    fault: Option<FaultPoint>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Publication { NotPublished, Durable, Unknown }

fn directory(path: &Path) -> Result<Dir, Error> {
    Dir::open_private(path).map_err(|_| Error::InvalidStorage)
}

fn open_file(dir: &Dir, name: &str, open: Open) -> std::io::Result<File> { dir.open_file(name, open) }

fn read_image(dir: &Dir, name: &str) -> Result<Option<Vec<u8>>, Error> {
    let file = match open_file(dir, name, Open::Read) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Error::InvalidStorage),
    };
    let mut bytes = Vec::new();
    file.take((MAX_IMAGE + 1) as u64).read_to_end(&mut bytes).map_err(|_| Error::InvalidStorage)?;
    if bytes.len() > MAX_IMAGE { return Err(Error::InvalidStorage); }
    Ok(Some(bytes))
}

fn pending_exists(dir: &Dir) -> Result<bool, Error> {
    Ok(gate_exists(dir, PENDING)? || gate_exists(dir, RECOVERY)?)
}

fn gate_exists(dir: &Dir, name: &str) -> Result<bool, Error> {
    // Opening is deliberately not required: malformed/unreadable/symlinked intent must still gate restart.
    dir.exists(name).map_err(|_| Error::RecoveryRequired)
}

fn unlink(dir: &Dir, name: &str) -> std::io::Result<()> { dir.unlink(name) }

fn rename(dir: &Dir, from: &str, to: &str, create_only: bool) -> std::io::Result<()> {
    dir.rename(from, to, create_only)
}

fn write_pair_temp(dir: &Dir, prefix: &str, old: &[u8], next: &[u8], access: Open) -> std::io::Result<String> {
    let temp = format!("{prefix}-{}.v2", Uuid::new_v4());
    let written = (|| {
        let mut file = open_file(dir, &temp, access)?;
        file.write_all(INTENT_MAGIC)?;
        file.write_all(&(old.len() as u64).to_be_bytes())?;
        file.write_all(&(next.len() as u64).to_be_bytes())?;
        file.write_all(old)?;
        file.write_all(next)?;
        file.sync_all()
    })();
    if let Err(err) = written {
        let _ = unlink(dir, &temp);
        return Err(err);
    }
    Ok(temp)
}

fn write_blob_temp(dir: &Dir, prefix: &str, bytes: &[u8], access: Open) -> std::io::Result<String> {
    let temp = format!("{prefix}-{}.v2", Uuid::new_v4());
    let written = (|| {
        let mut file = open_file(dir, &temp, access)?;
        file.write_all(bytes)?;
        file.sync_all()
    })();
    match written {
        Ok(()) => Ok(temp),
        Err(err) => {
            let _ = unlink(dir, &temp);
            Err(err)
        }
    }
}

pub(super) fn admin_scope(app: &Application, admin: &AuthenticatedContext) -> Result<(), Error> {
    if !admin.admin || app.tasks.values().any(|t| t.owner != admin.owner || t.workspace != admin.workspace)
        || app.records.values().any(|r| r.owner != admin.owner || r.workspace != admin.workspace)
    { Err(Error::Denied) } else { Ok(()) }
}

pub(super) fn revoke_authority_and_settle_deliveries(app: &mut Application, err: Error) -> Result<(), Error> {
    app.revoked_tasks.extend(app.tasks.keys().copied());
    for grant in app.grants.values_mut() { grant.revoked = true; }
    for delivery in app.deliveries.values_mut().filter(|d| d.status.is_none()) {
        delivery.status = Some(DeliveryStatus::Unknown);
        if delivery.action != PrivateAction::Use {
            app.records.get_mut(&delivery.record).ok_or(err)?.signup = SignupState::Unknown;
        }
    }
    Ok(())
}

fn image_hash(bytes: &[u8]) -> [u8; 32] { Sha256::digest(bytes).into() }

fn seal(app: &Application, key: &VaultKey, salt: &[u8; SALT_LEN], kdf: KdfParams) -> Result<Vec<u8>, Error> {
    let plaintext = snapshot::encode(app)?;
    seal_plaintext(&plaintext, key, salt, kdf)
}

fn seal_plaintext(plaintext: &[u8], key: &VaultKey, salt: &[u8; SALT_LEN], kdf: KdfParams) -> Result<Vec<u8>, Error> {
    seal_version(plaintext, key, salt, kdf, HEADER_V3)
}

/// Version 3 binds magic, version, KDF parameters, and salt as AES-GCM associated data.
/// Version 2 images use empty associated data and are rewritten as version 3 on the next publication.
fn seal_version(plaintext: &[u8], key: &VaultKey, salt: &[u8; SALT_LEN], kdf: KdfParams, version: u32) -> Result<Vec<u8>, Error> {
    if plaintext.len() > snapshot::MAX_PLAINTEXT { return Err(Error::Capacity); }
    let mut header = Vec::new();
    header.extend_from_slice(MAGIC);
    for word in [version, kdf.m_kib, kdf.t_cost, kdf.p_cost] { header.extend_from_slice(&word.to_be_bytes()); }
    header.extend_from_slice(salt);
    let aad: &[u8] = if version >= HEADER_V3 { &header } else { &[] };
    let nonce = crypto::random_nonce();
    let ciphertext = crypto::encrypt(key, &nonce, plaintext, aad).map_err(|_| Error::InvalidStorage)?;
    header.extend_from_slice(&nonce);
    header.extend_from_slice(&(ciphertext.len() as u64).to_be_bytes());
    header.extend_from_slice(&ciphertext);
    Ok(header)
}

pub(super) fn read_array<const N: usize>(reader: &mut Cursor<&[u8]>) -> Result<[u8; N], Error> {
    let mut bytes = [0; N];
    reader.read_exact(&mut bytes).map_err(|_| Error::InvalidStorage)?;
    Ok(bytes)
}

pub(super) fn parse_kdf_ceiling(reader: &mut Cursor<&[u8]>) -> Result<KdfParams, Error> {
    let kdf = KdfParams::validated(u32::from_be_bytes(read_array(reader)?),
        u32::from_be_bytes(read_array(reader)?), u32::from_be_bytes(read_array(reader)?)).map_err(|_| Error::InvalidStorage)?;
    let ceiling = KdfParams::current();
    if kdf.m_kib > ceiling.m_kib || kdf.t_cost > ceiling.t_cost || kdf.p_cost > ceiling.p_cost {
        return Err(Error::InvalidStorage);
    }
    Ok(kdf)
}

struct ImageHeader {
    version: u32,
    kdf: KdfParams,
    salt: [u8; SALT_LEN],
    aad_len: usize,
    nonce: [u8; NONCE_LEN],
    offset: usize,
}

fn parse_image_header(image: &[u8]) -> Result<ImageHeader, Error> {
    if image.len() > MAX_IMAGE { return Err(Error::InvalidStorage); }
    let mut reader = Cursor::new(image);
    if &read_array::<8>(&mut reader)? != MAGIC { return Err(Error::InvalidStorage); }
    let version = u32::from_be_bytes(read_array(&mut reader)?);
    if version != HEADER_V2 && version != HEADER_V3 { return Err(Error::InvalidStorage); }
    let kdf = parse_kdf_ceiling(&mut reader)?;
    let salt = read_array::<SALT_LEN>(&mut reader)?;
    let aad_len = usize::try_from(reader.position()).map_err(|_| Error::InvalidStorage)?;
    let nonce = read_array::<NONCE_LEN>(&mut reader)?;
    let length = u64::from_be_bytes(read_array(&mut reader)?);
    let offset = usize::try_from(reader.position()).map_err(|_| Error::InvalidStorage)?;
    if length != (image.len() - offset) as u64 { return Err(Error::InvalidStorage); }
    Ok(ImageHeader { version, kdf, salt, aad_len, nonce, offset })
}

fn decrypt_image(image: &[u8], header: &ImageHeader, key: &VaultKey) -> Result<Application, Error> {
    let aad: &[u8] = if header.version == HEADER_V3 { &image[..header.aad_len] } else { &[] };
    let plaintext = crypto::decrypt(key, &header.nonce, &image[header.offset..], aad).map_err(|_| Error::InvalidStorage)?;
    snapshot::decode(&plaintext)
}

fn unseal(image: &[u8], mnemonic: &str) -> Result<(Application, VaultKey, [u8; SALT_LEN], KdfParams), Error> {
    let header = parse_image_header(image)?;
    let key = crypto::derive_key(mnemonic, &header.salt, &header.kdf).map_err(|_| Error::InvalidStorage)?;
    let app = decrypt_image(image, &header, &key)?;
    Ok((app, key, header.salt, header.kdf))
}

/// Reuses one expensive Argon2id derivation across images sharing salt and KDF parameters.
pub(super) struct KeyCache<'a> {
    mnemonic: &'a str,
    cached: Option<([u8; SALT_LEN], KdfParams, VaultKey)>,
}

impl<'a> KeyCache<'a> {
    pub(super) fn new(mnemonic: &'a str) -> Self { Self { mnemonic, cached: None } }

    pub(super) fn unseal(&mut self, image: &[u8]) -> Result<(Application, VaultKey, [u8; SALT_LEN], KdfParams), Error> {
        let header = parse_image_header(image)?;
        let key = match &self.cached {
            Some((salt, kdf, cached)) if *salt == header.salt && *kdf == header.kdf => cached.clone(),
            _ => {
                let key = crypto::derive_key(self.mnemonic, &header.salt, &header.kdf).map_err(|_| Error::InvalidStorage)?;
                self.cached = Some((header.salt, header.kdf, key.clone()));
                key
            }
        };
        let app = decrypt_image(image, &header, &key)?;
        Ok((app, key, header.salt, header.kdf))
    }
}

impl Store {
    fn acquire(path: &Path) -> Result<(Dir, File), Error> {
        let (dir, lock) = Self::acquire_recovery(path)?;
        if pending_exists(&dir)? { return Err(Error::RecoveryRequired); }
        Ok((dir, lock))
    }

    fn acquire_recovery(path: &Path) -> Result<(Dir, File), Error> {
        let dir = directory(path)?;
        let lock = open_file(&dir, "owner.lock", Open::Lock).map_err(|_| Error::InvalidStorage)?;
        dir.lock_exclusive(&lock).map_err(|e| if e.kind() == std::io::ErrorKind::WouldBlock { Error::InUse } else { Error::InvalidStorage })?;
        Ok((dir, lock))
    }

    fn fault(&mut self, point: FaultPoint) -> bool {
        #[cfg(test)]
        if self.fault == Some(point) { self.fault = None; return true; }
        let _ = point;
        false
    }

    /// Latches `blocked` when a pending intent exists. Returns true when publication must not be attempted.
    fn publication_blocked(&mut self) -> bool {
        if self.blocked || pending_exists(&self.dir) != Ok(false) { self.blocked = true; }
        self.blocked
    }

    #[cfg(test)]
    fn publish(&mut self, app: &Application) -> Publication {
        if self.publication_blocked() { return Publication::Unknown; }
        let Ok(plaintext) = snapshot::encode(app) else { return Publication::NotPublished };
        self.publish_encoded(app, &plaintext)
    }

    /// Publishes plaintext already validated and serialized by `snapshot::encode`, so it is not re-checked.
    fn publish_encoded(&mut self, app: &Application, plaintext: &[u8]) -> Publication {
        let key = self.key.clone();
        let salt = self.salt;
        let kdf = self.kdf;
        self.publish_with(app, plaintext, &key, salt, kdf)
    }

    fn publish_with(&mut self, app: &Application, plaintext: &[u8], key: &VaultKey, salt: [u8; SALT_LEN], kdf: KdfParams) -> Publication {
        if self.publication_blocked() { return Publication::Unknown; }
        let image = match seal_plaintext(plaintext, key, &salt, kdf) {
            Ok(bytes) => bytes, Err(_) => return Publication::NotPublished,
        };
        // Test-only read-only opening causes a real write failure, before intent/publication.
        let access = if self.fault(FaultPoint::TempWrite) { Open::CreateNewReadOnly } else { Open::CreateNew };
        let Ok(temp) = write_blob_temp(&self.dir, "candidate", &image, access) else {
            return Publication::NotPublished;
        };
        // Both reconciliation images are encrypted. No plaintext sidecar, request body or key is written.
        let intent_access = if self.fault(FaultPoint::IntentWrite) { Open::CreateNewReadOnly } else { Open::CreateNew };
        let previous = self.current_image.as_deref().unwrap_or(&[]);
        let Ok(intent_temp) = write_pair_temp(&self.dir, "intent", previous, &image, intent_access) else {
            let _ = unlink(&self.dir, &temp);
            return Publication::NotPublished;
        };
        if rename(&self.dir, &intent_temp, PENDING, true).is_err() || self.dir.sync().is_err() {
            self.blocked = true;
            return Publication::Unknown;
        }
        if self.fault(FaultPoint::AfterIntent) {
            self.blocked = true;
            return Publication::Unknown;
        }
        if rename(&self.dir, &temp, STATE, self.current_image.is_none()).is_err()
            || self.fault(FaultPoint::AfterRename) || self.fault(FaultPoint::DirectorySync)
            || self.dir.sync().is_err()
        {
            // A rename error, including EIO, is not assumed to leave the old path unchanged.
            self.blocked = true;
            return Publication::Unknown;
        }
        self.current_image = Some(image);
        self.key = key.clone();
        self.salt = salt;
        self.kdf = kdf;
        self.persisted_last_time = app.last_time;
        self.persisted_frozen = app.clock_frozen;
        // Main image is already confirmed durable. Cleanup failure cannot undo that fact.
        // Freeze this owner for maintenance; a retained intent also gates restart.
        if unlink(&self.dir, PENDING).is_err() || self.dir.sync().is_err() { self.blocked = true; }
        Publication::Durable
    }
}

impl DurableVault {
    /// Uses an existing dedicated directory owned by the user with mode 0700.
    pub(crate) fn create(path: &Path, mnemonic: &str) -> Result<Self, Error> {
        Self::create_from_app(path, mnemonic, Application { generation: 1, ..Application::default() })
    }

    fn create_from_app(path: &Path, mnemonic: &str, app: Application) -> Result<Self, Error> {
        // Validate and size-check the complete copy before acquiring/touching a destination.
        let plaintext = snapshot::encode(&app)?;
        let (dir, lock) = Store::acquire(path)?;
        if read_image(&dir, STATE)?.is_some() { return Err(Error::Conflict); }
        let salt = crypto::random_salt();
        let kdf = KdfParams::current();
        let key = crypto::derive_key(mnemonic, &salt, &kdf).map_err(|_| Error::InvalidStorage)?;
        let mut owner = Self { app, frozen: false,
            store: Store { dir, _lock: lock, key, salt, kdf, current_image: None, blocked: false,
                persisted_last_time: None, persisted_frozen: false,
                #[cfg(test)] fault: INITIAL_PUBLICATION_FAULT.with(|fault| fault.take()) } };
        match owner.store.publish_encoded(&owner.app, &plaintext) {
            Publication::Durable => { owner.frozen = owner.store.blocked; Ok(owner) },
            Publication::NotPublished => Err(Error::NotPublished),
            Publication::Unknown => Err(Error::RecoveryRequired),
        }
    }

    pub(crate) fn open(path: &Path, mnemonic: &str) -> Result<Self, Error> {
        let (dir, lock) = Store::acquire(path)?;
        let image = read_image(&dir, STATE)?.ok_or(Error::InvalidStorage)?;
        let (app, key, salt, kdf) = unseal(&image, mnemonic)?;
        if app.deliveries.values().any(|attempt| attempt.status.is_none()) { return Err(Error::RecoveryRequired); }
        let persisted_last_time = app.last_time;
        let persisted_frozen = app.clock_frozen;
        Ok(Self { frozen: false, app, store: Store { dir, _lock: lock, key, salt, kdf,
            current_image: Some(image), blocked: false, persisted_last_time, persisted_frozen,
            #[cfg(test)] fault: None } })
    }

    fn ready(&self) -> Result<(), Error> {
        if self.frozen || self.store.blocked { Err(Error::RecoveryRequired) } else { Ok(()) }
    }

    fn clock_persist_due(&self, now: Option<Time>) -> bool {
        match (self.store.persisted_last_time, now) {
            (Some(base), Some(now)) => now.saturating_sub(base) >= CLOCK_PERSIST_INTERVAL,
            (None, Some(_)) | (Some(_), None) => true,
            (None, None) => false,
        }
    }

    fn commit(&mut self, candidate: Application) -> Result<(), Error> {
        self.ready()?;
        let clock_only = self.app.same_state_ignoring_clock(&candidate);
        // Rollback detection across a restart is coarse by up to CLOCK_PERSIST_INTERVAL.
        // The running owner still rejects a clock step behind its in-memory high-water immediately.
        if clock_only && !self.clock_persist_due(candidate.last_time) && candidate.clock_frozen == self.store.persisted_frozen {
            self.app.last_time = candidate.last_time;
            return Ok(());
        }
        self.publish_candidate(candidate)
    }

    /// Commit a change limited to `last_time` and `clock_frozen`. The fast path neither clones nor serializes.
    fn commit_clock(&mut self, last_time: Option<Time>, clock_frozen: bool) -> Result<(), Error> {
        self.ready()?;
        if clock_frozen == self.app.clock_frozen && clock_frozen == self.store.persisted_frozen && !self.clock_persist_due(last_time) {
            debug_assert!({
                let mut expected = self.app.clone();
                expected.last_time = last_time;
                expected.clock_frozen = clock_frozen;
                self.app.same_state_ignoring_clock(&expected)
                    && expected.clock_frozen == self.app.clock_frozen
            });
            self.app.last_time = last_time;
            return Ok(());
        }
        let mut candidate = self.app.clone();
        candidate.last_time = last_time;
        candidate.clock_frozen = clock_frozen;
        self.publish_candidate(candidate)
    }

    fn publish_candidate(&mut self, mut candidate: Application) -> Result<(), Error> {
        candidate.generation = self.app.generation.checked_add(1).ok_or(Error::Capacity)?;
        // Validate, then serialize once. Invalid staging fails before any file operation.
        snapshot::validate(&candidate)?;
        let plaintext = snapshot::serialize(&candidate).map_err(|_| Error::NotPublished)?;
        match self.store.publish_encoded(&candidate, &plaintext) {
            Publication::NotPublished => Err(Error::NotPublished),
            Publication::Unknown => { self.frozen = true; Err(Error::RecoveryRequired) },
            Publication::Durable => { self.app = candidate; self.frozen = self.store.blocked; Ok(()) },
        }
    }

    fn apply<R>(&mut self, operation: impl FnOnce(&mut Application) -> Result<R, Error>) -> Result<R, Error> {
        self.ready()?;
        let mut candidate = self.app.clone();
        if snapshot::should_compact(&candidate) { snapshot::compact(&mut candidate); }
        match operation(&mut candidate) {
            Ok(value) => {
                self.commit(candidate)?;
                Ok(value)
            }
            Err(error) => {
                let next_time = self.app.last_time.max(candidate.last_time);
                let next_frozen = self.app.clock_frozen | candidate.clock_frozen;
                if next_time != self.app.last_time || next_frozen != self.app.clock_frozen {
                    self.commit_clock(next_time, next_frozen)?;
                }
                Err(error)
            }
        }
    }

    /// Check the monotonic vault clock for session actions, latching `clock_frozen` on rollback past tolerance.
    pub(crate) fn enforce_session_clock(&mut self, now: Time) -> Result<Time, Error> {
        self.ready()?;
        match self.app.effective_time(now) {
            Ok(effective) => Ok(effective),
            Err(Error::ClockRecoveryRequired) if !self.app.clock_frozen => {
                let last_time = self.app.last_time;
                self.commit_clock(last_time, true)?;
                Err(Error::ClockRecoveryRequired)
            }
            Err(error) => Err(error),
        }
    }

    /// Re-encrypt the sealed image under a new 12-word seed and a fresh salt. Publication is the normal intent gate.
    pub(crate) fn rekey(&mut self, admin: &AuthenticatedContext, new_mnemonic: &str) -> Result<(), Error> {
        self.ready()?;
        admin_scope(&self.app, admin)?;
        crypto::validate_mnemonic(new_mnemonic).map_err(|_| Error::Invalid)?;
        let previous = self.store.current_image.clone().ok_or(Error::InvalidStorage)?;
        let mut candidate = self.app.clone();
        candidate.generation = self.app.generation.checked_add(1).ok_or(Error::Capacity)?;
        candidate.predecessor = Some(image_hash(&previous));
        snapshot::validate(&candidate)?;
        let salt = crypto::random_salt();
        let kdf = KdfParams::current();
        let key = crypto::derive_key(new_mnemonic, &salt, &kdf).map_err(|_| Error::InvalidStorage)?;
        // Serialization failure was historically reported as NotPublished, after key derivation.
        let plaintext = snapshot::serialize(&candidate).map_err(|_| Error::NotPublished)?;
        match self.store.publish_with(&candidate, &plaintext, &key, salt, kdf) {
            Publication::NotPublished => Err(Error::NotPublished),
            Publication::Unknown => { self.frozen = true; Err(Error::RecoveryRequired) },
            Publication::Durable => { self.app = candidate; self.frozen = self.store.blocked; Ok(()) },
        }
    }

    pub(crate) fn approve_task(&mut self, ctx: &AuthenticatedContext, task: TaskApproval, now: Time) -> Result<(), Error> {
        self.apply(|app| app.approve_task(ctx, task, now))
    }
    pub(crate) fn revoke_task(&mut self, ctx: &AuthenticatedContext, task: Uuid, now: Time) -> Result<(), Error> {
        self.apply(|app| app.revoke_task(ctx, task, now))
    }
    pub(crate) fn mutate(&mut self, ctx: &AuthenticatedContext, task: Uuid, request: Uuid, op: Mutation, now: Time) -> Result<Receipt, Error> {
        self.apply(|app| app.mutate(ctx, task, request, op, now))
    }
    pub(crate) fn metadata(&mut self, ctx: &AuthenticatedContext, task: Uuid, record: Uuid, fields: Fields, now: Time) -> Result<MetadataView, Error> {
        self.apply(|app| app.metadata(ctx, task, record, fields, now))
    }
    #[cfg(all(test, unix))]
    pub(crate) fn read_secret(&mut self, ctx: &AuthenticatedContext, task: Uuid, record: Uuid, fields: Fields, now: Time) -> Result<Disclosure, Error> {
        self.apply(|app| app.read_secret(ctx, task, record, fields, now))
    }

    /// Trusted consumer configuration preflight only. Final SecretUse authorization remains in use_secret.
    pub(crate) fn validate_consumer(&self, ctx: &AuthenticatedContext, task: Uuid, service: &str, origin: &str, now: i64) -> Result<(), Error> {
        self.ready()?;
        let now = self.app.effective_time(now)?;
        let approved = self.app.task(ctx, task, now)?;
        if approved.service != service || approved.origin != origin { return Err(Error::Denied); }
        Ok(())
    }

    /// Private human import only. The approved task, never caller-supplied identity, owns the record.
    pub(crate) fn import_for_task(&mut self, admin: &AuthenticatedContext, task: Uuid, request: Uuid,
        kind: CredentialKind, values: SecretInput, now: i64) -> Result<Receipt, Error> {
        self.apply(|app| {
            let now = app.clock(now)?;
            let ctx = app.trusted_task_context(admin, task, now)?;
            app.mutate(&ctx, task, request, Mutation::Create { kind, values }, now)
        })
    }

    /// Private human export/test oracle only. Administration does not bypass task policy or grants.
    pub(crate) fn read_for_task(&mut self, admin: &AuthenticatedContext, task: Uuid, record: Uuid,
        fields: Fields, now: i64) -> Result<Disclosure, Error> {
        self.apply(|app| {
            let now = app.clock(now)?;
            let ctx = app.trusted_task_context(admin, task, now)?;
            app.read_secret(&ctx, task, record, fields, now)
        })
    }
    pub(crate) fn audit_events(&self, ctx: &AuthenticatedContext) -> Result<Vec<AuditEvent>, Error> {
        self.ready()?;
        self.app.audit_events(ctx)
    }

    pub(in crate::agent) fn admin_app(&self) -> &Application { &self.app }
    pub(in crate::agent) fn admin_frozen(&self) -> bool { self.frozen || self.store.blocked }
}

mod workflow;
mod recovery;
mod backup;
pub(crate) use backup::BackupSecret;

#[cfg(all(test, unix))]
mod tests;

#[cfg(all(test, unix))]
mod workflow_tests;
#[cfg(all(test, unix))]
mod recovery_tests;

#[cfg(all(test, unix))]
mod reviewed_repairs_tests;

#[cfg(all(test, unix))]
mod final_review_tests;

#[cfg(all(test, unix))]
mod private_generation_tests;

#[cfg(all(test, unix))]
mod session_expiry_tests;

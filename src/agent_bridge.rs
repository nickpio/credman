//! Private, bounded admission. A session UUID identifies a revocable attachment, not authority.
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rand::{rngs::OsRng, RngCore};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::agent::{AuthenticatedContext, Error};
use crate::agent_ipc::{strict_json, FramedChannel, ZeroizingValue};
use crate::platform::{self, Dir, Open, Stream};

pub(crate) const CAPACITY: usize = 32;
const MAX_TASKS: usize = 64;
const HEX: &[u8; 16] = b"0123456789abcdef";

fn hex_token(bytes: &[u8; 32]) -> Zeroizing<String> {
    let mut token = Zeroizing::new(String::with_capacity(64));
    for byte in bytes {
        token.push(HEX[(byte >> 4) as usize] as char);
        token.push(HEX[(byte & 0x0f) as usize] as char);
    }
    token
}

pub(crate) struct Sessions {
    entries: BTreeMap<Uuid, Session>,
    owner: String,
    workspace: String,
    admin: String,
    socket: Option<PathBuf>,
    deadline: i64,
}
struct Session {
    digest: Option<[u8; 32]>,
    principal: String,
    tasks: BTreeSet<Uuid>,
    expires_at: i64,
}
impl Sessions {
    pub(crate) fn new(owner: String, workspace: String, admin: String, socket: Option<PathBuf>, deadline: i64) -> Self {
        Self { entries: BTreeMap::new(), owner, workspace, admin, socket, deadline }
    }
    pub(crate) fn issue(&mut self, principal: String, tasks: Vec<Uuid>, expires_at: i64, now: i64,
        tasks_valid: impl FnOnce(&[Uuid], &str) -> Result<(), Error>) -> Result<Value, Error> {
        self.entries.retain(|_, s| s.expires_at > now);
        let allowed: BTreeSet<_> = tasks.iter().copied().collect();
        if principal.trim().is_empty() || principal.len() > 2048 || principal == self.admin
            || tasks.is_empty() || tasks.len() > MAX_TASKS || allowed.len() != tasks.len()
            || allowed.contains(&Uuid::nil()) || expires_at <= now || expires_at > self.deadline {
            return Err(Error::Invalid);
        }
        tasks_valid(&tasks, &principal)?;
        let socket = self.socket.as_ref().ok_or(Error::InteractionRequired)?;
        if self.entries.len() >= CAPACITY { return Err(Error::Capacity); }
        let mut random = Zeroizing::new([0u8; 32]);
        OsRng.try_fill_bytes(random.as_mut()).map_err(|_| Error::InteractionRequired)?;
        let token = hex_token(&random);
        let digest = Sha256::digest(token.as_bytes()).into();
        let id = Uuid::new_v4();
        self.entries.insert(id, Session { digest: Some(digest), principal, tasks: allowed, expires_at });
        Ok(json!({"ok":true,"session":{"id":id,"socket":socket,"token":token.as_str(),"expires_at":expires_at}}))
    }
    pub(crate) fn revoke(&mut self, id: Uuid) { self.entries.remove(&id); }
    pub(crate) fn census(&self, now: i64) -> (usize, usize) {
        self.entries.values().fold((0, 0), |(live, pending), session| {
            if session.expires_at <= now { (live, pending) }
            else if session.digest.is_none() { (live + 1, pending) }
            else { (live, pending + 1) }
        })
    }
    pub(crate) fn list(&self, owner: &str, workspace: &str, offset: usize) -> Result<Value, Error> {
        if owner != self.owner || workspace != self.workspace { return Err(Error::Denied); }
        let items = self.entries.iter().map(|(id, session)| json!({
            "id": id, "principal": session.principal, "tasks": session.tasks,
            "expires_at": session.expires_at, "attached": session.digest.is_none(),
        })).collect();
        crate::agent::bounded_page("sessions", items, offset)
    }
    pub(crate) fn live(&self, id: Uuid, now: i64) -> bool {
        self.entries.get(&id).is_some_and(|s| s.expires_at > now && s.digest.is_none())
    }
    pub(crate) fn permits(&self, id: Uuid, task: Uuid, now: i64) -> bool {
        self.live(id, now) && self.entries.get(&id).is_some_and(|s| s.tasks.contains(&task))
    }
    fn attach(&mut self, token: &str, now: i64) -> Result<(Uuid, AuthenticatedContext), Error> {
        if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
            return Err(Error::Denied);
        }
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let (id, session) = self.entries.iter_mut().find(|(_, s)| s.expires_at > now && s.digest.is_some_and(|expected| {
            expected.iter().zip(digest).fold(0u8, |difference, (a, b)| difference | (a ^ b)) == 0
        }))
            .ok_or(Error::Denied)?;
        session.digest = None;
        Ok((*id, AuthenticatedContext::from_authenticated_session(
            self.owner.clone(), session.principal.clone(), self.workspace.clone(), session.expires_at)))
    }
    pub(crate) fn complete_admit(
        &mut self,
        mut channel: FramedChannel,
        value: Value,
        now: i64,
    ) -> Result<(Uuid, AuthenticatedContext, FramedChannel), Error> {
        let value = ZeroizingValue(value);
        let result = serde_json::from_value::<Attach>((*value).clone()).map_err(|_| Error::Denied).and_then(|attach| {
            if attach.op != "attach" { return Err(Error::Denied); }
            self.attach(&attach.token, now)
        });
        match result {
            Ok((id, context)) => {
                if channel.send(&json!({"ok":true})).is_err() { self.revoke(id); return Err(Error::Denied); }
                Ok((id, context, channel))
            }
            Err(error) => {
                let _ = channel.send(&json!({"ok":false,"error":"access denied"}));
                Err(error)
            }
        }
    }
    #[cfg(all(test, unix))]
    pub(crate) fn admit(&mut self, stream: Stream, now: i64) -> Result<(Uuid, AuthenticatedContext, FramedChannel), Error> {
        check_uid(&stream)?;
        let mut channel = FramedChannel::new(stream, Duration::from_secs(1), Duration::from_secs(1))
            .map_err(|_| Error::Denied)?;
        let value = channel.receive().map_err(|_| Error::Denied)?;
        self.complete_admit(channel, value, now)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attach { op: String, #[serde(deserialize_with = "secret")] token: Zeroizing<String> }
fn secret<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(decoder).map(Zeroizing::new)
}

/// The peer must run as this process's effective user. Systems without a peer-credential call refuse.
pub(crate) fn check_uid(stream: &Stream) -> Result<(), Error> {
    if platform::peer_is_owner(stream) { Ok(()) } else { Err(Error::Denied) }
}

/// Every directory is walked without following symlinks. Only the immediate parent must be private.
pub(crate) struct Listener { pub(crate) socket: platform::Listener }
impl Listener {
    pub(crate) fn bind(path: &Path) -> Result<Self, Error> {
        platform::Listener::bind(path, CAPACITY).map(|socket| Self { socket }).map_err(|_| Error::Invalid)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionFile { id: Uuid, socket: PathBuf, #[serde(deserialize_with = "secret")] token: Zeroizing<String>, expires_at: i64 }
/// Frontend lifetime is the session expiry, never a fixed process timeout, and never past the owner maximum.
pub(crate) fn frontend_deadline(expires_at: i64, now: i64) -> Result<Duration, Error> {
    let remaining = expires_at.checked_sub(now).ok_or(Error::Invalid)?;
    if remaining <= 0 { return Err(Error::Denied); }
    if remaining > crate::agent_broker::MAX_LIFETIME_SECS as i64 { return Err(Error::Invalid); }
    Ok(Duration::from_secs(u64::try_from(remaining).map_err(|_| Error::Invalid)?))
}

pub(crate) fn connect(path: &Path, now: i64) -> Result<(FramedChannel, i64), Error> {
    let (directory, name) = Dir::open_parent(path).map_err(|_| Error::Invalid)?;
    // The open is nonblocking and no-follow, and accepts only a private regular single-link file.
    let file = directory.open_file(&name, Open::Read).map_err(|_| Error::Invalid)?;
    if file.metadata().map_err(|_| Error::Invalid)?.len() > 4096 { return Err(Error::Invalid); }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(4097).read_to_end(&mut bytes).map_err(|_| Error::Invalid)?;
    if bytes.len() > 4096 { return Err(Error::Invalid); }
    let parsed = ZeroizingValue(strict_json(&bytes).map_err(|_| Error::Invalid)?);
    let session: SessionFile = serde_json::from_value((*parsed).clone())
        .map_err(|_| Error::Invalid)?;
    if session.id.is_nil() { return Err(Error::Denied); }
    frontend_deadline(session.expires_at, now)?;
    let (directory, name) = Dir::open_parent(&session.socket).map_err(|_| Error::Invalid)?;
    if !directory.private_socket(&name).map_err(|_| Error::Invalid)? { return Err(Error::Denied); }
    let stream = directory.connect(&session.socket, &name, Duration::from_secs(1)).map_err(|_| Error::Denied)?;
    check_uid(&stream)?;
    let mut channel = FramedChannel::new(stream, Duration::from_secs(5), Duration::from_secs(5)).map_err(|_| Error::Denied)?;
    let attach = ZeroizingValue(json!({"op":"attach","token":session.token.as_str()}));
    channel.send(&attach).map_err(|_| Error::Denied)?;
    if channel.receive().map_err(|_| Error::Denied)? != json!({"ok":true}) { return Err(Error::Denied); }
    channel.set_timeouts(crate::agent_https::MAX_WALL_TIMEOUT + Duration::from_secs(5), Duration::from_secs(5))
        .map_err(|_| Error::Denied)?;
    Ok((channel, session.expires_at))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;
    fn sessions() -> Sessions {
        Sessions::new("owner".into(), "workspace".into(), "human".into(), Some("/private/bridge.sock".into()), 400)
    }
    fn issue(sessions: &mut Sessions, principal: &str, tasks: Vec<Uuid>, expiry: i64, now: i64) -> Result<Value, Error> {
        sessions.issue(principal.into(), tasks, expiry, now, |_, _| Ok(()))
    }
    #[test]
    fn connect_relaxes_read_timeout_beyond_max_wall_after_attach() {
        let dir = platform::fixture::private_directory();
        let socket_path = dir.path().join("bridge.sock");
        let listener = Listener::bind(&socket_path).unwrap();
        let now = chrono::Utc::now().timestamp();
        let token = "a".repeat(64);
        let session = json!({"id": Uuid::new_v4(), "socket": socket_path, "token": token, "expires_at": now + 300});
        let session_path = dir.path().join("session.json");
        std::fs::write(&session_path, serde_json::to_vec(&session).unwrap()).unwrap();
        platform::fixture::set_mode(&session_path, 0o600);
        let attach_token = token.clone();
        std::thread::spawn(move || {
            let stream = loop {
                match listener.socket.accept() {
                    Ok(stream) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("accept failed: {error}"),
                }
            };
            let mut server = FramedChannel::new(stream, Duration::from_secs(5), Duration::from_secs(5)).unwrap();
            let attach = server.receive().unwrap();
            assert_eq!(attach["op"], json!("attach"));
            assert_eq!(attach["token"], json!(attach_token));
            server.send(&json!({"ok": true})).unwrap();
        });
        let (channel, expires_at) = connect(&session_path, now).unwrap();
        assert_eq!(expires_at, now + 300);
        assert!(channel.read_timeout() > crate::agent_https::MAX_WALL_TIMEOUT);
        assert_eq!(channel.read_timeout(), crate::agent_https::MAX_WALL_TIMEOUT + Duration::from_secs(5));
        assert_eq!(channel.write_timeout(), Duration::from_secs(5));
    }
    #[test]
    fn hex_token_is_64_lowercase_hex_chars_without_formatting_allocations() {
        let token = hex_token(&[0xab; 32]);
        assert_eq!(token.as_str(), "ab".repeat(32));
        assert_eq!(token.len(), 64);
        assert!(token.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        assert!(token.capacity() >= 64);
        let mut sequential = [0u8; 32];
        for (index, byte) in sequential.iter_mut().enumerate() { *byte = index as u8; }
        assert_eq!(hex_token(&sequential).as_str(),
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    }
    #[test]
    fn session_token_is_single_use_and_scope_survives_attach() {
        let mut sessions = sessions();
        let task = Uuid::new_v4();
        let issued = issue(&mut sessions, "agent", vec![task], 200, 100).unwrap();
        let token = issued["session"]["token"].as_str().unwrap();
        let id: Uuid = serde_json::from_value(issued["session"]["id"].clone()).unwrap();
        assert_eq!(token.len(), 64);
        assert!(!sessions.live(id, 100));
        assert!(sessions.attach(&id.to_string(), 100).is_err());
        assert!(sessions.attach(token, 100).is_ok());
        assert!(sessions.attach(token, 100).is_err());
        assert!(sessions.permits(id, task, 100));
        assert!(!sessions.permits(id, Uuid::new_v4(), 100));
        assert!(!sessions.permits(id, task, 200));
        sessions.revoke(id);
        assert!(!sessions.live(id, 100));
    }
    #[test]
    fn issuance_is_bounded_and_cannot_mint_admin_or_approve_tasks() {
        let mut sessions = sessions();
        let task = Uuid::new_v4();
        for (principal, tasks, expiry) in [
            ("human", vec![task], 200), ("", vec![task], 200), ("agent", vec![], 200),
            ("agent", vec![task, task], 200), ("agent", vec![Uuid::nil()], 200),
            ("agent", vec![task], 100), ("agent", vec![task], 401),
        ] {
            assert!(sessions.issue(principal.into(), tasks, expiry, 100, |_, _| panic!("rejected before validation")).is_err());
        }
        for _ in 0..CAPACITY { issue(&mut sessions, "agent", vec![task], 200, 100).unwrap(); }
        assert!(matches!(issue(&mut sessions, "agent", vec![task], 200, 100), Err(Error::Capacity)));
        assert!(issue(&mut sessions, "agent", vec![task], 300, 200).is_ok());
    }
    #[test]
    fn issuance_rejects_tasks_the_vault_refuses_and_lists_omit_the_token() {
        let mut sessions = sessions();
        let task = Uuid::new_v4();
        let mut calls = 0;
        let refused = sessions.issue("agent".into(), vec![task], 200, 100, |tasks, principal| {
            calls += 1;
            assert_eq!(principal, "agent");
            assert_eq!(tasks, &[task]);
            Err(Error::Invalid)
        });
        assert_eq!(refused.unwrap_err(), Error::Invalid);
        assert_eq!(calls, 1);
        assert_eq!(sessions.census(100), (0, 0));
        let issued = sessions.issue("agent".into(), vec![task], 200, 100, |tasks, principal| {
            assert_eq!((principal, tasks), ("agent", &[task][..]));
            Ok(())
        }).unwrap();
        let token = issued["session"]["token"].as_str().unwrap().to_owned();
        let digest = sha2::Sha256::digest(token.as_bytes());
        let digest_hex = digest.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        assert_eq!(sessions.census(100), (0, 1));
        let listed = sessions.list("owner", "workspace", 0).unwrap();
        let encoded = serde_json::to_string(&listed).unwrap();
        assert!(!encoded.contains(&token) && !encoded.contains(&digest_hex) && !encoded.contains("digest"));
        assert_eq!(listed["total"], 1);
        assert_eq!(listed["has_more"], false);
        assert_eq!(listed["sessions"][0]["attached"], false);
        assert_eq!(listed["sessions"][0]["principal"], "agent");
        assert_eq!(listed["sessions"][0]["expires_at"], 200);
        assert_eq!(listed["sessions"][0]["tasks"], json!([task]));
        let id: Uuid = serde_json::from_value(issued["session"]["id"].clone()).unwrap();
        sessions.attach(&token, 100).unwrap();
        assert_eq!(sessions.census(100), (1, 0));
        assert_eq!(sessions.list("owner", "workspace", 0).unwrap()["sessions"][0]["attached"], true);
        assert_eq!(sessions.census(200), (0, 0));
        assert!(sessions.list("owner", "workspace", 0).unwrap()["sessions"].as_array().unwrap().iter()
            .any(|session| session["id"] == json!(id)));
        assert_eq!(sessions.list("other", "workspace", 0).unwrap_err(), Error::Denied);
        assert_eq!(sessions.list("owner", "elsewhere", 0).unwrap_err(), Error::Denied);
        assert_eq!(frontend_deadline(400, 100).unwrap(), Duration::from_secs(300));
        let max = crate::agent_broker::MAX_LIFETIME_SECS as i64;
        assert_eq!(frontend_deadline(100 + max, 100).unwrap(), Duration::from_secs(max as u64));
        assert_eq!(frontend_deadline(100, 100), Err(Error::Denied));
        assert_eq!(frontend_deadline(99, 100), Err(Error::Denied));
        assert_eq!(frontend_deadline(100 + max + 1, 100), Err(Error::Invalid));
    }
}

//! Bounded trusted-supervisor entrypoint. Workload identity is bound to an owned socket, never JSON.
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::agent::{generation_fields, AuditEvent, AuthenticatedContext, CredentialKind, DurableVault, Error, Fields,
    GenerationPolicy, Mutation, Permission, PrivateAction, PrivateUse, SecretInput, TaskApproval};
#[cfg(test)]
use crate::agent::Field;
use crate::agent_https::{Destination, PreparedHttps};
use crate::agent_ipc::{fits_frame, strict_json, FramedChannel, PartialFrame, ZeroizingValue};
use crate::agent_bridge::{check_uid, Listener, Sessions};
use crate::platform::{self, Descriptor, Interest, Pollable, Stream};

pub(crate) const MIN_LIFETIME_SECS: u64 = 60;
pub(crate) const MAX_LIFETIME_SECS: u64 = 86_400;
pub(crate) const DEFAULT_LIFETIME_SECS: u64 = 300;
const PEER_TIMEOUT: Duration = Duration::from_secs(5);
const ADMISSION_TIMEOUT: Duration = Duration::from_secs(1);

fn default_lifetime() -> u64 { DEFAULT_LIFETIME_SECS }

pub(crate) struct RunOptions {
    pub(crate) directory: PathBuf,
    pub(crate) seed_fd: Descriptor,
    pub(crate) config_fd: Descriptor,
    pub(crate) admin_fd: Descriptor,
    pub(crate) create: bool,
    pub(crate) bridge_socket: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SupervisorConfig {
    owner: String,
    workspace: String,
    admin_principal: String,
    peers: Vec<PeerConfig>,
    #[serde(default)]
    destinations: Vec<Destination>,
    #[serde(default = "default_lifetime")]
    max_lifetime_secs: u64,
    #[serde(default)]
    idle_timeout_secs: Option<u64>,
}
impl SupervisorConfig {
    fn lifetimes(&self) -> Result<(u64, Option<u64>), Error> {
        let lifetime = bounded_lifetime(self.max_lifetime_secs)?;
        let idle = self.idle_timeout_secs.map(bounded_lifetime).transpose()?;
        if idle.is_some_and(|idle| idle > lifetime) { return Err(Error::Invalid); }
        Ok((lifetime, idle))
    }
}
fn bounded_lifetime(secs: u64) -> Result<u64, Error> {
    if (MIN_LIFETIME_SECS..=MAX_LIFETIME_SECS).contains(&secs) { Ok(secs) } else { Err(Error::Invalid) }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerConfig { fd: Descriptor, principal: String }

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum WorkRequest {
    Generate { task: Uuid, request: Uuid, kind: CredentialKind, #[serde(default)] username: Option<String>,
        #[serde(default)] policy: Option<GenerationPolicy> },
    Mutate { task: Uuid, request: Uuid, mutation: Mutation },
    Metadata { task: Uuid, record: Uuid, fields: Fields },
    Use { task: Uuid, usage: PrivateUse },
}
impl WorkRequest {
    fn task(&self) -> Uuid {
        match self { Self::Generate { task, .. } | Self::Mutate { task, .. } | Self::Metadata { task, .. }
            | Self::Use { task, .. } => *task }
    }

    pub(crate) fn validate_agent(&self) -> Result<(), Error> {
        match self {
            Self::Mutate { mutation, .. } => match mutation {
                Mutation::Create { .. } | Mutation::Generate { .. } => Err(Error::Denied),
                Mutation::Patch { values, .. } if !values.metadata_only() => Err(Error::Denied),
                Mutation::Share { grant, .. } if grant.permissions.contains(&Permission::SecretRead) => Err(Error::Denied),
                _ => Ok(()),
            },
            Self::Metadata { fields, .. } if fields.iter().any(|field| field.is_secret()) => Err(Error::Denied),
            Self::Generate { policy, .. } if policy.is_some_and(|policy| !policy.valid()) => Err(Error::Invalid),
            Self::Generate { kind, username, .. } => generation_fields(*kind, username.as_deref()).map(|_| ()),
            Self::Use { usage, .. } if usage.action != PrivateAction::Use => Err(Error::InteractionRequired),
            _ => Ok(()),
        }
    }
}
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum AdminControl {
    ImportSecret { task: Uuid, request: Uuid, kind: CredentialKind, values: SecretInput },
    ReadSecret { task: Uuid, record: Uuid, fields: Fields },
    Status,
    Approve { approval: Box<TaskApproval> },
    RevokeTask { task: Uuid },
    IssueSession { principal: String, tasks: Vec<Uuid>, expires_at: i64 },
    RevokeSession { session: Uuid },
    Audit { #[serde(default)] offset: usize },
    ListTasks { #[serde(default)] offset: usize },
    ListRecords { #[serde(default)] offset: usize },
    ListGrants { #[serde(default)] offset: usize, #[serde(default)] record: Option<Uuid> },
    ListSessions { #[serde(default)] offset: usize },
    Shutdown,
}
enum AdminRequest { Control(AdminControl), Work(WorkRequest) }
impl AdminRequest {
    fn parse(value: Value) -> Result<Self, Error> {
        match value.get("op").and_then(Value::as_str) {
            Some("generate" | "mutate" | "metadata" | "use") =>
                serde_json::from_value(value).map(Self::Work).map_err(|_| Error::Invalid),
            _ => serde_json::from_value(value).map(Self::Control).map_err(|_| Error::Invalid),
        }
    }
}

struct Peer {
    fd: Pollable,
    channel: FramedChannel,
    partial: PartialFrame,
    context: AuthenticatedContext,
    session: Option<Uuid>,
    admin: bool,
    active: bool,
}

struct PendingAdmission {
    fd: Pollable,
    channel: FramedChannel,
    partial: PartialFrame,
    deadline: Instant,
}

fn now() -> i64 { Utc::now().timestamp() }
fn identifier(value: &str) -> bool { !value.trim().is_empty() && value.len() <= 2048 }
fn failure(error: Error) -> Value { json!({"ok": false, "error": error.to_string()}) }
fn serving(now: Instant, deadline: Instant, last_request: Instant, idle: Option<Duration>) -> bool {
    now < deadline && idle.is_none_or(|limit| now.saturating_duration_since(last_request) < limit)
}
fn poll_timeout_ms(
    now: Instant,
    deadline: Instant,
    last_request: Instant,
    idle: Option<Duration>,
    fast: bool,
) -> i32 {
    let cap = if fast { Duration::from_millis(100) } else { Duration::from_secs(1) };
    let mut remaining = deadline.saturating_duration_since(now).min(cap);
    if let Some(limit) = idle {
        let idle_remaining = limit.saturating_sub(now.saturating_duration_since(last_request));
        remaining = remaining.min(idle_remaining);
    }
    if remaining.is_zero() { return 0; }
    i32::try_from(remaining.as_millis()).unwrap_or(i32::MAX).max(1)
}
fn audit_page(events: Vec<AuditEvent>, offset: usize) -> Result<Value, Error> {
    let items = events.into_iter()
        .map(serde_json::to_value)
        .collect::<Result<Vec<Value>, _>>()
        .map_err(|_| Error::Invalid)?;
    crate::agent::bounded_page("events", items, offset)
}
fn attach_runtime(mut status: Value, sessions: &Sessions, now_ts: i64, deadline_secs: u64) -> Value {
    let (live, pending) = sessions.census(now_ts);
    if let Some(object) = status.as_object_mut() {
        object.insert("ok".into(), json!(true));
        object.insert("sessions".into(), json!({"live": live, "pending": pending, "capacity": crate::agent_bridge::CAPACITY}));
        object.insert("deadline_secs".into(), json!(deadline_secs));
    }
    status
}

pub(crate) fn open_fd(fd: Descriptor) -> Result<(), Error> {
    platform::claim(fd).map_err(|_| Error::Invalid)
}

pub(crate) fn read_fd(fd: Descriptor, limit: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    platform::read_descriptor(fd, limit).map_err(|_| Error::Invalid)
}

pub(crate) fn read_secret_text(fd: Descriptor) -> Result<Zeroizing<String>, Error> {
    let mut bytes = read_fd(fd, 4096)?;
    String::from_utf8(std::mem::take(&mut *bytes)).map(Zeroizing::new).map_err(|_| Error::Invalid)
}

pub(crate) fn close_unlisted(keep: &BTreeSet<Descriptor>) -> Result<(), Error> {
    platform::close_unlisted(keep).map_err(|_| Error::Invalid)
}

fn socket(fd: Descriptor) -> Result<Stream, Error> {
    platform::stream_from_descriptor(fd).map_err(|_| Error::Invalid)
}

fn distinct_sockets(fds: impl Iterator<Item = Descriptor>) -> Result<(), Error> {
    platform::distinct_sockets(fds).map_err(|_| Error::Invalid)
}

fn reject_socket_alias(fd: Descriptor, others: &[Descriptor]) -> Result<(), Error> {
    platform::reject_socket_alias(fd, others).map_err(|_| Error::Invalid)
}

fn peer(fd: Descriptor, context: AuthenticatedContext, admin: bool) -> Result<Peer, Error> {
    let stream = socket(fd)?;
    let raw = Pollable::of(&stream);
    let channel = FramedChannel::new(stream, PEER_TIMEOUT, PEER_TIMEOUT)
        .map_err(|_| Error::Invalid)?;
    Ok(Peer { fd: raw, channel, partial: PartialFrame::new(), context, session: None, admin, active: true })
}

fn work(owner: &mut DurableVault, ctx: &AuthenticatedContext, request: WorkRequest,
    destinations: &[Destination]) -> Result<Value, Error> {
    request.validate_agent()?;
    match request {
        WorkRequest::Generate { task, request, kind, username, policy } => {
            let receipt = owner.mutate(ctx, task, request, Mutation::Generate { kind, username, policy }, now())?;
            Ok(json!({"ok": true, "receipt": receipt}))
        }
        WorkRequest::Mutate { task, request, mutation } => {
            let receipt = owner.mutate(ctx, task, request, mutation, now())?;
            Ok(json!({"ok": true, "receipt": receipt}))
        }
        WorkRequest::Metadata { task, record, fields } => {
            let metadata = owner.metadata(ctx, task, record, fields, now())?;
            Ok(json!({"ok": true, "revision": metadata.revision, "signup": metadata.signup, "fields": metadata.fields}))
        }
        WorkRequest::Use { task, usage } => {
            let destination = destinations.iter().find(|destination| destination.id == usage.destination)
                .ok_or(Error::Denied)?;
            if usage.fields != destination.fields() { return Err(Error::Denied); }
            owner.validate_consumer(ctx, task, &destination.service, &destination.origin, now())?;
            let prepared = PreparedHttps::prepare(destination)?;
            let receipt = owner.use_secret(ctx, task, usage, &mut now, move |values| prepared.deliver(values))?;
            Ok(json!({"ok": true, "receipt": receipt}))
        }
    }
}

fn admin(owner: &mut DurableVault, ctx: &AuthenticatedContext, request: AdminRequest,
    sessions: &mut Sessions, destinations: &[Destination], deadline: Instant) -> Result<(Value, bool), Error> {
    match request {
        // Human-issued grants may include SecretRead, and human-issued patches may
        // update secret fields. The core still checks the human task's scope;
        // workload peers always pass validate_agent below.
        AdminRequest::Work(WorkRequest::Mutate {
            task,
            request,
            mutation: mutation @ (Mutation::Share { .. } | Mutation::Patch { .. }),
        }) => {
            let receipt = owner.mutate(ctx, task, request, mutation, now())?;
            Ok((json!({"ok": true, "receipt": receipt}), false))
        }
        AdminRequest::Work(request) => Ok((work(owner, ctx, request, destinations)?, false)),
        AdminRequest::Control(control) => match control {
            AdminControl::ImportSecret { task, request, kind, values } => {
                let receipt = owner.import_for_task(ctx, task, request, kind, values, now())?;
                Ok((json!({"ok": true, "receipt": receipt}), false))
            }
            AdminControl::ReadSecret { task, record, fields } => {
                let disclosure = owner.read_for_task(ctx, task, record, fields, now())?;
                Ok((json!({"ok": true, "permission": "secret.read", "fields": disclosure.expose()}), false))
            }
            AdminControl::Status => {
                let secs = deadline.saturating_duration_since(Instant::now()).as_secs();
                let status = owner.operational_status(ctx)?;
                let clock_now = owner.session_clock(now()).unwrap_or_else(|_| now());
                Ok((attach_runtime(status, sessions, clock_now, secs), false))
            }
            AdminControl::Shutdown => Ok((json!({"ok": true}), true)),
            AdminControl::Approve { approval } => {
                owner.approve_task(ctx, *approval, now())?;
                Ok((json!({"ok": true}), false))
            }
            AdminControl::RevokeTask { task } => {
                owner.revoke_task(ctx, task, now())?;
                Ok((json!({"ok": true}), false))
            }
            AdminControl::IssueSession { principal, tasks, expires_at } => {
                let current = owner.enforce_session_clock(now())?;
                let issued = sessions.issue(principal, tasks, expires_at, current, |ids, who| {
                    owner.validate_session_tasks(ctx, who, ids, current)
                })?;
                Ok((issued, false))
            }
            AdminControl::RevokeSession { session } => {
                sessions.revoke(session);
                Ok((json!({"ok":true}), false))
            }
            AdminControl::ListTasks { offset } => Ok((owner.list_tasks(ctx, offset)?, false)),
            AdminControl::ListRecords { offset } => Ok((owner.list_records(ctx, offset)?, false)),
            AdminControl::ListGrants { offset, record } => Ok((owner.list_grants(ctx, offset, record)?, false)),
            AdminControl::ListSessions { offset } =>
                Ok((sessions.list(ctx.owner(), ctx.workspace(), offset)?, false)),
            AdminControl::Audit { offset } => Ok((audit_page(owner.audit_events(ctx)?, offset)?, false)),
        },
    }
}

/// This is a trusted supervisor protocol, not authentication of arbitrary same-UID callers.
/// The supervisor must close transferred endpoint duplicates and provide private stdout/stderr.
pub(crate) fn harden() -> Result<(), Error> {
    platform::harden().map_err(|error| match error.kind() {
        std::io::ErrorKind::Unsupported => Error::Unsupported,
        _ => Error::Invalid,
    })
}

pub(crate) fn run(options: RunOptions) -> Result<(), Error> {
    harden()?;
    let mut keep = BTreeSet::new();
    for fd in [options.seed_fd, options.config_fd, options.admin_fd] {
        open_fd(fd)?;
        if !keep.insert(fd) { return Err(Error::Invalid); }
    }
    // Text inputs must never be sockets or aliases of each other or the admin socket.
    reject_socket_alias(options.config_fd, &[options.admin_fd, options.seed_fd])?;
    reject_socket_alias(options.seed_fd, &[options.admin_fd, options.config_fd])?;
    let config_bytes = read_fd(options.config_fd, 65536)?;
    let config: SupervisorConfig = serde_json::from_value(strict_json(&config_bytes).map_err(|_| Error::Invalid)?)
        .map_err(|_| Error::Invalid)?;
    if !identifier(&config.owner) || !identifier(&config.workspace) || !identifier(&config.admin_principal)
        || (config.peers.is_empty() && options.bridge_socket.is_none()) || config.peers.len() > 16 {
        return Err(Error::Invalid);
    }
    let (lifetime, idle_secs) = config.lifetimes()?;
    if config.destinations.len() > 16 { return Err(Error::Invalid); }
    let mut destination_ids = BTreeSet::new();
    for destination in &config.destinations {
        destination.validate()?;
        if !destination_ids.insert(&destination.id) { return Err(Error::Invalid); }
    }
    let mut principals = BTreeSet::from([config.admin_principal.clone()]);
    for p in &config.peers {
        open_fd(p.fd)?;
        if !identifier(&p.principal) || !principals.insert(p.principal.clone()) || !keep.insert(p.fd) {
            return Err(Error::Invalid);
        }
    }
    distinct_sockets(std::iter::once(options.admin_fd).chain(config.peers.iter().map(|p| p.fd)))?;
    let socket_fds: Vec<Descriptor> = std::iter::once(options.admin_fd)
        .chain(config.peers.iter().map(|p| p.fd)).collect();
    reject_socket_alias(options.seed_fd, &socket_fds)?;
    reject_socket_alias(options.config_fd, &socket_fds)?;
    close_unlisted(&keep)?;
    let listener = options.bridge_socket.as_ref().map(|path| Listener::bind(path)).transpose()?;
    let session_admin = config.admin_principal.clone();
    let admin_ctx = AuthenticatedContext::from_authenticated_admin(config.owner.clone(), config.admin_principal, config.workspace.clone());
    let mut peers = vec![peer(options.admin_fd, admin_ctx, true)?];
    for p in config.peers {
        let ctx = AuthenticatedContext::from_authenticated_peer(config.owner.clone(), p.principal, config.workspace.clone());
        peers.push(peer(p.fd, ctx, false)?);
    }
    let seed = read_secret_text(options.seed_fd)?;
    let owner = if options.create { DurableVault::create(&options.directory, &seed)? }
        else { DurableVault::open(&options.directory, &seed)? };
    drop(seed);
    let deadline = Instant::now().checked_add(Duration::from_secs(lifetime)).ok_or(Error::Invalid)?;
    let session_clock_start = owner.session_clock(now()).unwrap_or_else(|_| now());
    let session_deadline = session_clock_start.checked_add(i64::try_from(lifetime).map_err(|_| Error::Invalid)?).ok_or(Error::Invalid)?;
    let sessions = Sessions::new(config.owner, config.workspace, session_admin, options.bridge_socket, session_deadline);
    let broker = Broker {
        owner,
        sessions,
        peers,
        pending: Vec::new(),
        listener,
        destinations: config.destinations,
        deadline,
        last_request: Instant::now(),
        idle: idle_secs.map(Duration::from_secs),
    };
    broker.serve()
}

struct Broker {
    owner: DurableVault,
    sessions: Sessions,
    peers: Vec<Peer>,
    pending: Vec<PendingAdmission>,
    listener: Option<Listener>,
    destinations: Vec<Destination>,
    deadline: Instant,
    last_request: Instant,
    idle: Option<Duration>,
}

impl Broker {
    fn serve(self) -> Result<(), Error> {
        let Broker {
            mut owner, mut sessions, mut peers, mut pending,
            listener, destinations, deadline, mut last_request, idle,
        } = self;
    loop {
        let loop_now = Instant::now();
        if !serving(loop_now, deadline, last_request, idle) { return Ok(()); }
        let clock_state = owner.session_clock(now());
        if clock_state.is_err() {
            pending.clear();
        } else {
            pending.retain(|entry| entry.deadline > loop_now);
        }
        for p in &mut peers {
            if p.session.is_some_and(|id| clock_state.is_ok_and(|effective| !sessions.live(id, effective))) {
                p.active = false;
            }
            if p.active && p.channel.check_deadline(&p.partial).is_err() {
                p.active = false;
                if p.admin { return Err(Error::InteractionRequired); }
            }
        }
        peers.retain(|p| {
            if !p.active { if let Some(id) = p.session { sessions.revoke(id); } }
            p.active
        });
        let peer_count = peers.len();
        let pending_count = pending.len();
        let listener_fd = if pending_count < crate::agent_bridge::CAPACITY {
            listener.as_ref().map(|l| Pollable::listener(&l.socket))
        } else {
            None
        };
        let mut polls = Vec::with_capacity(peer_count + pending_count + usize::from(listener_fd.is_some()));
        for p in &peers {
            polls.push(Interest::read(p.active.then_some(p.fd)));
        }
        for entry in &pending {
            polls.push(Interest::read(Some(entry.fd)));
        }
        if let Some(fd) = listener_fd {
            polls.push(Interest::read(Some(fd)));
        }
        let fast = !pending.is_empty() || peers.iter().any(|p| p.partial.in_progress());
        let timeout_ms = poll_timeout_ms(Instant::now(), deadline, last_request, idle, fast);
        if let Err(error) = platform::wait(&mut polls, timeout_ms) {
            if error.kind() == std::io::ErrorKind::Interrupted { continue; }
            return Err(Error::InteractionRequired);
        }
        let peer_polls = &polls[..peer_count];
        let pending_polls = &polls[peer_count..peer_count + pending_count];
        let listener_ready = listener_fd.is_some()
            && polls.get(peer_count + pending_count).is_some_and(Interest::readable);
        for (p, readiness) in peers.iter_mut().zip(peer_polls) {
            if Instant::now() >= deadline { return Ok(()); }
            if !p.active || !readiness.signaled() { continue; }
            let clock_state = owner.session_clock(now());
            if p.session.is_some_and(|id| clock_state.is_ok_and(|effective| !sessions.live(id, effective))) {
                p.active = false;
                continue;
            }
            let value = match p.channel.try_receive(&mut p.partial) {
                Ok(Some(value)) => { last_request = Instant::now(); value }
                Ok(None) => continue,
                Err(_) => {
                    p.active = false;
                    if p.admin { return Err(Error::InteractionRequired); }
                    continue;
                }
            };
            if Instant::now() >= deadline { return Ok(()); }
            let value = ZeroizingValue(value);
            let ctx = &p.context;
            let result = if p.admin {
                AdminRequest::parse((*value).clone())
                    .and_then(|r| admin(&mut owner, ctx, r, &mut sessions, &destinations, deadline))
            } else {
                match owner.enforce_session_clock(now()) {
                    Err(clock_err) => Err(clock_err),
                    Ok(effective) => serde_json::from_value::<WorkRequest>((*value).clone()).map_err(|_| Error::Invalid)
                        .and_then(|r| {
                            if p.session.is_some_and(|id| !sessions.permits(id, r.task(), effective)) {
                                return Err(Error::Denied);
                            }
                            work(&mut owner, ctx, r, &destinations)
                        }).map(|v| (v, false)),
                }
            };
            let (response, stop) = result.unwrap_or_else(|error| (failure(error), false));
            // Local response rejection must not poison an otherwise healthy capability.
            let response = if fits_frame(&response) { response } else { failure(Error::Capacity) };
            let response = ZeroizingValue(response);
            if p.channel.send(&response).is_err() {
                p.active = false;
                if p.admin && !stop { return Err(Error::InteractionRequired); }
            }
            if stop { return Ok(()); }
        }
        let mut remaining_pending = Vec::with_capacity(pending.len());
        let pending_now = Instant::now();
        for (mut entry, readiness) in pending.into_iter().zip(pending_polls) {
            if Instant::now() >= deadline { return Ok(()); }
            if entry.deadline <= pending_now { continue; }
            if !readiness.signaled() {
                if entry.channel.check_deadline(&entry.partial).is_ok() {
                    remaining_pending.push(entry);
                }
                continue;
            }
            match entry.channel.try_receive(&mut entry.partial) {
                Ok(None) => {
                    if entry.deadline > Instant::now() && entry.channel.check_deadline(&entry.partial).is_ok() {
                        remaining_pending.push(entry);
                    }
                }
                Ok(Some(value)) => {
                    match owner.enforce_session_clock(now()) {
                        Ok(effective) => {
                            if let Ok((id, context, mut channel)) = sessions.complete_admit(entry.channel, value, effective) {
                                last_request = Instant::now();
                                if channel.set_timeouts(PEER_TIMEOUT, PEER_TIMEOUT).is_err() {
                                    sessions.revoke(id);
                                    continue;
                                }
                                peers.push(Peer {
                                    fd: entry.fd,
                                    channel,
                                    partial: PartialFrame::new(),
                                    context,
                                    session: Some(id),
                                    admin: false,
                                    active: true,
                                });
                            }
                        }
                        Err(_) => {
                            let _ = entry.channel.send(&json!({"ok":false,"error":"access denied"}));
                        }
                    }
                }
                Err(_) => {}
            }
        }
        pending = remaining_pending;
        if let Some(listener) = listener.as_ref().filter(|_| listener_ready) {
            while pending.len() < crate::agent_bridge::CAPACITY {
                if Instant::now() >= deadline { return Ok(()); }
                match listener.socket.accept() {
                    Ok(stream) => {
                        let fd = Pollable::of(&stream);
                        if platform::claim_stream(&stream).is_err()
                            || check_uid(&stream).is_err()
                            || owner.enforce_session_clock(now()).is_err()
                        {
                            drop(stream);
                            continue;
                        }
                        let Ok(channel) = FramedChannel::new(
                            stream,
                            ADMISSION_TIMEOUT,
                            ADMISSION_TIMEOUT,
                        ) else {
                            continue;
                        };
                        let Some(entry_deadline) = Instant::now().checked_add(ADMISSION_TIMEOUT) else {
                            continue;
                        };
                        pending.push(PendingAdmission {
                            fd,
                            channel,
                            partial: PartialFrame::new(),
                            deadline: entry_deadline,
                        });
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }
    }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn request(mut value: Value) -> WorkRequest {
        value["task"] = json!(Uuid::from_u128(1));
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn raw_workloads_cannot_cross_the_plaintext_or_grant_boundary() {
        let id = Uuid::from_u128(2);
        assert!(serde_json::from_value::<WorkRequest>(json!({"op":"read", "task":id,
            "record":id,"fields":["Password"]})).is_err());
        for value in [
            json!({"op":"metadata","record":id,"fields":["Password"]}),
            json!({"op":"metadata","record":id,"fields":["ApiKey"]}),
            json!({"op":"mutate","request":id,"mutation":{"Create":{"kind":"ApiKey","values":{"ApiKey":"synthetic"}}}}),
            json!({"op":"mutate","request":id,"mutation":{"Generate":{"kind":"ApiKey","username":null}}}),
            json!({"op":"mutate","request":id,"mutation":{"Patch":{"record":id,"expected":1,"values":{"Label":"allowed","Password":"synthetic"}}}}),
            json!({"op":"mutate","request":id,"mutation":{"Share":{"record":id,"expected":1,"grant":{
                "recipient":"peer","fields":["Password"],"permissions":["SecretUse","SecretRead"],
                "destinations":["fixture"],"expires_at":100,"follow_active":false}}}}),
        ] {
            assert_eq!(request(value).validate_agent(), Err(Error::Denied));
        }
        for action in ["Register", "Login"] {
            assert_eq!(request(json!({"op":"use","usage":{"request":id,"record":id,"fields":["Username","Password"],
                "destination":"fixture","action":action}})).validate_agent(), Err(Error::InteractionRequired));
        }
        for value in [
            json!({"op":"metadata","record":id,"fields":["Username","Label","Notes"]}),
            json!({"op":"mutate","request":id,"mutation":{"Patch":{"record":id,"expected":1,"values":{"Label":"allowed","Username":"allowed","Notes":"allowed"}}}}),
            json!({"op":"mutate","request":id,"mutation":{"Share":{"record":id,"expected":1,"grant":{
                "recipient":"peer","fields":["Password"],"permissions":["SecretUse"],
                "destinations":["fixture"],"expires_at":100,"follow_active":false}}}}),
        ] {
            assert_eq!(request(value).validate_agent(), Ok(()));
        }
    }

    #[test]
    fn generation_wire_requires_kind_appropriate_nonsecret_input() {
        let id = Uuid::from_u128(2);
        for value in [
            json!({"op":"generate","request":id,"kind":"Login","username":"synthetic-user"}),
            json!({"op":"generate","request":id,"kind":"ApiKey"}),
        ] {
            let request = request(value);
            assert_eq!(request.task(), Uuid::from_u128(1));
            assert_eq!(request.validate_agent(), Ok(()));
        }
        for value in [
            json!({"op":"generate","request":id,"kind":"Login"}),
            json!({"op":"generate","request":id,"kind":"Login","username":""}),
            json!({"op":"generate","request":id,"kind":"ApiKey","username":"not-absent"}),
            json!({"op":"generate","request":id,"kind":"ApiKey","policy":{"length":15,"symbols":false,"require_classes":false}}),
            json!({"op":"generate","request":id,"kind":"ApiKey","policy":{"length":129,"symbols":true,"require_classes":true}}),
        ] {
            assert_eq!(request(value).validate_agent(), Err(Error::Invalid));
        }
        let specified = request(json!({"op":"generate","request":id,"kind":"Login","username":"synthetic-user",
            "policy":{"length":32,"symbols":true,"require_classes":true}}));
        assert_eq!(specified.validate_agent(), Ok(()));
        assert!(serde_json::from_value::<WorkRequest>(json!({"op":"generate","task":id,"request":id,"kind":"ApiKey",
            "policy":{"length":32,"symbols":false,"require_classes":false,"extra":true}})).is_err());
    }

    #[test]
    fn private_admin_operations_have_no_workload_or_fallthrough_route() {
        let id = Uuid::from_u128(1);
        for value in [
            json!({"op":"import_secret","task":id,"request":id,"kind":"ApiKey","values":{"ApiKey":"synthetic"}}),
            json!({"op":"read_secret","task":id,"record":id,"fields":["ApiKey"]}),
        ] {
            assert!(serde_json::from_value::<WorkRequest>(value.clone()).is_err());
            assert!(matches!(AdminRequest::parse(value.clone()), Ok(AdminRequest::Control(_))));
            let mut forged = value;
            forged["admin"] = json!(true);
            assert!(AdminRequest::parse(forged).is_err());
        }
        assert!(AdminRequest::parse(json!({"op":"read_secret","task":id,"record":id,"fields":["ApiKey"],"mutation":{}})).is_err());
    }

    #[test]
    fn identifiers_reject_whitespace_only_values() {
        for bad in ["", " ", "   ", "\t\n", " \u{a0}"] {
            assert!(!identifier(bad), "{bad:?}");
        }
        assert!(identifier("agent"));
        assert!(identifier(" padded "));
        assert!(identifier(&"a".repeat(2048)));
        assert!(!identifier(&"a".repeat(2049)));
    }

    fn base_config() -> Value {
        json!({"owner":"user","workspace":"project","admin_principal":"human","peers":[]})
    }
    fn parsed(value: Value) -> Result<SupervisorConfig, Error> {
        serde_json::from_value(value).map_err(|_| Error::Invalid)
    }

    #[test]
    fn lifetime_bounds_default_to_five_minutes_and_reject_out_of_range() {
        let config = parsed(base_config()).unwrap();
        assert_eq!(config.lifetimes().unwrap(), (DEFAULT_LIFETIME_SECS, None));
        let mut explicit = base_config();
        explicit["max_lifetime_secs"] = json!(86_400);
        explicit["idle_timeout_secs"] = json!(60);
        assert_eq!(parsed(explicit).unwrap().lifetimes().unwrap(), (86_400, Some(60)));
        let mut idle_null = base_config();
        idle_null["idle_timeout_secs"] = Value::Null;
        assert_eq!(parsed(idle_null).unwrap().lifetimes().unwrap(), (300, None));
        for bad in [0u64, 59, 86_401] {
            let mut value = base_config();
            value["max_lifetime_secs"] = json!(bad);
            assert_eq!(parsed(value.clone()).unwrap().lifetimes().unwrap_err(), Error::Invalid);
            value = base_config();
            value["max_lifetime_secs"] = json!(86_400);
            value["idle_timeout_secs"] = json!(bad);
            assert_eq!(parsed(value).unwrap().lifetimes().unwrap_err(), Error::Invalid);
        }
        let mut longer_idle = base_config();
        longer_idle["max_lifetime_secs"] = json!(300);
        longer_idle["idle_timeout_secs"] = json!(301);
        assert_eq!(parsed(longer_idle).unwrap().lifetimes().unwrap_err(), Error::Invalid);
        let mut unknown = base_config();
        unknown["max_lifetime"] = json!(300);
        assert!(parsed(unknown).is_err());
        let start = Instant::now();
        let deadline = start + Duration::from_secs(300);
        assert!(serving(start, deadline, start, None));
        assert!(!serving(deadline, deadline, start, None));
        let idle = Some(Duration::from_secs(60));
        assert!(serving(start + Duration::from_secs(59), deadline, start, idle));
        assert!(!serving(start + Duration::from_secs(60), deadline, start, idle));
        assert!(serving(start + Duration::from_secs(60), deadline, start + Duration::from_secs(30), idle));
    }

    #[test]
    fn status_adds_session_counts_without_the_attachment_token() {
        let mut sessions = Sessions::new("owner".into(), "project".into(), "human".into(),
            Some("/private/bridge.sock".into()), 400);
        let task = Uuid::new_v4();
        let issued = sessions.issue("agent".into(), vec![task], 200, 100, |_, _| Ok(())).unwrap();
        let token = issued["session"]["token"].as_str().unwrap().to_owned();
        let status = attach_runtime(json!({"tasks":{"count":0,"capacity":10000},"frozen":false,"clock_frozen":false}),
            &sessions, 100, 250);
        let encoded = serde_json::to_string(&status).unwrap();
        assert!(!encoded.contains(&token));
        assert_eq!(status["ok"], true);
        assert_eq!(status["deadline_secs"], 250);
        assert_eq!(status["frozen"], false);
        assert_eq!(status["sessions"], json!({"live": 0, "pending": 1, "capacity": 32}));
        assert!(matches!(AdminRequest::parse(json!({"op":"list_tasks"})),
            Ok(AdminRequest::Control(AdminControl::ListTasks { offset: 0 }))));
        assert!(matches!(AdminRequest::parse(json!({"op":"list_records","offset":4})),
            Ok(AdminRequest::Control(AdminControl::ListRecords { offset: 4 }))));
        assert!(matches!(AdminRequest::parse(json!({"op":"list_sessions"})),
            Ok(AdminRequest::Control(AdminControl::ListSessions { offset: 0 }))));
        let record = Uuid::nil();
        assert!(matches!(AdminRequest::parse(json!({"op":"list_grants","offset":2,"record":record})),
            Ok(AdminRequest::Control(AdminControl::ListGrants { offset: 2, record: Some(id) })) if id == record));
        assert!(AdminRequest::parse(json!({"op":"list_tasks","limit":1})).is_err());
        assert!(AdminRequest::parse(json!({"op":"list_grants","record":"not-a-uuid"})).is_err());
        assert!(AdminRequest::parse(json!({"op":"list_sessions","token":"synthetic-token"})).is_err());
    }

    #[test]
    fn audit_pagination_uses_bounded_page_within_frame_limit() {
        let events: Vec<_> = (0..60usize).map(|index| AuditEvent {
            task: Uuid::from_u128(1),
            record: Uuid::from_u128(2),
            request: Some(Uuid::from_u128(index as u128 + 10)),
            action: crate::agent::AuditAction::Mutation,
            at: 100 + index as i64,
            principal: "p".repeat(1500),
        }).collect();
        let mut offset = 0usize;
        let mut seen = 0usize;
        let mut pages = 0usize;
        loop {
            let page = audit_page(events.clone(), offset).unwrap();
            assert_eq!(page["ok"], true);
            assert_eq!(page["total"], 60);
            assert!(fits_frame(&page));
            let batch = page["events"].as_array().unwrap();
            assert!(!batch.is_empty());
            if offset == 0 {
                assert!(batch.len() < 60);
                assert_eq!(page["has_more"], true);
            }
            seen += batch.len();
            pages += 1;
            if page["has_more"] != true { break; }
            offset += batch.len();
        }
        assert_eq!(seen, 60);
        assert!(pages >= 2);
        let tail = audit_page(events, 60).unwrap();
        assert_eq!(tail["ok"], true);
        assert_eq!(tail["total"], 60);
        assert_eq!(tail["has_more"], false);
        assert!(tail["events"].as_array().unwrap().is_empty());
    }

    struct SpawnedBroker {
        handle: std::thread::JoinHandle<Result<(), Error>>,
        admin: FramedChannel,
        socket_path: PathBuf,
        task_id: Uuid,
        dir: tempfile::TempDir,
        issued: Option<Value>,
    }

    fn spawn_broker(approve_at: i64, preissue: bool) -> SpawnedBroker {
        let dir = platform::fixture::private_directory();
        let seed = crate::crypto::generate_mnemonic().unwrap();
        let mut owner = DurableVault::create(dir.path(), &seed).unwrap();
        let admin_ctx = AuthenticatedContext::from_authenticated_admin(
            "owner".into(), "human".into(), "project".into());
        let task = TaskApproval {
            id: Uuid::new_v4(),
            owner: "owner".into(),
            principal: "agent".into(),
            workspace: "project".into(),
            service: "svc".into(),
            origin: "https://svc.example.invalid".into(),
            fields: [Field::Label, Field::Username, Field::Password, Field::ApiKey].into_iter().collect(),
            permissions: [Permission::MetadataRead, Permission::SecretWrite].into_iter().collect(),
            destinations: BTreeSet::new(),
            expires_at: approve_at + 3600,
            share: None,
        };
        let task_id = task.id;
        owner.approve_task(&admin_ctx, task, approve_at).unwrap();
        let socket_path = dir.path().join("bridge.sock");
        let listener = Listener::bind(&socket_path).unwrap();
        let (broker_end, client_end) = platform::fixture::stream_pair();
        let admin_peer = Peer {
            fd: Pollable::of(&broker_end),
            channel: FramedChannel::new(broker_end, PEER_TIMEOUT, PEER_TIMEOUT).unwrap(),
            partial: PartialFrame::new(),
            context: admin_ctx,
            session: None,
            admin: true,
            active: true,
        };
        let mut sessions = Sessions::new("owner".into(), "project".into(), "human".into(),
            Some(socket_path.clone()), approve_at + 3600);
        let issued = if preissue {
            Some(sessions.issue("agent".into(), vec![task_id], approve_at + 600, approve_at, |_, _| Ok(())).unwrap())
        } else {
            None
        };
        let broker = Broker {
            owner,
            sessions,
            peers: vec![admin_peer],
            pending: Vec::new(),
            listener: Some(listener),
            destinations: Vec::new(),
            deadline: Instant::now() + Duration::from_secs(60),
            last_request: Instant::now(),
            idle: None,
        };
        let handle = std::thread::spawn(move || broker.serve());
        let admin = FramedChannel::new(client_end, Duration::from_secs(5), Duration::from_secs(5)).unwrap();
        SpawnedBroker { handle, admin, socket_path, task_id, dir, issued }
    }

    fn admin_request(client: &mut FramedChannel, value: Value) -> Value {
        client.send(&value).unwrap();
        client.receive().unwrap()
    }

    fn write_session_file(dir: &tempfile::TempDir, issued: &Value) -> PathBuf {
        let session = &issued["session"];
        let path = dir.path().join("session.json");
        let file = json!({"id": session["id"], "socket": session["socket"],
            "token": session["token"], "expires_at": session["expires_at"]});
        std::fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
        platform::fixture::set_mode(&path, 0o600);
        path
    }

    #[test]
    fn broker_serve_bridge_session_revoke_evicts_peer_then_shutdown_exits_ok() {
        let spawned = spawn_broker(now(), false);
        let (handle, mut admin_client, task_id, dir) = (spawned.handle, spawned.admin, spawned.task_id, spawned.dir);
        let issued = admin_request(&mut admin_client, json!({
            "op": "issue_session", "principal": "agent", "tasks": [task_id], "expires_at": now() + 600 }));
        assert_eq!(issued["ok"], true, "{issued}");
        let session_id: Uuid = serde_json::from_value(issued["session"]["id"].clone()).unwrap();
        let session_path = write_session_file(&dir, &issued);
        let (mut bridge, _) = crate::agent_bridge::connect(&session_path, now()).unwrap();
        let generate = |request: Uuid| json!({"op": "generate", "task": task_id, "request": request, "kind": "ApiKey"});
        bridge.send(&generate(Uuid::new_v4())).unwrap();
        let response = bridge.receive().unwrap();
        assert_eq!(response["ok"], true, "{response}");
        assert!(response["receipt"]["record"].is_string());

        let revoked = admin_request(&mut admin_client, json!({"op": "revoke_session", "session": session_id}));
        assert_eq!(revoked["ok"], true, "{revoked}");
        let mut evicted = false;
        for _ in 0..50 {
            if bridge.send(&generate(Uuid::new_v4())).is_err() { evicted = true; break; }
            match bridge.receive() {
                Ok(response) if response["ok"] == true => std::thread::sleep(Duration::from_millis(20)),
                Ok(_) => { evicted = true; break; }
                Err(_) => { evicted = true; break; }
            }
        }
        assert!(evicted, "revoked bridge peer was not evicted");

        let shutdown = admin_request(&mut admin_client, json!({"op": "shutdown"}));
        assert_eq!(shutdown["ok"], true);
        assert_eq!(handle.join().unwrap(), Ok(()));
    }

    #[test]
    fn broker_serve_stalled_admission_is_evicted_without_blocking_admin() {
        let spawned = spawn_broker(now(), false);
        let (handle, mut admin_client, socket_path, dir) = (spawned.handle, spawned.admin, spawned.socket_path, spawned.dir);
        let status = admin_request(&mut admin_client, json!({"op": "status"}));
        assert_eq!(status["ok"], true, "{status}");

        let raw = std::os::unix::net::UnixStream::connect(&socket_path).unwrap();
        let mut stalled = FramedChannel::new(raw, Duration::from_secs(5), Duration::from_secs(5)).unwrap();
        std::thread::sleep(Duration::from_millis(1_700));

        let status = admin_request(&mut admin_client, json!({"op": "status"}));
        assert_eq!(status["ok"], true, "{status}");
        let attempt = stalled.send(&json!({"op": "attach", "token": "0".repeat(64)}));
        assert!(attempt.is_err() || stalled.receive().is_err(), "stalled admission was not evicted");

        let shutdown = admin_request(&mut admin_client, json!({"op": "shutdown"}));
        assert_eq!(shutdown["ok"], true);
        assert_eq!(handle.join().unwrap(), Ok(()));
        drop(dir);
    }

    #[test]
    fn broker_serve_admin_disconnect_returns_interaction_required() {
        let spawned = spawn_broker(now(), false);
        let (handle, admin_client, dir) = (spawned.handle, spawned.admin, spawned.dir);
        drop(admin_client);
        assert_eq!(handle.join().unwrap(), Err(Error::InteractionRequired));
        drop(dir);
    }

    #[test]
    fn broker_serve_clock_rollback_during_admission_latches_clock_frozen() {
        let future = now() + 100;
        let spawned = spawn_broker(future, true);
        let (handle, mut admin_client, dir, issued) = (spawned.handle, spawned.admin, spawned.dir, spawned.issued);
        let session_path = write_session_file(&dir, &issued.unwrap());
        let connected = crate::agent_bridge::connect(&session_path, now());
        assert!(connected.is_err(), "bridge admission must fail on a >5s clock rollback");

        let status = admin_request(&mut admin_client, json!({"op": "status"}));
        assert_eq!(status["clock_frozen"], true, "{status}");
        let shutdown = admin_request(&mut admin_client, json!({"op": "shutdown"}));
        assert_eq!(shutdown["ok"], true);
        assert_eq!(handle.join().unwrap(), Ok(()));
        drop(dir);
    }

    #[test]
    fn admin_can_patch_secret_values_while_workloads_cannot() {
        let dir = platform::fixture::private_directory();
        let seed = crate::crypto::generate_mnemonic().unwrap();
        let mut owner = DurableVault::create(dir.path(), &seed).unwrap();
        let admin_ctx = AuthenticatedContext::from_authenticated_admin(
            "owner".into(), "human".into(), "project".into(),
        );
        let peer_ctx = AuthenticatedContext::from_authenticated_peer(
            "owner".into(), "agent".into(), "project".into(),
        );
        let current = now();
        let human_task = TaskApproval {
            id: Uuid::new_v4(),
            owner: "owner".into(),
            principal: "human".into(),
            workspace: "project".into(),
            service: "svc".into(),
            origin: "https://svc.example.invalid".into(),
            fields: [Field::Label, Field::Username, Field::Password].into_iter().collect(),
            permissions: [Permission::MetadataRead, Permission::SecretRead, Permission::SecretWrite]
                .into_iter().collect(),
            destinations: BTreeSet::new(),
            expires_at: current + 3600,
            share: None,
        };
        let agent_task = TaskApproval {
            id: Uuid::new_v4(),
            principal: "agent".into(),
            ..human_task.clone()
        };
        let human_task_id = human_task.id;
        let agent_task_id = agent_task.id;
        owner.approve_task(&admin_ctx, human_task, current).unwrap();
        owner.approve_task(&admin_ctx, agent_task, current).unwrap();

        let mut sessions = Sessions::new(
            "owner".into(), "project".into(), "human".into(), None, current + 3600,
        );
        let deadline = Instant::now() + Duration::from_secs(60);

        let import_req = AdminRequest::parse(json!({
            "op": "import_secret",
            "task": human_task_id,
            "request": Uuid::new_v4(),
            "kind": "Login",
            "values": {
                "Username": "human-user",
                "Password": "initial-synthetic-password"
            }
        })).unwrap();
        let (imported, stop) = admin(&mut owner, &admin_ctx, import_req, &mut sessions, &[], deadline).unwrap();
        assert!(!stop);
        let record_id: Uuid = serde_json::from_value(imported["receipt"]["record"].clone()).unwrap();

        let admin_patch = AdminRequest::parse(json!({
            "op": "mutate",
            "task": human_task_id,
            "request": Uuid::new_v4(),
            "mutation": {
                "Patch": {
                    "record": record_id,
                    "expected": 1,
                    "values": { "Password": "updated-synthetic-password" }
                }
            }
        })).unwrap();
        let (patched, stop) = admin(&mut owner, &admin_ctx, admin_patch, &mut sessions, &[], deadline).unwrap();
        assert!(!stop);
        assert_eq!(patched["ok"], true);
        assert_eq!(patched["receipt"]["record"], json!(record_id));
        assert_eq!(patched["receipt"]["revision"], 2);

        let read_req = AdminRequest::parse(json!({
            "op": "read_secret",
            "task": human_task_id,
            "record": record_id,
            "fields": ["Password"]
        })).unwrap();
        let (disclosed, stop) = admin(&mut owner, &admin_ctx, read_req, &mut sessions, &[], deadline).unwrap();
        assert!(!stop);
        assert_eq!(disclosed["fields"]["Password"], "updated-synthetic-password");

        let gen_req: WorkRequest = serde_json::from_value(json!({
            "op": "generate",
            "task": agent_task_id,
            "request": Uuid::new_v4(),
            "kind": "Login",
            "username": "agent-user"
        })).unwrap();
        let generated = work(&mut owner, &peer_ctx, gen_req, &[]).unwrap();
        let agent_record_id: Uuid = serde_json::from_value(generated["receipt"]["record"].clone()).unwrap();

        let agent_secret_patch: WorkRequest = serde_json::from_value(json!({
            "op": "mutate",
            "task": agent_task_id,
            "request": Uuid::new_v4(),
            "mutation": {
                "Patch": {
                    "record": agent_record_id,
                    "expected": 1,
                    "values": { "Password": "blocked-synthetic-password" }
                }
            }
        })).unwrap();
        assert_eq!(work(&mut owner, &peer_ctx, agent_secret_patch, &[]), Err(Error::Denied));

        let agent_meta_patch: WorkRequest = serde_json::from_value(json!({
            "op": "mutate",
            "task": agent_task_id,
            "request": Uuid::new_v4(),
            "mutation": {
                "Patch": {
                    "record": agent_record_id,
                    "expected": 1,
                    "values": { "Label": "allowed-label" }
                }
            }
        })).unwrap();
        let meta_reply = work(&mut owner, &peer_ctx, agent_meta_patch, &[]).unwrap();
        assert_eq!(meta_reply["ok"], true);
        assert_eq!(meta_reply["receipt"]["revision"], 2);
    }
}

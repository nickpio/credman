//! Fixed private GET consumer. Only trusted supervisor configuration supplies destinations.
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use serde::Deserialize;
use zeroize::{Zeroize, Zeroizing};

use crate::agent::{DeliveryStatus, Error, Field, Fields};
use crate::platform::{self, Interest, Pollable};

const MAX_CREDENTIAL: usize = 8192;
// Fits the worst-case escaped URL, CA path, and two maximum-sized credentials
// without reallocating a buffer that has held plaintext.
const MAX_CONFIG: usize = 65_536;
const DEFAULT_CONNECT_MS: u64 = 1_000;
const DEFAULT_TOTAL_MS: u64 = 2_500;
const MIN_CONNECT_MS: u64 = 100;
const MAX_CONNECT_MS: u64 = 10_000;
const MIN_TOTAL_MS: u64 = 500;
const MAX_TOTAL_MS: u64 = 30_000;
// Curl is stopped at total plus this margin. The owner admits one request at a
// time, so a long timeout blocks every other request until then.
const WALL_MARGIN_MS: u64 = 1_000;
pub(crate) const MAX_WALL_TIMEOUT: Duration = Duration::from_millis(MAX_TOTAL_MS + WALL_MARGIN_MS);

// No Debug implementations on configuration, credentials, or the private child state.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Destination {
    pub(crate) id: String,
    pub(crate) service: String,
    pub(crate) origin: String,
    pub(crate) path: String,
    pub(crate) auth: Auth,
    pub(crate) ca_file: Option<PathBuf>,
    #[serde(default)]
    pub(crate) timeouts: Timeouts,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct Timeouts {
    #[serde(default = "default_connect_ms")]
    pub(crate) connect_ms: u64,
    #[serde(default = "default_total_ms")]
    pub(crate) total_ms: u64,
}

fn default_connect_ms() -> u64 {
    DEFAULT_CONNECT_MS
}

fn default_total_ms() -> u64 {
    DEFAULT_TOTAL_MS
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect_ms: default_connect_ms(),
            total_ms: default_total_ms(),
        }
    }
}

impl Timeouts {
    fn validate(self) -> Result<(), Error> {
        if (MIN_CONNECT_MS..=MAX_CONNECT_MS).contains(&self.connect_ms)
            && (MIN_TOTAL_MS..=MAX_TOTAL_MS).contains(&self.total_ms)
            && self.connect_ms < self.total_ms
        {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }

    fn wall(self) -> Duration {
        Duration::from_millis(self.total_ms + WALL_MARGIN_MS)
    }
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Auth {
    Basic,
    Bearer,
    Header { name: String },
    Query { param: String },
}

pub(crate) struct PreparedHttps {
    child: Option<Child>,
    input: Option<ChildStdin>,
    output: Option<ChildStdout>,
    prefix: Zeroizing<String>,
    auth: Auth,
    wall_timeout: Duration,
}

impl Destination {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        if self.id.is_empty()
            || self.id.len() > 128
            || !self
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
            || self.service.is_empty()
            || self.service.len() > 2048
            || !self.service.bytes().all(|b| (0x20..=0x7e).contains(&b))
            || !valid_origin(&self.origin)
            || !valid_path(&self.path)
        {
            return Err(Error::Invalid);
        }
        self.timeouts.validate()?;
        self.auth.validate()?;
        if let Some(path) = &self.ca_file {
            validate_ca(path)?;
        }
        Ok(())
    }

    pub(crate) fn fields(&self) -> Fields {
        match self.auth {
            Auth::Basic => [Field::Username, Field::Password].into_iter().collect(),
            Auth::Bearer | Auth::Header { .. } | Auth::Query { .. } => {
                [Field::ApiKey].into_iter().collect()
            }
        }
    }
}

impl Auth {
    fn validate(&self) -> Result<(), Error> {
        let valid = match self {
            Auth::Basic | Auth::Bearer => true,
            Auth::Header { name } => valid_header_name(name),
            Auth::Query { param } => valid_query_param(param),
        };
        if valid {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
}

fn valid_origin(origin: &str) -> bool {
    if origin.len() > 512 || !origin.is_ascii() {
        return false;
    }
    let Some(authority) = origin.strip_prefix("https://") else {
        return false;
    };
    if authority.starts_with('[') {
        return valid_ipv6_authority(authority);
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    if let Some(port) = port {
        if !valid_port(port) {
            return false;
        }
    }
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return host == ip.to_string();
    }
    // Curl accepts alternative numeric/hex/octal IPv4 spellings. Do not treat those as DNS.
    if host.split('.').all(|label| {
        (!label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()))
            || label
                .strip_prefix("0x")
                .or_else(|| label.strip_prefix("0X"))
                .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()))
    }) {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.len() <= 5
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p != 0)
}

fn valid_ipv6_authority(authority: &str) -> bool {
    let Some(rest) = authority.strip_prefix('[') else {
        return false;
    };
    let Some((addr, after)) = rest.split_once(']') else {
        return false;
    };
    // Zone IDs (`%eth0`, `%25eth0`) are not part of the address curl will dial.
    if addr.is_empty() || addr.contains('%') {
        return false;
    }
    let Ok(ip) = addr.parse::<std::net::Ipv6Addr>() else {
        return false;
    };
    // Same rule as IPv4: only the canonical textual form, so curl sees the address we parsed.
    if addr != ip.to_string() {
        return false;
    }
    if after.is_empty() {
        return true;
    }
    let Some(port) = after.strip_prefix(':') else {
        return false;
    };
    valid_port(port)
}

fn valid_path(path: &str) -> bool {
    if path.is_empty() || path.len() > 2048 || !path.starts_with('/') || path.starts_with("//") {
        return false;
    }
    let bytes = path.as_bytes();
    let mut offset = 0;
    while offset < bytes.len() {
        let b = bytes[offset];
        if b == b'%' {
            if offset + 2 >= bytes.len()
                || !bytes[offset + 1..offset + 3]
                    .iter()
                    .all(u8::is_ascii_hexdigit)
            {
                return false;
            }
            offset += 3;
        } else if b.is_ascii_alphanumeric() || b"/-._~!$&'()*+,;=:@".contains(&b) {
            offset += 1;
        } else {
            return false;
        }
    }
    true
}

const CA_BYTES: std::ops::RangeInclusive<u64> = 1..=1_048_576;

fn validate_ca(path: &Path) -> Result<(), Error> {
    let text = path.to_str().ok_or(Error::Invalid)?;
    if !path.is_absolute() || text.len() > 4096 || text.chars().any(char::is_control) {
        return Err(Error::Invalid);
    }
    // Trust the file and its whole path via no-follow handles, not a symlink or replaceable ancestor.
    platform::trusted_file(path, CA_BYTES).map_err(|_| Error::Invalid)
}

impl PreparedHttps {
    /// Call before use_secret. No URL or credentials reach the child until deliver.
    pub(crate) fn prepare(destination: &Destination) -> Result<Self, Error> {
        destination.validate()?;
        let mut prefix = Zeroizing::new(String::with_capacity(MAX_CONFIG));
        append_url(&mut prefix, &destination.origin, &destination.path);
        append_timeouts(&mut prefix, &destination.timeouts);
        if let Some(path) = &destination.ca_file {
            prefix.push_str("cacert = \"");
            push_escaped(&mut prefix, path.to_str().ok_or(Error::Invalid)?);
            prefix.push_str("\"\n");
        }
        let mut command = Command::new(platform::CURL);
        command
            // -q must be first, before even --config, to disable every ambient curlrc.
            .args(["-q", "--config", "-"])
            .args([
                "--silent",
                "--globoff",
                "--path-as-is",
                "--request",
                "GET",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--no-location",
                "--no-location-trusted",
                "--max-redirs",
                "0",
                "--proxy",
                "",
                "--noproxy",
                "*",
                "--no-netrc",
                "--retry",
                "0",
                "--no-insecure",
                "--no-proxy-insecure",
                "--tlsv1.2",
                "--basic",
                "--output",
                platform::NULL_DEVICE,
                "--write-out",
                "%{http_code}",
            ])
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        platform::harden_child(&mut command).map_err(|_| Error::InteractionRequired)?;
        let child = command.spawn().map_err(|_| Error::InteractionRequired)?;
        let mut prepared = Self {
            child: Some(child),
            input: None,
            output: None,
            prefix,
            auth: destination.auth.clone(),
            wall_timeout: destination.timeouts.wall(),
        };
        let child = prepared.child.as_mut().ok_or(Error::InteractionRequired)?;
        prepared.input = child.stdin.take();
        prepared.output = child.stdout.take();
        let input = prepared.input.as_ref().ok_or(Error::InteractionRequired)?;
        platform::nonblocking_cloexec(input).map_err(|_| Error::InteractionRequired)?;
        let output = prepared.output.as_ref().ok_or(Error::InteractionRequired)?;
        platform::nonblocking_cloexec(output).map_err(|_| Error::InteractionRequired)?;
        Ok(prepared)
    }

    /// Trusted final-handoff callback only. Generic HTTP success is not verified login/signup.
    pub(crate) fn deliver(
        mut self,
        values: &BTreeMap<Field, &str>,
    ) -> Result<DeliveryStatus, Error> {
        append_auth(&mut self.prefix, &self.auth, values)?;
        let deadline = Instant::now() + self.wall_timeout;
        let mut sent = 0;
        let mut status_bytes = [0u8; 4];
        let mut received = 0;
        let mut eof = false;
        let mut exit = None;
        loop {
            if Instant::now() >= deadline {
                return Ok(DeliveryStatus::Unknown);
            }
            // Write immediately after validation/escaping, never queue or spawn at handoff.
            if let Some(input) = self.input.as_mut() {
                match input.write(&self.prefix.as_bytes()[sent..]) {
                    Ok(0) => return Ok(DeliveryStatus::Unknown),
                    Ok(count) => sent += count,
                    Err(error) if transient(&error) => {}
                    Err(_) => return Ok(DeliveryStatus::Unknown),
                }
                if sent == self.prefix.len() {
                    self.input.take(); // EOF tells curl it has the complete private configuration.
                    self.prefix.zeroize();
                }
            }
            if !eof {
                let Some(output) = self.output.as_mut() else {
                    return Ok(DeliveryStatus::Unknown);
                };
                match output.read(&mut status_bytes[received..]) {
                    Ok(0) => eof = true,
                    Ok(count) => {
                        received += count;
                        if received == status_bytes.len() {
                            return Ok(DeliveryStatus::Unknown);
                        }
                    }
                    Err(error) if transient(&error) => {}
                    Err(_) => return Ok(DeliveryStatus::Unknown),
                }
            }
            if exit.is_none() {
                exit = match self
                    .child
                    .as_mut()
                    .ok_or(Error::InteractionRequired)?
                    .try_wait()
                {
                    Ok(status) => status,
                    Err(_) => return Ok(DeliveryStatus::Unknown),
                };
            }
            if let Some(status) = exit {
                if eof {
                    self.child.take(); // try_wait already reaped this child.
                    return Ok(map_status(status.success(), &status_bytes[..received]));
                }
            }
            let mut polls = [
                Interest::write(self.input.as_ref().map(Pollable::of)),
                Interest::read(if eof { None } else { self.output.as_ref().map(Pollable::of) }),
            ];
            let wait = deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(25) as i32;
            if platform::wait(&mut polls, wait).is_err_and(|error| error.kind() != io::ErrorKind::Interrupted) {
                return Ok(DeliveryStatus::Unknown);
            }
        }
    }
}

impl Drop for PreparedHttps {
    fn drop(&mut self) {
        self.input.take();
        self.output.take();
        if let Some(mut child) = self.child.take() {
            // SIGKILL, not a graceful shutdown that can wait on a blocked transfer or stdin.
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn transient(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

fn push_escaped(output: &mut String, value: &str) {
    for c in value.chars() {
        if c == '\\' || c == '"' {
            output.push('\\');
        }
        output.push(c);
    }
}

fn append_url(output: &mut String, origin: &str, path: &str) {
    // Bracketed IPv6 is copied verbatim. The child is started with --globoff, so `[]` is not a glob.
    output.push_str("url = \"");
    push_escaped(output, origin);
    push_escaped(output, path);
    output.push_str("\"\n");
}

fn append_timeouts(output: &mut String, timeouts: &Timeouts) {
    output.push_str("connect-timeout = \"");
    output.push_str(&timeout_seconds(timeouts.connect_ms));
    output.push_str("\"\nmax-time = \"");
    output.push_str(&timeout_seconds(timeouts.total_ms));
    output.push_str("\"\n");
}

fn timeout_seconds(ms: u64) -> String {
    let whole = ms / 1000;
    let frac = ms % 1000;
    if frac == 0 {
        format!("{whole}")
    } else {
        format!("{whole}.{frac:03}")
            .trim_end_matches('0')
            .to_string()
    }
}

fn is_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn valid_header_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=128).contains(&bytes.len()) && bytes.iter().copied().all(is_tchar) && !denied_header(bytes)
}

fn denied_header(name: &[u8]) -> bool {
    const DENIED: &[&[u8]] = &[
        b"host",
        b"content-length",
        b"transfer-encoding",
        b"connection",
        b"cookie",
        b"set-cookie",
        b"keep-alive",
        b"te",
        b"trailer",
        b"upgrade",
        b"expect",
    ];
    (name.len() >= 6 && name[..6].eq_ignore_ascii_case(b"proxy-"))
        || DENIED
            .iter()
            .any(|denied| name.eq_ignore_ascii_case(denied))
}

fn valid_query_param(param: &str) -> bool {
    let bytes = param.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_' | b'.'))
}

fn valid_private_ascii(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_CREDENTIAL
        && value.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

fn valid_basic(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_CREDENTIAL && !value.chars().any(char::is_control)
}

fn valid_bearer(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_CREDENTIAL {
        return false;
    }
    let token = value.trim_end_matches('=');
    !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b))
}

fn append_auth(
    output: &mut String,
    auth: &Auth,
    values: &BTreeMap<Field, &str>,
) -> Result<(), Error> {
    match auth {
        Auth::Basic => {
            if values.len() != 2 {
                return Err(Error::Invalid);
            }
            let username = values.get(&Field::Username).ok_or(Error::Invalid)?;
            let password = values.get(&Field::Password).ok_or(Error::Invalid)?;
            if !valid_basic(username) || username.contains(':') || !valid_basic(password) {
                return Err(Error::Invalid);
            }
            output.push_str("user = \"");
            push_escaped(output, username);
            output.push(':');
            push_escaped(output, password);
            output.push_str("\"\n");
        }
        Auth::Bearer => {
            if values.len() != 1 {
                return Err(Error::Invalid);
            }
            let token = values.get(&Field::ApiKey).ok_or(Error::Invalid)?;
            if !valid_bearer(token) {
                return Err(Error::Invalid);
            }
            output.push_str("header = \"Authorization: Bearer ");
            push_escaped(output, token);
            output.push_str("\"\n");
        }
        Auth::Header { name } => {
            if values.len() != 1 {
                return Err(Error::Invalid);
            }
            let token = values.get(&Field::ApiKey).ok_or(Error::Invalid)?;
            if !valid_header_name(name) || !valid_private_ascii(token) {
                return Err(Error::Invalid);
            }
            output.push_str("header = \"");
            push_escaped(output, name);
            output.push_str(": ");
            push_escaped(output, token);
            output.push_str("\"\n");
        }
        Auth::Query { param } => {
            if values.len() != 1 {
                return Err(Error::Invalid);
            }
            let token = values.get(&Field::ApiKey).ok_or(Error::Invalid)?;
            if !valid_query_param(param) || !valid_private_ascii(token) {
                return Err(Error::Invalid);
            }
            // Always `name=content`. Omitting `=` makes curl read `@filename` from disk.
            output.push_str("data-urlencode = \"");
            push_escaped(output, param);
            output.push('=');
            push_escaped(output, token);
            output.push_str("\"\nget\n");
        }
    }
    if output.len() > MAX_CONFIG {
        return Err(Error::Invalid);
    }
    Ok(())
}

fn map_status(success: bool, bytes: &[u8]) -> DeliveryStatus {
    if !success || bytes.len() != 3 || !bytes.iter().all(u8::is_ascii_digit) {
        return DeliveryStatus::Unknown;
    }
    match bytes[0] {
        b'2' => DeliveryStatus::Accepted,
        b'3' | b'4' => DeliveryStatus::Rejected,
        _ => DeliveryStatus::Unknown,
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn destination(auth: Auth) -> Destination {
        Destination {
            id: "fixture".into(),
            service: "fixture".into(),
            origin: "https://localhost:443".into(),
            path: "/private".into(),
            auth,
            ca_file: None,
            timeouts: Timeouts::default(),
        }
    }

    #[test]
    fn exact_destination_and_fields() {
        assert!(destination(Auth::Basic).validate().is_ok());
        assert_eq!(
            destination(Auth::Basic).fields(),
            [Field::Username, Field::Password].into_iter().collect()
        );
        assert_eq!(
            destination(Auth::Bearer).fields(),
            [Field::ApiKey].into_iter().collect()
        );
        assert_eq!(
            destination(Auth::Header {
                name: "X-API-Key".into()
            })
            .fields(),
            [Field::ApiKey].into_iter().collect()
        );
        assert_eq!(
            destination(Auth::Query {
                param: "api_key".into()
            })
            .fields(),
            [Field::ApiKey].into_iter().collect()
        );
        assert!(destination(Auth::Header {
            name: "X-API-Key".into()
        })
        .validate()
        .is_ok());
        assert!(destination(Auth::Query {
            param: "api_key".into()
        })
        .validate()
        .is_ok());
        for origin in [
            "http://localhost",
            "https://user@localhost",
            "https://localhost/",
            "https://localhost?x",
            "https://localhost#x",
            "https://localhost\\evil",
            "https://localhost:0",
            "https://localhost:65536",
            "https://localhost:\n443",
            "https://127.1",
            "https://0x7f000001",
            "https://0177.0.0.1",
            "https://localhost..",
            "https://-localhost",
            "https://é.test",
            "https://::1",
            "https://[::1]/",
            "https://[::1]:0",
            "https://[::1]:65536",
            "https://[::1]:",
            "https://[fe80::1%eth0]",
            "https://[fe80::1%25eth0]",
            "https://[0:0:0:0:0:0:0:1]",
            "https://[2001:DB8::1]",
            "https://[2001:0db8::1]",
            "https://[]",
            "https://[not-an-ip]",
            "https://[::1]:443/",
            "https://[::1]#x",
        ] {
            let mut d = destination(Auth::Basic);
            d.origin = origin.into();
            assert!(d.validate().is_err());
        }
        for path in [
            "//elsewhere",
            "relative",
            "/bad\nheader",
            "/bad\\path",
            "/bad\"path",
            "/?query",
            "/#fragment",
            "/%",
            "/%0x",
        ] {
            let mut d = destination(Auth::Basic);
            d.path = path.into();
            assert!(d.validate().is_err());
        }
        assert!(valid_origin("https://127.0.0.1:8443"));
        for origin in [
            "https://[::1]",
            "https://[::1]:443",
            "https://[2001:db8::1]:8443",
            "https://[::ffff:127.0.0.1]",
            "https://[::]",
        ] {
            assert!(valid_origin(origin), "{origin}");
            let mut d = destination(Auth::Basic);
            d.origin = origin.into();
            assert!(d.validate().is_ok());
        }
        assert!(valid_path("/fixed/a%20b"));
    }

    #[test]
    fn timeouts_are_bounded_and_default_to_the_historical_limits() {
        let parsed: Destination = serde_json::from_str(
            r#"{"id":"fixture","service":"fixture","origin":"https://localhost","path":"/","auth":"bearer"}"#,
        )
        .unwrap();
        assert_eq!(parsed.timeouts.connect_ms, 1_000);
        assert_eq!(parsed.timeouts.total_ms, 2_500);
        assert_eq!(parsed.timeouts.wall(), Duration::from_millis(3_500));
        assert!(parsed.validate().is_ok());
        let partial: Destination = serde_json::from_str(
            r#"{"id":"fixture","service":"fixture","origin":"https://[::1]","path":"/v1","auth":{"header":{"name":"X-API-Key"}},"timeouts":{"total_ms":5000}}"#,
        )
        .unwrap();
        assert_eq!(partial.timeouts.connect_ms, 1_000);
        assert_eq!(partial.timeouts.total_ms, 5_000);
        assert!(partial.validate().is_ok());
        let empty: Destination = serde_json::from_str(
            r#"{"id":"fixture","service":"fixture","origin":"https://localhost","path":"/","auth":"basic","timeouts":{}}"#,
        )
        .unwrap();
        assert_eq!(
            (empty.timeouts.connect_ms, empty.timeouts.total_ms),
            (1_000, 2_500)
        );
        assert!(serde_json::from_str::<Destination>(
            r#"{"id":"fixture","service":"fixture","origin":"https://localhost","path":"/","auth":"bearer","timeouts":{"connect_ms":1000,"total_ms":2500,"retries":1}}"#
        )
        .is_err());
        assert!(serde_json::from_str::<Destination>(
            r#"{"id":"fixture","service":"fixture","origin":"https://localhost","path":"/","auth":{"header":{"name":"X-API-Key","extra":true}}}"#
        )
        .is_err());
        for (connect_ms, total_ms) in [
            (99, 2_500),
            (10_001, 20_000),
            (1_000, 499),
            (1_000, 30_001),
            (2_500, 2_500),
            (10_000, 10_000),
            (500, 500),
        ] {
            let mut d = destination(Auth::Basic);
            d.timeouts = Timeouts {
                connect_ms,
                total_ms,
            };
            assert!(d.validate().is_err());
        }
        for (connect_ms, total_ms) in [
            (100, 500),
            (100, 10_000),
            (10_000, 30_000),
            (1_000, 2_500),
            (9_999, 10_000),
        ] {
            let mut d = destination(Auth::Basic);
            d.timeouts = Timeouts {
                connect_ms,
                total_ms,
            };
            assert!(d.validate().is_ok());
        }
        assert_eq!(timeout_seconds(100), "0.1");
        assert_eq!(timeout_seconds(1_000), "1");
        assert_eq!(timeout_seconds(1_050), "1.05");
        assert_eq!(timeout_seconds(1_001), "1.001");
        assert_eq!(timeout_seconds(2_500), "2.5");
        assert_eq!(timeout_seconds(30_000), "30");
        let mut config = String::new();
        append_timeouts(
            &mut config,
            &Timeouts {
                connect_ms: 1_500,
                total_ms: 10_000,
            },
        );
        assert_eq!(config, "connect-timeout = \"1.5\"\nmax-time = \"10\"\n");
        let mut url = String::new();
        append_url(&mut url, "https://[::1]:443", "/health");
        assert_eq!(url, "url = \"https://[::1]:443/health\"\n");
    }

    #[test]
    fn header_and_query_auth_reject_bad_names_and_control_characters() {
        let max_name = "A".repeat(128);
        for name in [
            "X-API-Key",
            "Authorization",
            "X-Custom_1",
            "a",
            max_name.as_str(),
        ] {
            assert!(
                destination(Auth::Header { name: name.into() })
                    .validate()
                    .is_ok(),
                "{name}"
            );
        }
        let too_long = "A".repeat(129);
        for name in [
            "",
            "Host",
            "host",
            "HOST",
            "Content-Length",
            "Transfer-Encoding",
            "Connection",
            "Cookie",
            "Set-Cookie",
            "Keep-Alive",
            "TE",
            "Trailer",
            "Upgrade",
            "Expect",
            "Proxy-Authorization",
            "proxy-connection",
            "Proxy-",
            "X-API-Key: injected",
            "Bad Name",
            "name\n",
            "name\r",
            too_long.as_str(),
        ] {
            assert!(
                destination(Auth::Header { name: name.into() })
                    .validate()
                    .is_err(),
                "{name}"
            );
        }
        let max_param = "k".repeat(64);
        for param in ["api_key", "A", "a.b-c_d", max_param.as_str()] {
            assert!(
                destination(Auth::Query {
                    param: param.into()
                })
                .validate()
                .is_ok(),
                "{param}"
            );
        }
        let long_param = "k".repeat(65);
        for param in [
            "",
            "a=b",
            "a&b",
            "@file",
            "a b",
            "a/b",
            "a?b",
            long_param.as_str(),
            "name\n",
        ] {
            assert!(
                destination(Auth::Query {
                    param: param.into()
                })
                .validate()
                .is_err(),
                "{param}"
            );
        }
        let header = Auth::Header {
            name: "X-API-Key".into(),
        };
        let mut config = Zeroizing::new(String::new());
        let values = BTreeMap::from([(Field::ApiKey, "a\"b\\c")]);
        assert!(append_auth(&mut config, &header, &values).is_ok());
        assert_eq!(config.as_str(), "header = \"X-API-Key: a\\\"b\\\\c\"\n");
        let query = Auth::Query {
            param: "api_key".into(),
        };
        let mut query_config = Zeroizing::new(String::new());
        let values = BTreeMap::from([(Field::ApiKey, "a&b=c\"d")]);
        assert!(append_auth(&mut query_config, &query, &values).is_ok());
        assert_eq!(
            query_config.as_str(),
            "data-urlencode = \"api_key=a&b=c\\\"d\"\nget\n"
        );
        assert!(query_config.contains('='));
        for bad in [
            "x\nY",
            "x\rY",
            "x\0",
            "x\u{7f}",
            "x\u{1b}",
            "",
            "has space ok but\nno",
        ] {
            let values = BTreeMap::from([(Field::ApiKey, bad)]);
            assert!(append_auth(&mut String::new(), &header, &values).is_err());
            assert!(append_auth(&mut String::new(), &query, &values).is_err());
        }
        let spaced = BTreeMap::from([(Field::ApiKey, "space is printable")]);
        assert!(append_auth(&mut String::new(), &header, &spaced).is_ok());
    }

    #[test]
    fn private_configuration_escaping_and_exact_fields() {
        let mut config = Zeroizing::new(String::new());
        let values = BTreeMap::from([
            (Field::Username, "synthetic\"user"),
            (Field::Password, "synthetic\\password"),
        ]);
        assert!(append_auth(&mut config, &Auth::Basic, &values).is_ok());
        assert_eq!(
            config.as_str(),
            "user = \"synthetic\\\"user:synthetic\\\\password\"\n"
        );
        for bad in ["x\nurl = https://elsewhere", "x\rheader", "x\0", "x\u{7f}"] {
            let values = BTreeMap::from([(Field::Username, "synthetic"), (Field::Password, bad)]);
            assert!(
                append_auth(&mut Zeroizing::new(String::new()), &Auth::Basic, &values).is_err()
            );
        }
        let extra = BTreeMap::from([
            (Field::Username, "synthetic"),
            (Field::Password, "synthetic"),
            (Field::Notes, "extra"),
        ]);
        assert!(append_auth(&mut String::new(), &Auth::Basic, &extra).is_err());
        for bad in ["x y", "x\nX-Header: injected", "x\"", "x\\", "=", "x=y"] {
            assert!(!valid_bearer(bad));
        }
        assert!(valid_bearer("synthetic-._~+/=="));
        let mut bearer = Zeroizing::new(String::with_capacity(MAX_CONFIG));
        let values = BTreeMap::from([(Field::ApiKey, "synthetic-token")]);
        assert!(append_auth(&mut bearer, &Auth::Bearer, &values).is_ok());
        assert_eq!(
            bearer.as_str(),
            concat!("header = \"Authorization: ", "Bearer synthetic-token\"\n")
        );
        let mut maximum = Zeroizing::new(String::with_capacity(MAX_CONFIG));
        maximum.push_str(&"x".repeat(11_000));
        let capacity = maximum.capacity();
        let credential = Zeroizing::new("\\".repeat(MAX_CREDENTIAL));
        let values = BTreeMap::from([
            (Field::Username, credential.as_str()),
            (Field::Password, credential.as_str()),
        ]);
        assert!(append_auth(&mut maximum, &Auth::Basic, &values).is_ok());
        assert_eq!(maximum.capacity(), capacity);
        maximum.zeroize();
        assert!(maximum.is_empty());
    }

    #[test]
    fn status_is_strict_and_transport_failures_are_unknown() {
        assert_eq!(map_status(true, b"204"), DeliveryStatus::Accepted);
        assert_eq!(map_status(true, b"302"), DeliveryStatus::Rejected);
        assert_eq!(map_status(true, b"401"), DeliveryStatus::Rejected);
        for bytes in [
            b"000".as_slice(),
            b"500",
            b"200\n",
            b"20",
            b"2x0",
            b"secret",
        ] {
            assert_eq!(map_status(true, bytes), DeliveryStatus::Unknown);
        }
        assert_eq!(map_status(false, b"200"), DeliveryStatus::Unknown);
    }

    #[test]
    fn destination_rejects_unrecognized_configuration() {
        let json = r#"{"id":"fixture","service":"fixture","origin":"https://localhost","path":"/","auth":"bearer","proxy":"http://elsewhere"}"#;
        assert!(serde_json::from_str::<Destination>(json).is_err());
    }

    #[test]
    fn ca_validation_walks_nofollow_descriptors_and_rejects_untrusted_paths() {
        use std::ffi::OsStr;
        use std::fs;
        use std::path::Component;
        use platform::fixture::{set_mode, symlink};

        let temp = platform::fixture::private_directory();
        let validate_ca_from = |anchor, dirs: &[Component<'_>], name: &OsStr| {
            platform::trusted_file_from(anchor, dirs, name, CA_BYTES).map_err(|_| Error::Invalid)
        };

        let open_anchor = || platform::fixture::open_directory(temp.path());

        let sub = temp.path().join("certs");
        fs::create_dir(&sub).unwrap();
        set_mode(&sub, 0o700);
        let valid_ca = sub.join("ca.pem");
        fs::write(&valid_ca, b"-----BEGIN CERTIFICATE-----\n").unwrap();
        set_mode(&valid_ca, 0o600);
        let hardlink_ca = sub.join("ca-link.pem");
        fs::hard_link(&valid_ca, &hardlink_ca).unwrap();

        let sub_dir = [Component::Normal(OsStr::new("certs"))];
        assert!(validate_ca_from(open_anchor(), &sub_dir, OsStr::new("ca.pem")).is_ok());
        assert!(validate_ca_from(open_anchor(), &sub_dir, OsStr::new("ca-link.pem")).is_ok());

        let symlink_file = sub.join("symlink.pem");
        symlink(&valid_ca, &symlink_file);
        assert_eq!(
            validate_ca_from(open_anchor(), &sub_dir, OsStr::new("symlink.pem")),
            Err(Error::Invalid)
        );

        let symlink_dir = temp.path().join("certs-link");
        symlink(&sub, &symlink_dir);
        assert_eq!(
            validate_ca_from(
                open_anchor(),
                &[Component::Normal(OsStr::new("certs-link"))],
                OsStr::new("ca.pem"),
            ),
            Err(Error::Invalid)
        );

        let world_writable = sub.join("world.pem");
        fs::write(&world_writable, b"cert").unwrap();
        set_mode(&world_writable, 0o646);
        assert_eq!(
            validate_ca_from(open_anchor(), &sub_dir, OsStr::new("world.pem")),
            Err(Error::Invalid)
        );

        let group_dir = temp.path().join("group-certs");
        fs::create_dir(&group_dir).unwrap();
        set_mode(&group_dir, 0o770);
        let under_group = group_dir.join("ca.pem");
        fs::write(&under_group, b"cert").unwrap();
        set_mode(&under_group, 0o600);
        assert_eq!(
            validate_ca_from(
                open_anchor(),
                &[Component::Normal(OsStr::new("group-certs"))],
                OsStr::new("ca.pem"),
            ),
            Err(Error::Invalid)
        );

        let empty_ca = sub.join("empty.pem");
        fs::write(&empty_ca, b"").unwrap();
        set_mode(&empty_ca, 0o600);
        assert_eq!(
            validate_ca_from(open_anchor(), &sub_dir, OsStr::new("empty.pem")),
            Err(Error::Invalid)
        );

        let dir_as_ca = sub.join("dir-as-ca");
        fs::create_dir(&dir_as_ca).unwrap();
        set_mode(&dir_as_ca, 0o700);
        assert_eq!(
            validate_ca_from(open_anchor(), &sub_dir, OsStr::new("dir-as-ca")),
            Err(Error::Invalid)
        );

        assert_eq!(
            validate_ca_from(open_anchor(), &[Component::ParentDir], OsStr::new("ca.pem")),
            Err(Error::Invalid)
        );

        let overlong = PathBuf::from(format!("/{}", "a".repeat(4096)));
        for bad in [
            Path::new("relative/ca.pem"),
            Path::new("/"),
            Path::new("/etc/../etc/ca.pem"),
            Path::new("/tmp/bad\nca.pem"),
            Path::new("/tmp/bad\rca.pem"),
            overlong.as_path(),
            symlink_file.as_path(),
            world_writable.as_path(),
            under_group.as_path(),
            empty_ca.as_path(),
            dir_as_ca.as_path(),
        ] {
            assert_eq!(validate_ca(bad), Err(Error::Invalid), "{bad:?}");
        }
    }
}

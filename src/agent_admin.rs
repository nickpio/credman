//! Offline trusted-human copy administration. No workload RPC or plaintext export.
use std::collections::BTreeSet;
use std::fs::File;
use std::io::Write;
use std::path::PathBuf;

use chrono::Utc;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::agent::{AuthenticatedContext, BackupSecret, DurableVault, Error};
use crate::agent_broker::{close_unlisted, harden, open_fd, read_fd};
use crate::agent_ipc::strict_json;
use crate::platform::Descriptor;

pub(crate) struct Options {
    pub(crate) directory: PathBuf,
    pub(crate) seed_fd: Descriptor,
    pub(crate) identity_fd: Descriptor,
    pub(crate) operation: Operation,
}

pub(crate) enum Operation {
    Backup { secret_fd: Descriptor, passphrase: bool, output_fd: Descriptor },
    Restore { secret_fd: Descriptor, passphrase: bool, backup_fd: Descriptor },
    Recover,
    Rekey { new_seed_fd: Descriptor },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity { owner: String, principal: String, workspace: String }

fn parse_identity(bytes: &[u8]) -> Result<Identity, Error> {
    let value = strict_json(bytes).map_err(|_| Error::Invalid)?;
    let identity: Identity = serde_json::from_value(value).map_err(|_| Error::Invalid)?;
    if [&identity.owner, &identity.principal, &identity.workspace]
        .iter()
        .any(|s| s.trim().is_empty() || s.len() > 2048)
    {
        return Err(Error::Invalid);
    }
    Ok(identity)
}

fn text(fd: Descriptor) -> Result<Zeroizing<String>, Error> {
    let bytes = read_fd(fd, 4096)?;
    Ok(Zeroizing::new(std::str::from_utf8(&bytes).map_err(|_| Error::Invalid)?.to_owned()))
}

fn output(fd: Descriptor, inputs: &[Descriptor]) -> Result<File, Error> {
    crate::platform::output_file(fd, inputs).map_err(|_| Error::Invalid)
}

fn write_output(mut file: File, bytes: &[u8]) -> Result<(), Error> {
    file.write_all(bytes).map_err(|_| Error::InteractionRequired)?;
    if file.metadata().map_err(|_| Error::InteractionRequired)?.is_file() {
        file.sync_all().map_err(|_| Error::InteractionRequired)?;
    }
    Ok(())
}

/// Identity/configuration is supplied by a trusted human supervisor, not authenticated by JSON syntax.
pub(crate) fn run(options: Options) -> Result<(), Error> {
    harden()?;
    let mut inputs = vec![options.seed_fd, options.identity_fd];
    let output_fd = match &options.operation {
        Operation::Backup { secret_fd, output_fd, .. } => { inputs.push(*secret_fd); Some(*output_fd) }
        Operation::Restore { secret_fd, backup_fd, .. } => { inputs.extend([*secret_fd, *backup_fd]); None }
        Operation::Recover => None,
        Operation::Rekey { new_seed_fd } => { inputs.push(*new_seed_fd); None }
    };
    let mut unique = BTreeSet::new();
    for fd in inputs.iter().copied().chain(output_fd) {
        open_fd(fd)?;
        if !unique.insert(fd) { return Err(Error::Invalid); }
    }
    close_unlisted(&unique)?;
    // Validate output before reading/closing inputs or changing any vault state.
    let destination = output_fd.map(|fd| output(fd, &inputs)).transpose()?;
    let identity_bytes = read_fd(options.identity_fd, 65536)?;
    let identity = parse_identity(&identity_bytes)?;
    let context = AuthenticatedContext::from_authenticated_admin(identity.owner, identity.principal, identity.workspace);
    let seed = text(options.seed_fd)?;
    match options.operation {
        Operation::Backup { secret_fd, passphrase, .. } => {
            let secret = text(secret_fd)?;
            let kind = if passphrase { BackupSecret::Passphrase(&secret) } else { BackupSecret::Seed(&secret) };
            let owner = DurableVault::open(&options.directory, &seed)?;
            let bytes = owner.export_backup(&context, kind)?;
            write_output(destination.ok_or(Error::Invalid)?, &bytes)
        }
        Operation::Restore { secret_fd, passphrase, backup_fd } => {
            let secret = text(secret_fd)?;
            let bytes = read_fd(backup_fd, 32 * 1024 * 1024)?;
            let kind = if passphrase { BackupSecret::Passphrase(&secret) } else { BackupSecret::Seed(&secret) };
            let _owner = DurableVault::restore_backup(&options.directory, &seed, &context, &bytes, kind, Utc::now().timestamp())?;
            Ok(())
        }
        Operation::Recover => {
            let mut clock = || Utc::now().timestamp();
            let _owner = DurableVault::recover(&options.directory, &seed, &context, &mut clock)?;
            Ok(())
        }
        Operation::Rekey { new_seed_fd } => {
            let new_seed = text(new_seed_fd)?;
            let mut owner = DurableVault::open(&options.directory, &seed)?;
            owner.rekey(&context, &new_seed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_identity_enforces_strict_json_and_field_bounds() {
        let valid = br#"{"owner":"human","principal":"admin","workspace":"project"}"#;
        assert!(parse_identity(valid).is_ok());

        for invalid in [
            br#"{"owner":"human","owner":"other","principal":"admin","workspace":"project"}"#.as_slice(),
            br#"{"owner":"human","\u006fwner":"other","principal":"admin","workspace":"project"}"#,
            br#"{"owner":"human","principal":"admin","workspace":"project","extra":true}"#,
            br#"{"owner":"   ","principal":"admin","workspace":"project"}"#,
            br#"{"owner":"human","principal":"\t\n","workspace":"project"}"#,
            br#"{"owner":"human","principal":"admin","workspace":""}"#,
        ] {
            assert_eq!(parse_identity(invalid).err(), Some(Error::Invalid));
        }
        let oversized = format!(
            r#"{{"owner":"{}","principal":"admin","workspace":"project"}}"#,
            "a".repeat(2049)
        );
        assert_eq!(parse_identity(oversized.as_bytes()).err(), Some(Error::Invalid));
    }
}

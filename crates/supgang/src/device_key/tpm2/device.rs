//! The kernel's TPM resource manager, the only device Supgang opens.

use std::{
    fs::{File, OpenOptions},
    io::{ErrorKind, Read, Write},
    os::unix::fs::FileTypeExt,
    path::Path,
};

use zeroize::Zeroizing;

use super::{
    super::custody::UnavailableReason,
    client::{MAX_MESSAGE_BYTES, Transport},
};

/// Fixed on purpose: nothing in the environment or the settings redirects it.
const RESOURCE_MANAGER: &str = "/dev/tpmrm0";
/// Present without the resource manager only for a TPM 1.2.
const DIRECT: &str = "/dev/tpm0";

struct Device(File);

pub fn open() -> Result<Box<dyn Transport>, UnavailableReason> {
    if cfg!(test) {
        // Tests speak to a software TPM and never to this computer's own.
        return Err(UnavailableReason::TpmMissing);
    }
    open_at(Path::new(RESOURCE_MANAGER), Path::new(DIRECT))
}

pub(super) fn open_at(manager: &Path, direct: &Path) -> Result<Box<dyn Transport>, UnavailableReason> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(manager)
        .map_err(|error| match error.kind() {
            ErrorKind::NotFound if direct.symlink_metadata().is_ok() => UnavailableReason::TpmUnsupported,
            ErrorKind::NotFound => UnavailableReason::TpmMissing,
            ErrorKind::PermissionDenied => UnavailableReason::TpmPermission,
            _ => refused(&error),
        })?;
    let metadata = file.metadata().map_err(|error| refused(&error))?;
    if !metadata.file_type().is_char_device() {
        return Err(UnavailableReason::TpmMissing);
    }
    Ok(Box::new(Device(file)))
}

fn refused(error: &std::io::Error) -> UnavailableReason {
    UnavailableReason::TpmDevice(error.raw_os_error().unwrap_or(-1))
}

impl Transport for Device {
    fn exchange(&mut self, command: &[u8]) -> Result<Zeroizing<Vec<u8>>, UnavailableReason> {
        // The driver takes one command per write and gives its response to the
        // next read; it blocks until the TPM has finished.
        if self.0.write(command).map_err(|error| refused(&error))? != command.len() {
            return Err(UnavailableReason::TpmProtocol);
        }
        let mut response = Zeroizing::new(vec![0_u8; MAX_MESSAGE_BYTES]);
        let count = self.0.read(&mut response).map_err(|error| refused(&error))?;
        response.truncate(count);
        Ok(response)
    }
}

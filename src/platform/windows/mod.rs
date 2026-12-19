//! Windows APIs used by USB transport, proxy discovery and host preparation.
use anyhow::{Result, bail, ensure};
use std::{
    ffi::{OsStr, OsString, c_void},
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::PathBuf,
    ptr,
};
use windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW;
use windows_sys::{
    Win32::Devices::DeviceAndDriverInstallation::{
        CM_GET_DEVICE_INTERFACE_LIST_PRESENT, CM_Get_Device_Interface_List_SizeW,
        CM_Get_Device_Interface_ListW, CR_BUFFER_SMALL, CR_SUCCESS, HDEVINFO,
        SetupDiDestroyDeviceInfoList,
    },
    Win32::{Foundation::HANDLE, System::IO::OVERLAPPED},
    core::GUID,
};

// Shared signature for the testable DeviceIoControl calls in both USB backends.
type Ioctl = unsafe extern "system" fn(
    HANDLE,
    u32,
    *const c_void,
    u32,
    *mut c_void,
    u32,
    *mut u32,
    *mut OVERLAPPED,
) -> i32;

/// Simulate a failed DeviceIoControl call without touching a device.
#[cfg(test)]
unsafe extern "system" fn failed_ioctl<const ERROR: u32>(
    _: HANDLE,
    _: u32,
    _: *const c_void,
    _: u32,
    _: *mut c_void,
    _: u32,
    _: *mut u32,
    _: *mut OVERLAPPED,
) -> i32 {
    // SAFETY: this sets the error code on the calling thread only.
    unsafe { windows_sys::Win32::Foundation::SetLastError(ERROR) };
    0
}

/// Capture the thread's last error before another Windows call can overwrite it.
fn check_win32(success: bool, operation: &str) -> Result<()> {
    ensure!(success, "{operation}: {}", std::io::Error::last_os_error());
    Ok(())
}

/// Own a SetupAPI set, including its associated device and driver information.
struct DeviceInfoSet(HDEVINFO);

impl Drop for DeviceInfoSet {
    fn drop(&mut self) {
        // SAFETY: this wrapper owns the set returned by SetupAPI.
        unsafe { SetupDiDestroyDeviceInfoList(self.0) };
    }
}

pub(crate) mod apple;
pub(crate) mod negotiate;
pub(crate) mod package;
pub(crate) mod proxy;
pub(crate) mod reset;
pub(crate) mod setup;

pub(crate) fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

pub(crate) fn available_space(path: &std::path::Path) -> std::io::Result<u64> {
    use windows_sys::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetVolumePathNameW};

    let path = wide(path);
    let mut volume = vec![0u16; 32768];
    let mut available = 0;
    // SAFETY: path is NUL terminated; volume and available are valid output
    // buffers. Resolve the volume first so file paths are accepted as well.
    unsafe {
        if GetVolumePathNameW(path.as_ptr(), volume.as_mut_ptr(), volume.len() as u32) == 0
            || GetDiskFreeSpaceExW(
                volume.as_ptr(),
                &mut available,
                ptr::null_mut(),
                ptr::null_mut(),
            ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    // The first output respects the caller's disk quota.
    Ok(available)
}

pub(crate) fn windows_directory() -> Result<PathBuf> {
    let mut buffer = [0u16; 32768];
    let len = unsafe { GetWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    check_win32(len > 0 && len < buffer.len(), "Could not locate the Windows directory")?;
    Ok(OsString::from_wide(&buffer[..len]).into())
}

/// Config Manager can change the required buffer size between the two calls.
fn interface_paths(
    guid: &GUID,
    instance: Option<&OsStr>,
    max_length: u32,
) -> Result<Vec<Vec<u16>>> {
    let instance = instance.map(wide);
    ensure!(
        instance.as_ref().is_none_or(|s| !s[..s.len() - 1].contains(&0)),
        "invalid USB instance ID"
    );
    let instance = instance.as_ref().map_or(ptr::null(), |s| s.as_ptr());
    for _ in 0..3 {
        let mut len = 0;
        // SAFETY: GUID and len are valid; instance is null or NUL terminated.
        let status = unsafe {
            CM_Get_Device_Interface_List_SizeW(
                &mut len,
                guid,
                instance,
                CM_GET_DEVICE_INTERFACE_LIST_PRESENT,
            )
        };
        ensure!(
            status == CR_SUCCESS && (1..=max_length).contains(&len),
            "enumerating USB paths (CONFIGRET {status:#x})"
        );
        let mut buffer = vec![0u16; len as usize];
        // SAFETY: buffer contains len initialized UTF-16 code units.
        let status = unsafe {
            CM_Get_Device_Interface_ListW(
                guid,
                instance,
                buffer.as_mut_ptr(),
                len,
                CM_GET_DEVICE_INTERFACE_LIST_PRESENT,
            )
        };
        if status == CR_BUFFER_SMALL {
            continue;
        }
        ensure!(status == CR_SUCCESS, "reading USB paths (CONFIGRET {status:#x})");
        ensure!(buffer.last() == Some(&0), "unterminated USB path list");
        return Ok(buffer
            .split(|c| *c == 0)
            .filter(|s| !s.is_empty())
            .map(|s| s.iter().copied().chain(Some(0)).collect())
            .collect());
    }
    bail!("USB topology changed repeatedly during enumeration")
}

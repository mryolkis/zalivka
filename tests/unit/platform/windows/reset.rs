use super::*;
use crate::platform::windows::failed_ioctl;
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, SetLastError};
use windows_sys::Win32::System::IO::OVERLAPPED;

unsafe extern "system" fn cycle_reply<const STATUS: u32, const BYTES: u32>(
    handle: HANDLE,
    code: u32,
    input: *const c_void,
    input_size: u32,
    output: *mut c_void,
    output_size: u32,
    returned: *mut u32,
    overlapped: *mut OVERLAPPED,
) -> i32 {
    // Validate the exact ABI submitted to the OS. Returning an error instead
    // of panicking keeps this test callback from unwinding across an FFI boundary.
    if handle != ptr::dangling_mut::<c_void>()
        || code != IOCTL_USB_HUB_CYCLE_PORT
        || input.is_null()
        || input != output
        || input_size != 8
        || output_size != 8
        || returned.is_null()
        || !overlapped.is_null()
    {
        unsafe {
            SetLastError(ERROR_INSUFFICIENT_BUFFER);
        }
        return 0;
    }
    // SAFETY: caller supplied the checked 8-byte request and writable returned count.
    let mut request = unsafe { input.cast::<USB_CYCLE_PORT_PARAMS>().read_unaligned() };
    if request.ConnectionIndex != 3 {
        return 0;
    }
    request.StatusReturned = STATUS;
    unsafe {
        output.cast::<USB_CYCLE_PORT_PARAMS>().write_unaligned(request);
        *returned = BYTES;
    }
    1
}

#[test]
fn port_cycle_passes_the_same_eight_byte_buffer_in_both_directions() {
    cycle_port_request(ptr::dangling_mut(), 3, cycle_reply::<0, 8>).unwrap();
}

#[test]
fn port_cycle_checks_os_errors_and_the_returned_usbd_status() {
    let h = ptr::dangling_mut();
    let error = cycle_port_request(h, 3, failed_ioctl::<ERROR_INSUFFICIENT_BUFFER>).unwrap_err();
    assert_eq!(
        error.downcast_ref::<std::io::Error>().unwrap().raw_os_error(),
        Some(ERROR_INSUFFICIENT_BUFFER as i32)
    );
    assert!(
        cycle_port_request(h, 3, cycle_reply::<0xc0000001, 8>)
            .unwrap_err()
            .to_string()
            .contains("0xc0000001")
    );
    assert!(
        cycle_port_request(h, 3, cycle_reply::<0, 4>)
            .unwrap_err()
            .to_string()
            .contains("returned 4 bytes")
    );
    assert!(
        cycle_port_request(h, 0, cycle_reply::<0, 8>)
            .unwrap_err()
            .to_string()
            .contains("invalid USB port")
    );
}

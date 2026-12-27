# USB setup

Set up the computer running Zalivka before you connect the target Mac.

## Windows USB setup

Run Zalivka under your normal user account. Driver operations request elevation
through Windows UAC when needed. Check the current driver status first.

```sh
zalivka drivers status
```

If the drivers need setting up, prepare them and check USB access.

```sh
zalivka drivers prepare
zalivka doctor
```

`drivers prepare` installs missing bundled Apple USB and KIS recovery drivers
for native Windows x64 or ARM64, stops Apple Mobile Device Service if present,
and checks USB access. KIS installation includes its required RSM driver. All
packages are signed originals from Microsoft Update Catalog and are embedded
in the executable. Setup works offline without iTunes.
See [driver provenance and checks](../packaging/apple-usb/README.md).
If Windows requests a reboot, restart before continuing.

If a Mac stops appearing after a restore, use **Settings → Reset Apple USB
drivers** or `zalivka drivers reset`, then reconnect it and enter DFU mode again.
Reset temporarily disconnects Apple DFU, Recovery, Restore, Port DFU and KIS
devices and reinstalls the three driver packages.

## Linux USB setup

On Debian/Ubuntu, Linux network dependencies are `libproxy1v5` and
`libgssapi-krb5-2`, including the distribution's desktop/PAC libproxy modules.

The GPUI desktop interface runs on Wayland or X11 with a Vulkan or OpenGL
driver. On Debian and Ubuntu, install the shared libraries for keyboard input,
display connections and fonts.

```sh
sudo apt-get install libxkbcommon0 libxkbcommon-x11-0 libxcb1 libwayland-client0 libfontconfig1 libfreetype6
```

If the file picker is unavailable, check that your desktop's XDG portal and
its file chooser backend are running.

In the GUI, open **Settings → USB access → Install USB access rules**.
Zalivka requests administrator authentication through Polkit (`pkexec`), then
installs the bundled rule and reloads udev. A desktop Polkit authentication agent
must be running. The GUI stays under your normal user account.

For a terminal session, or if Polkit is unavailable, install the same rule from
the directory containing the renamed binary using the following command.

```sh
sudo ./zalivka drivers install-udev
```

Reconnect the USB cable after installation. The rule grants access to the active
local session. Use `zalivka doctor` to diagnose access or interface claim errors.

Install your distribution's `usbmuxd` package and leave its service enabled.
On Debian and Ubuntu, run `sudo apt-get install usbmuxd`. The daemon takes
over when the Mac boots into restored (`12ac`). Zalivka connects through its
system socket and confirms the target's ECID, ChipID and BoardID before use.

For SoC DFU (`1227`), iBoot Recovery (`1280`–`1283`), Port DFU (`f014`) and KIS
(`1881`), the rule keeps direct USB access for Zalivka. Restored retains the
system's usbmuxd activation and ownership. Reinstall the USB access rule after
updating from a direct-USB version, then reconnect the cable. The installer
upgrades all previous bundled rules and preserves custom administrator rules.

## macOS USB setup

Leave the built-in macOS usbmuxd service running. Zalivka uses direct USB for DFU and
Recovery, then connects to restored and its data services through usbmuxd.

On an Apple silicon host, **Settings → Diagnostics → Enter DFU mode** restarts a connected Apple
silicon Mac into DFU without the keyboard sequence. Connect the two Macs directly
through their DFU ports as shown in [Apple's connection guide](https://support.apple.com/en-us/108900).
The action requests administrator authorization directly through Security.framework,
starts a short-lived DFU helper as root, sends the USB-C command, and waits for the
target to appear in DFU before leaving the controller's debug mode. The GUI stays
under your normal account. Firmware and an ECID are not needed.
Intel hosts and T2 targets require manual DFU entry. The terminal equivalent is
`zalivka enter-dfu` on macOS.

The portable binary makes a temporary copy of itself in a private directory under
`/private/tmp`, and that copy requests authorization and launches the privileged
DFU helper. Requesting authorization directly from a binary in protected folders
such as Downloads, Desktop or Documents can fail with `errAuthorizationInternal`
(`-60008`) because `authd` cannot read its code signature. See
[Apple's explanation](https://forums.swift.org/t/swift-build-differs-from-xcode-build/80775/2).
Only the fixed `enter-dfu-helper` command is elevated, using
`AuthorizationExecuteWithPrivileges`. No AppleScript or shell is involved. The
temporary copy is removed when the operation finishes. Cancellation, numeric
authorization errors and the helper's full result return to the operation journal.
This portable helper uses the `system.privilege.admin` authorization right.
macOS controls the password dialog. Enabling Touch ID for login or sudo
does not make this authorization use Touch ID. A LocalAuthentication prompt alone
cannot grant the helper root privileges.
Apple has [deprecated this API in favor of launchd / Service Management](https://developer.apple.com/documentation/security/authorizationexecutewithprivileges).
`SMAppService` requires an app bundle with a registered privileged helper.

For an older build that reports `Unable to obtain authorization for this operation`,
move the executable out of those folders (for example, into `~/Applications`) and
launch it again. Alternatively, run `sudo ./zalivka enter-dfu` from a terminal.

The native USB-C implementation is adapted from
[macvdmtool](https://github.com/AsahiLinux/macvdmtool), revision
`b22ae51eb43a0e1daa21d41616ac899f28e7bf8a` (Asahi Linux Contributors, 2021),
and ThunderboltPatcher (osy86, 2019), under Apache-2.0. No external macvdmtool
installation is required. See [the bundled license](../licenses/macvdmtool-APACHE-2.0.txt).

[Back to Zalivka](../README.md)

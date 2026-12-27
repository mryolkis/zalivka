# Zalivka

Zalivka is an experimental native Rust client for restoring Apple Silicon and T2
Mac firmware over USB in DFU mode. It includes a command-line interface and an
optional desktop GUI built with GPUI. DFU and iBoot Recovery use direct USB.
On Linux and macOS, restoreOS services (restored, ASR and FDR) use the system
usbmuxd through `/var/run/usbmuxd`. Windows uses direct USB throughout.

**Restore erases the target Mac.** Revive uses an Update identity and never falls
back to an erase restore.

## Getting started

Download the archive for your host from
[GitHub Releases](https://github.com/mryolkis/zalivka/releases) and extract it.
Windows packages use ZIP. Linux and macOS packages use tar.gz. The archive
includes both interfaces, language packs, documentation and JSON build metadata.
Verify the archive against the adjacent `.sha256` file.

Executables have versioned names. Use the extracted filename, or rename it to
`zalivka.exe` on Windows or `zalivka` on Linux and macOS. The commands below assume
`zalivka` is available on your `PATH`.

Start the executable without arguments or use the `gui` command to open the GUI.

```sh
zalivka gui
```

Before connecting the target, follow the USB setup instructions for
[Windows](docs/usb.md#windows-usb-setup), [Linux](docs/usb.md#linux-usb-setup) or
[macOS](docs/usb.md#macos-usb-setup). Connect the Mac with a suitable USB cable
and put it into DFU mode. Select the target Mac if several are connected.
The GUI loads a [model image from AppleDB](docs/network.md#mac-images-in-the-gui)
when available. Check the ECID and firmware on the confirmation screen.

Choose **Revive** to update firmware and recoveryOS. Only choose **Full restore**
if you intend to erase the Mac. Wait for the final status before disconnecting.
If the Mac asks for activation, connect it to Wi-Fi or Ethernet.

### Checking a local IPSW in the GUI

Click **Choose IPSW** or drop a file into the window. **Automatic** switches
back to the Apple catalog. **Local IPSW** reselects the same file. **Verify**
works without a connected Mac. Expand **Verification options** under the
selected IPSW to enter a
trusted SHA-1 or SHA-256 for the entire archive and, for encrypted images,
either a 32-byte AEA key in hex or a PKCS#8 PEM file. The checksum and optional
online retrieval of public FCS keys apply only to **Verify**. Online retrieval
is off by default. Selecting a different IPSW resets these settings.

Use **Plan…** to check a local IPSW before starting a restore. Choose **Revive**
or **Full restore**, then select a connected DFU Mac or a numbered build
identity. The numbered choice works offline without a Mac and skips hardware
matching. If several identities match an operation, select one explicitly
or let the connected Mac determine the match. In a long list, type an index,
device class, CPID or BDID to filter the choices. The list omits companion
recoveryOS variants and keeps the original manifest indices from `inspect`.
Click a result to select it. A disconnected target stays unavailable until
it returns or you select another one.

**Also check OS and recoveryOS images** adds a scan of the selected images.
You can supply a local AEA key here. **Check plan** rechecks the manifest
against the one used for selection and saves a `plan-*.json` report beside the
log. Review any skipped checks in the report. Planning never downloads keys,
uploads firmware or starts a restore. The selection applies to this plan only.

After **Download**, the notification shows the verified archive path.
**Use this IPSW** selects it as a local file and fills in the catalog SHA-1
for a later **Verify**. The previous AEA key, private key path and online option
are cleared. Selecting the file does not start a restore.

The progress display separates the optional whole-file checksum from the ZIP
scan. The scan uses uncompressed bytes when the total is known and file count
otherwise. After a successful scan, **Open logs folder** shows the JSON report
beside its matching `verify-*.log`. The report uses the same format as
`zalivka verify`. Check the coverage details for CRC-only files, skipped AEA
checks and unmapped IM4M measurements. Apple ticket signatures are authenticated
by the target device.

During a restore, the GUI shows the current phase from DFU preparation through
signing, iBoot, restoreOS and final acknowledgement. A completed file transfer
or checkpoint can still be followed by more work. Wait for the operation to
finish before disconnecting the Mac.

**Settings → Firmware folder** remembers the download directory across GUI
sessions. Clear the field to use the default directory again. Verification
options and the selected local IPSW are kept out of this setting.

## Command-line usage

The GUI selects the ECID from the connected Mac. Use the CLI for manual
ECID selection or to pass WKMS and AppleConnect files with
`--authorization-tokens` and `--apple-connect-data`.

Check an archive offline and list connected devices. Replace `firmware.ipsw`
with the local file name.

```sh
zalivka inspect firmware.ipsw --json
zalivka verify firmware.ipsw
zalivka detect --json
```

For a connected Mac, replace `HEX_ECID` with its identifier. The first command
checks the Revive plan. The second starts Revive.

```sh
zalivka plan firmware.ipsw --ecid HEX_ECID --revive --check-filesystems
zalivka revive firmware.ipsw --ecid HEX_ECID
```

To **erase and restore** the selected Mac, explicitly add `--erase` to the
`restore` command.

```sh
zalivka restore firmware.ipsw --ecid HEX_ECID --erase
```

## Guides

| Task | Guide |
| --- | --- |
| Set up the host or enter DFU | [USB setup](docs/usb.md) |
| Check a build, download firmware or understand skipped checks | [Firmware and restore commands](docs/firmware.md) |
| Configure a proxy or complete activation | [Network access and activation](docs/network.md) |
| Locate a journal or collect restoreOS evidence | [Languages and logs](docs/diagnostics.md) |
| Add a translation | [Language packs](locales/README.md) |
| Build, test and package the application | [Development](docs/development.md) |

## License

Zalivka source code is available under the [MIT License](LICENSE), except the
macvdmtool-derived USB-C implementation under [Apache-2.0](licenses/macvdmtool-APACHE-2.0.txt). Bundled Apple
USB drivers are proprietary. Read the
[driver provenance and licensing notes](packaging/apple-usb/README.md).

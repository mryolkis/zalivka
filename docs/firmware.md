# Firmware checks and restore commands

Examples use `zalivka` on the shell's `PATH`. Replace `HEX_ECID` with the hexadecimal identifier from `detect` and `firmware.ipsw` with your local file.

## Inspect and verify a local IPSW

These commands work without opening a USB device. Choose the options for the
checks you need. Only `verify --online` enables public FCS downloads.

```sh
zalivka inspect firmware.ipsw --json
zalivka verify firmware.ipsw
zalivka verify firmware.ipsw --checksum TRUSTED_SHA256
zalivka verify firmware.ipsw --online
zalivka verify firmware.ipsw --aea-key ARCHIVE_KEY_HEX
zalivka verify firmware.ipsw --aea-private-key public-fcs.pem
zalivka plan firmware.ipsw --identity 0
zalivka plan firmware.ipsw --identity 0 --check-filesystems
zalivka plan firmware.ipsw --identity 0 --check-filesystems --aea-private-key public-fcs.pem
```

`inspect` lists the build identities and their component counts. It reads the
manifest without retaining the component trees for every model. Use the
reported index and restore behavior when choosing an offline plan.

## Understanding the verification report

`verify` checks every ZIP stream and CRC, supported manifest digests, and the
measurements in embedded restore, cryptex and Centauri IM4M manifests. It
checks each ticket against the matching build identities, including hardware
identifiers, and reports payload types it cannot map. For Centauri the
controller IDs, the selected identity's Wireless1 digests and the tagged
top-level FTAB payloads must agree. During restore, returned TSS tickets
are checked against the selected identity and requested trusted digests.
This includes checking personalization metadata again if new nonces after
iBSS require a replacement ticket. The target device authenticates Apple's
cryptographic ticket signature.

For FTAB and UARP firmware, verification checks nested indexes even when a
digest covers the entire file. Containers that fit in the 2 MiB scan buffer
stay in memory. Larger uncompressed entries are read directly from the IPSW.
For a larger compressed container with one payload and its header in the first
block, verification can hash the payload during decompression. Large compressed
containers that require random access use temporary disk space.

For version 1 Secure Element firmware, the component report lists the checked
`update_payload_hashes`. Each SHA-256 covers the DER-encoded UPLD record for
the corresponding development or production update. ZIP CRC covers the full
file. If both records fit in the first block, the remaining data streams
without an extra copy. Otherwise the bundle is buffered up to 256 MiB.

### Encrypted images

Verification is offline by default. AEA profile 1 images can be checked with a
32-byte archive key (`--aea-key`, hex) or their public FCS PKCS#8 PEM key
(`--aea-private-key`). `--online` permits fetching public FCS keys from Apple.
Within that scan, images with the same fingerprint can reuse the last validated
PEM. Each image key is unwrapped and checked independently.
AEA checks authenticate the root header, every cluster and segment, and padding.
Supported plaintext is decompressed and checked against segment checksums and
BuildManifest digests. Supported compression methods are uncompressed, LZFSE,
LZVN, LZBITMAP, zlib and LZ4. Images are processed sequentially without creating
a temporary copy. Missing keys or unsupported profiles/compression are reported
as skipped checks. The report lists them separately from verified plaintext.

The JSON report includes per-file coverage, each identity's component digest
status, AEA authentication and plaintext results, and embedded IM4M comparisons.
Files without a manifest digest are explicitly identified as checked only by
ZIP CRC. `--checksum` additionally accepts a trusted SHA-1 or SHA-256 for the
entire archive. The report records the matching checksum in lowercase hex,
or `null` if no checksum was supplied. The `firmware` object identifies the
version, build, supported products and SHA-256 of the original
`BuildManifest.plist`. The manifest hash identifies the metadata alone.

## Plan a restore without starting it

`plan --identity` selects a build identity by index for an offline check. Use
`plan firmware.ipsw --ecid HEX_ECID` to select an identity for a connected device.
`--identity` and `--ecid` are mutually exclusive. Add `--revive` to check the
Revive path. A connected plan requires DFU mode. If two devices report the
same ECID, disconnect the extra device before planning or starting a restore.
For SoC DFU, the plan checks the security domain against the selected identity
when the device reports one. For Port DFU, it checks the controller metadata,
the UARP payloads selected for its board and revision, and the manifest digest
of the selected digest list. In this case `port_controller_checked` is true
and `hardware_checked` remains false until SoC DFU is available.

The default plan checks the attestation mode and boot components and reports
the OS image size. Add `--check-filesystems` to scan the OS and any declared
recoveryOS image offline. This also checks that the declared companion
identity exists and uses the same security domain. Shared images are read
once and must match both identities.
`filesystem_checks` lists the checked files, manifest digests, CRC-only
coverage and any skipped checks, including encrypted content that requires
a key. It is `null` for the default plan. With `--check-filesystems`, supply
either `--aea-key ARCHIVE_KEY_HEX` or `--aea-private-key FILE.pem` to check
encrypted content locally. Planning never contacts Apple or uploads firmware.
Use `verify --online` for public FCS key retrieval or `verify` to check the
whole archive.

## Download, Revive and Restore

**Restore erases the target Mac.** Check the ECID before using `--erase`. Revive uses the Update identity.

Use `detect` to find the connected device and copy its hexadecimal ECID.

```sh
zalivka detect --json
```

To download compatible firmware without starting an operation, use `fetch`.

```sh
zalivka fetch --ecid HEX_ECID
```

Choose **one** operation. To update the firmware and recoveryOS, use Revive.

```sh
zalivka revive firmware.ipsw --ecid HEX_ECID
```

For a full restore, confirm the ECID first. **This command erases the Mac.**

```sh
zalivka restore firmware.ipsw --ecid HEX_ECID --erase
```

Omit `firmware.ipsw` from `revive` or `restore` to select and download compatible
firmware automatically. `--firmware-dir` chooses the automatic download directory
and cannot be combined with a local IPSW path. Restore and Revive verify the
required boot components and selected filesystem images before booting the target,
including before the controller upload in Port DFU. Other components are
verified when requested. Automatic restore opens cached
IPSWs without rehashing the entire archive. An explicit `fetch` or GUI
**Download** checks the full catalog SHA-1 even on a cache hit and shows the
verified path. If an existing archive fails that check, Zalivka leaves it in
place. Move it aside or choose a different cache directory before retrying.
New downloads check Apple's SHA-1 as bytes arrive.
Use `verify` for an explicit scan of all ZIP entries and manifest digests.
Compressed filesystem images require space in the host's temporary directory.
During preparation Zalivka checks the ZIP CRC and applicable filesystem digests
while reading each image. A shared restore and recoveryOS image is checked
against both identities in one pass. If an encrypted image cannot be checked
offline, the journal reports the skipped content check.

## Transfers and completion

For source boot objects, Zalivka checks the ZIP stream and applicable manifest
digests as it sends data. It withholds `FileDataDone` on a failed check.
When restoreOS requests a chunk size, the client honors it up to 128 KiB.
The default is 8 KiB. AEA headers also use at most 8 KiB per message so the
Mac can request a key before receiving larger blocks.

On reconnect, Zalivka checks the device and protocol again. It never replays
`StartRestore`. A reported failure or crash ends the operation even if the
USB link drops at the same time. Success requires a valid final status, any
required attestation, completion of pending requests, acknowledgement and
closure of the restore channel.

## Interrupted downloads

An interrupted download leaves a locked `.part` file until the active job
finishes. Run the same download again to resume. If a server rejects the
requested range, the client retains the existing partial until it receives a
valid replacement response and its first data. A failed final checksum resets
the corrupt partial. Closing the GUI during a download, plan or verification requests
cancellation and waits for pending writes to finish.

Use `zalivka --help` or `zalivka <command> --help` for additional commands and
options.

[Back to Zalivka](../README.md)

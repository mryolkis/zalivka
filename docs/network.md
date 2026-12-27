# Network access and activation

The host needs access to Apple services for firmware downloads and restoration.
Proxy selection is shared by firmware/asset downloads, TSS signing requests,
and FDR tunnels. No proxy configuration inside Zalivka is required.

| Capability | Linux | macOS | Windows |
| --- | --- | --- | --- |
| System proxy settings and exclusions | libproxy (GNOME, KDE, sysconfig) | CFNetwork (active system settings) | Current-user Windows settings |
| Automatic proxy configuration (PAC) | Native libproxy PAC engine | Native CFNetwork PAC engine | WinHTTP |
| WPAD | DNS discovery through libproxy | System referrals, cached DHCP option 252, then DNS | WinHTTP discovery |
| Current-user Kerberos / Negotiate | System GSSAPI credential cache | Apple GSS.framework / SSO | SSPI |
| NTLM | GSS NTLM provider, if installed | Requires an available GSS NTLM provider | SSPI |
| Corporate certificate authorities | System certificate store | System certificate store | Windows certificate store |

HTTP CONNECT, TLS to an HTTPS proxy, SOCKS4/4a and SOCKS5/5h are supported.
On macOS, the **Secure Web Proxy (HTTPS)** system setting specifies an HTTP
CONNECT proxy for HTTPS destinations. The `https://` scheme in a proxy URL
specifies TLS to the proxy itself. Explicit proxy URL credentials support HTTP
Basic and SOCKS authentication.

CONNECT proxies that accept a Kerberos ticket without returning a final server
token are supported. If the proxy supplies a final token, it must validate and
complete the GSSAPI exchange. Destination TLS certificate verification remains
enabled in both cases.

On macOS, PAC scripts are downloaded directly at their configured HTTP(S) URL,
then evaluated by CFNetwork. This avoids CFNetwork's implicit HTTP-to-HTTPS PAC
upgrade. HTTPS PAC servers use the system certificate store. Invalid certificates
remain errors. Failed automatic DHCP discovery proceeds to DNS discovery and
system routes. A failed PAC referral can use another route explicitly supplied
by CFNetwork. A direct connection requires an explicit `DIRECT` route.

On Linux and macOS, a nonempty `HTTP_PROXY`/`HTTPS_PROXY` (or lowercase equivalent)
overrides desktop settings for that destination scheme. `ALL_PROXY` is the
fallback. `NO_PROXY`/`no_proxy` supplies exclusions for that environment proxy.
The examples below apply a proxy to a single download.

```sh
HTTPS_PROXY=http://proxy.example:3128 zalivka fetch --ecid 0x123456789ABC
HTTPS_PROXY=socks5h://proxy.example:1080 zalivka fetch --ecid 0x123456789ABC
```

Windows keeps its system-settings-first policy, with environment settings used
when no system policy is configured. PAC route lists on Linux and macOS are
tried in order. A route can fall back to a direct connection only if the native
resolver explicitly returns `DIRECT`. A failed connection can try the next
configured route. Proxy failover never replays a POST already sent to the destination. PAC loading/evaluation and discovery behavior follow the native
resolver, including the installed libproxy version's policy on PAC errors.

Kerberos requires a valid ticket for the current user (domain login/SSO, or
`kinit` on Linux), working realm/DNS configuration, and a registered
`HTTP/proxy-host` service principal. Zalivka uses the existing credential cache.
It does not prompt for a domain password or delegate user credentials. HTTP 407
Negotiate challenges and the server's final mutual-authentication token are
processed before the tunnel becomes usable. Linux NTLM additionally needs a
provider such as `gss-ntlmssp` and credentials available to that provider.

## Host requirements and certificate trust

On Linux, see the [desktop and network dependencies](usb.md#linux-usb-setup).
macOS uses built-in CFNetwork, SystemConfiguration and GSS frameworks.

HTTPS downloads use the host's system certificate trust on Windows, macOS and
Linux. A corporate TLS interception proxy can serve IPSW downloads when its CA
is installed and trusted on that host. On Linux, restart Zalivka after changing
the system CA bundle so the new roots are loaded.

For FDR, the target Mac establishes TLS through Zalivka's tunnel. The network
must allow CONNECT to `tbsc.apple.com:443` without TLS interception. The host's
corporate trust roots do not apply to that connection.

## Mac images in the GUI

The GUI identifies Macs locally using their chip and board IDs. On the first
connection for a known model, it requests a PNG from `https://img.appledb.dev`.
The URL contains a public image key and a representative color. The request
omits the Mac's ECID and serial number. The GUI caches images locally
(`%LOCALAPPDATA%\zalivka\mac-images` on Windows). If the image is
unavailable, the GUI shows a USB icon. Firmware selection and restore work
independently of AppleDB.

## Activation

After restoration, connect the Mac itself to Wi-Fi or Ethernet if it displays
an activation screen. A successful restore does not confirm activation.

[Back to Zalivka](../README.md)

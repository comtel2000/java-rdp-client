# java-rdp-client
[![CI](https://github.com/comtel2000/java-rdp-client/actions/workflows/ci.yml/badge.svg)](https://github.com/comtel2000/java-rdp-client/actions/workflows/ci.yml)  [![Maven Central Version](https://img.shields.io/maven-central/v/io.github.comtel2000/java-rdp-client)](https://central.sonatype.com/artifact/io.github.comtel2000/java-rdp-client)  [![License](https://img.shields.io/badge/license-Apache_2-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)

High-performance, pure Java 21 Windows RDP desktop client (`io.github.comtel2000.javardpclient`) and embeddable Java Swing component with zero external runtime dependencies.

- GitHub: `https://github.com/comtel2000/java-rdp-client`
- Maven coordinates: `io.github.comtel2000:java-rdp-client:0.1.0-SNAPSHOT`

## Features

- **Windows RDP Protocol Support**:
  - X.224 Negotiation (`PROTOCOL_HYBRID` / NLA, `PROTOCOL_SSL`)
  - TLS 1.2 / 1.3 + CredSSP v2–v6 (NLA) with pure Java NTLMv2 (`Md4`, `NtlmV2`, `CredSspClient`)
  - T.125 MCS & T.124 GCC Conference setup and RDPBCGR capability/licensing negotiation
  - MS-RDPBCGR Fast-Path Output & Fast-Path Input (keyboard scancodes, Unicode fallback, mouse move/buttons/wheel, Ctrl+Alt+Del)
- **High-Performance Graphics & Codecs**:
  - RemoteFX (`CODEC_GUID_REMOTEFX` — RLGR1/RLGR3 + 3-level 2D LeGall 5/3 IDWT + fixed-point ICT)
  - NSCodec (`CODEC_GUID_NSCODEC` — YCoCg + RLE)
  - 15/16/24-bit RLE, 32-bit RDP 6.0 Planar, and raw bitmaps
  - Coalesced dirty-region tracking in `Framebuffer` (`DataBufferInt`) uploaded incrementally to a hardware-accelerated Swing `VolatileImage`
  - Remote cursor shape & hotspot rendering (`PointerDecoder`)
- **Desktop Mirroring (`IRDPSRAPISharingSession`)**:
  - Simultaneous local + remote desktop view and interactive control using Windows Desktop Sharing (`RdpComApi.RDPSession`)
  - `RaInvitation` XML parser with automatic X.509 (`CE` / `KH2` / `KH`) certificate pinning and `encomsp` control-level events
  - Guest-side `RdpMirrorHost` Java wrapper and standalone `scripts/start-rdp-mirror.ps1` PowerShell host
- **Swing Embedding**:
  - Drop-in `RdpPanel` (`javax.swing.JPanel`) with aspect-ratio-preserving scaling, zoom controls, and `hideLocalCursor` support

## Embedding in a Java Swing Application

```java
RdpConnectionConfig config = RdpConnectionConfig.builder("192.168.1.50")
        .port(3389)
        .domain("WORKGROUP")
        .username("Administrator")
        .password("secret")
        .desktopSize(1920, 1080)
        .enableNla(true)
        .build();

RdpPanel rdpPanel = new RdpPanel(config);
frame.add(new JScrollPane(rdpPanel), BorderLayout.CENTER);
```

## Build & Run (with `mise`)

1. Copy `.env.local.example` to `.env.local` (already created and git-ignored) and fill in your test VM credentials:
   ```dotenv
   RDP_HOST=127.0.0.1
   RDP_PORT=3390
   RDP_USER=your-user
   RDP_PASSWORD=your-password
   ```
2. Run tasks with `mise`:
   ```powershell
   mise trust
   mise run test
   mise run run
   ```

Or directly with Maven:
```powershell
mvn test package
java -cp target/java-rdp-client-0.1.0-SNAPSHOT.jar io.github.comtel2000.javardpclient.swing.RdpDesktopApp
```

## Desktop Mirroring Settings (`IRDPSRAPISharingSession`)

Desktop mirroring lets the local user and remote `java-rdp-client` viewers view and interactively control the same Windows desktop simultaneously.

### 1. Guest Host — Standalone PowerShell (`scripts/start-rdp-mirror.ps1`)

Run directly on the Windows guest (automatically relaunches in `-Sta` if invoked from an MTA shell):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\start-rdp-mirror.ps1 -Port 3391 -Password "my-secret" -ControlLevel 3
```

| Parameter | Default | Allowed Values / Range | Description |
| --- | --- | --- | --- |
| `-Port` | `3391` | `0`–`65535` | Fixed TCP port pinned via `PortId` (`0` lets Windows choose dynamically) |
| `-Password` | auto-generated | string | Invitation password required from viewers (random URL-safe string if omitted) |
| `-AllowEmptyPassword` | `$false` | switch | Allows empty password when `-Password` is omitted |
| `-AuthId` | `java-rdp-client` | string | Invitation ticket `ID` attribute matched during viewer authentication |
| `-GroupName` | `java-rdp-client-mirror` | string | Invitation group name passed to `CreateInvitation` |
| `-AttendeeLimit` | `4` | `1`–`32` | Maximum concurrent mirrored viewers |
| `-ControlLevel` | `3` | `1`–`5` | Control granted on connect (`1` = None, `2` = View-only, `3` = Interactive, `4` = ReqView, `5` = ReqInteractive) |
| `-ColorDepth` | `32` | `16`, `24`, `32` | Desktop sharing color depth (falls back if enforced by host desktop) |
| `-HttpPort` | `0` | `0`–`65535` | Optional HTTP listener port serving raw invitation XML at `/invitation` (`0` = disabled) |
| `-DurationSeconds` | `0` | `0`–`86400` | Auto-stop timeout in seconds (`0` = run until closed) |
| `-Quiet` | `$false` | switch | Prints only `INVITATION_XML:` and `READY` instead of setting summary headers |

### 2. Guest Host — Java Wrapper (`RdpMirrorHost`)

Launch from CLI on the Windows guest:

```powershell
java -cp target/java-rdp-client-0.1.0-SNAPSHOT.jar io.github.comtel2000.javardpclient.mirror.RdpMirrorHost --port 3391 --password "my-secret" --control 3 --http-port 8091
```

| CLI Flag | Builder Method | Default | Description |
| --- | --- | --- | --- |
| `--port <0-65535>` | `.port(int)` | `3391` | Fixed listening TCP port (`0` = dynamic) |
| `--password <secret>` | `.password(String)` | auto-generated | Viewer invitation password |
| `--allow-empty-password` | `.allowEmptyPassword(boolean)` | `false` | Permit a blank invitation password |
| `--auth-id <id>` | `.authId(String)` | `java-rdp-client` | Invitation `ID` attribute (`WorkingDir` on wire) |
| `--group <name>` | `.groupName(String)` | `java-rdp-client-mirror` | `CreateInvitation` group name |
| `--limit <1-32>` | `.attendeeLimit(int)` | `4` | Maximum concurrent attendees |
| `--control <1-5>` | `.controlLevel(int)` | `3` | `CONTROL_NONE (1)`, `CONTROL_VIEW (2)`, `CONTROL_INTERACTIVE (3)`, `CONTROL_REQ_VIEW (4)`, `CONTROL_REQ_INTERACTIVE (5)` |
| `--color-depth <16\|24\|32>` | `.colorDepth(int)` | `32` | Color depth (`16`, `24`, or `32`) |
| `--http-port <port>` | `.httpPort(int)` | `0` | Embedded JDK HTTP server serving `/invitation` (XML) and `/health` (`OK`) |
| — | `.startupTimeoutMs(long)` | `15000` | Wait timeout for `READY` and invitation XML |
| — | `.eventListener(Consumer<String>)` | `null` | Callback receiving host stdout events (`EVENT:ATTENDEE_CONNECTED`, etc.) |

### 3. Viewer Client (`RdpDesktopApp` & `RdpConnectionConfig`)

#### In the Swing Toolbar (**Mirror...** dialog)

| Field | Required | Description |
| --- | --- | --- |
| **Invitation XML** | Yes | Full `<E><A .../><C><T ...><L .../></T></C></E>` string printed by `start-rdp-mirror.ps1` or `RdpMirrorHost` |
| **Invitation Password** | If set | Matches host `-Password` / `--password` |
| **Viewer Name** | No | Attendee display name reported to the guest session (defaults to `Viewer`) |
| **Host Override (optional)** | Only for NAT / tunnels | Overrides `<L N="..."/>` (for example `127.0.0.1` when VirtualBox forwards `127.0.0.1:3391` to `10.0.2.15:3391`) |
| **Port Override (optional)** | Only for NAT / tunnels | Overrides `<L P="..."/>` if host-side port differs from guest `PortId` |

#### Programmatic Configuration (`RdpConnectionConfig`)

```java
RaInvitation invitation = RaInvitation.parse(invitationXml);
RdpConnectionConfig config = RdpConnectionConfig.builder(invitation)
        .username("Viewer")
        .password("my-secret")
        .host("127.0.0.1") // optional override for NAT / SSH tunnel
        .port(3391)        // optional override
        .enableRfx(true)
        .build();
```

Notes:
- `RdpConnectionConfig.builder(RaInvitation)` (or `.invitation(...)` / `.invitationXml(...)`) automatically sets `enableNla(false)` and configures `TrustVerifier` from the invitation's `CE` certificate (or `KH2` / `KH` hash).
- On a VirtualBox NAT guest, ensure the guest TCP port (e.g. `3391`) is forwarded in VirtualBox network settings and allowed in the Windows guest firewall.

## License

[Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0)

Trademarks:

Microsoft®, Windows®, and RemoteFX® are registered trademarks of Microsoft Corporation. Java™ is a registered trademark of Oracle and/or its affiliates. Other trademarks and logos are the property of their respective owners.

This project is an unofficial piece of software and is not affiliated with or endorsed by Microsoft Corporation or Oracle.

THERE IS NO WARRANTY FOR THE PROGRAM, TO THE EXTENT PERMITTED BY APPLICABLE LAW. EXCEPT WHEN OTHERWISE STATED IN WRITING THE COPYRIGHT HOLDERS AND/OR OTHER PARTIES PROVIDE THE PROGRAM "AS IS" WITHOUT WARRANTY OF ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE. THE ENTIRE RISK AS TO THE QUALITY AND PERFORMANCE OF THE PROGRAM IS WITH YOU. SHOULD THE PROGRAM PROVE DEFECTIVE, YOU ASSUME THE COST OF ALL NECESSARY SERVICING, REPAIR OR CORRECTION.

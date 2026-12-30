# AGENTS.md — Developer & AI Agent Guide for `java-rdp-client`

This file documents the architecture, build commands, coding conventions, and testing expectations for **java-rdp-client** (`io.github.comtel2000:java-rdp-client`).

---

## Project Overview

`java-rdp-client` is a pure-Java 21, zero-runtime-dependency Remote Desktop Protocol (RDP) client library with an embeddable Swing UI (`RdpPanel`), standalone Swing demo app (`RdpDesktopApp`), and Windows Desktop Mirroring support (`IRDPSRAPISharingSession` / Remote Assistance).

---

## Tech Stack & Toolchain

| Component | Details |
| :--- | :--- |
| **Language** | Java 21 (`--release 21`, no preview features; avoid Java 22+ unnamed `_` patterns) |
| **Build** | Maven (`pom.xml`), `spotless-maven-plugin`, `cyclonedx-maven-plugin` |
| **Runtime Dependencies** | **None** (pure Java SE 21 standard library only) |
| **Test Framework** | JUnit Jupiter (`org.junit.jupiter:junit-jupiter:6.1.3`, `test` scope) |
| **Task Runner** | `mise` (`mise.toml`) |
| **Formatter** | Google Java Format via Spotless (`spotless:apply` / `spotless:check`) |

---

## Minimal Dependencies Policy

Keep runtime dependencies at **zero**. Protocol codecs (X.224, MCS/GCC, CredSSP/NTLMv2/MD4, RLE, NSCodec, RemoteFX, Encomsp/RA) and Swing rendering (`Framebuffer`, `VolatileImage`) are implemented directly on the JDK 21 standard library (`javax.net.ssl`, `java.nio`, `java.awt.image`, `javax.swing`). Do not introduce third-party runtime libraries without explicit approval.

---

## Architecture

| Package / Path | Purpose |
| :--- | :--- |
| `io.github.comtel2000.javardpclient.api` | Public client API (`RdpClient`, `RdpConnectionConfig`, `RdpCursor`, `RdpSessionListener`, `RdpSessionState`, `RdpStats`, `TrustVerifier`) |
| `io.github.comtel2000.javardpclient.codec` | Pixel and pointer decoders (`RleBitmapDecoder`, `NsCodecDecoder`, `RemoteFxDecoder`, `PointerDecoder`) |
| `io.github.comtel2000.javardpclient.graphics` | `DataBufferInt`-backed `Framebuffer` with dirty-region tracking and zero-copy Swing `BufferedImage` integration |
| `io.github.comtel2000.javardpclient.mirror` | Embedded Windows guest mirroring helper (`RdpMirrorHost`) wrapping `start-rdp-mirror.ps1` |
| `io.github.comtel2000.javardpclient.protocol.crypto` | ASN.1 DER, CredSSP/TSRequest, NTLMv2, and MD4 authentication primitives |
| `io.github.comtel2000.javardpclient.protocol.io` | TPKT transport and little/big-endian `ByteReader` / `ByteWriter` |
| `io.github.comtel2000.javardpclient.protocol.mcs` | X.224 / T.125 MCS PDU codec and GCC conference data |
| `io.github.comtel2000.javardpclient.protocol.ra` | Remote Assistance invitation parser (`RaInvitation`) and `ENCOMSP` virtual channel codec (`EncomspCodec`) |
| `io.github.comtel2000.javardpclient.protocol.rdp` | Core RDP PDUs, capability sets, constants, and Fast-Path input encoder (`RdpInputEncoder`) |
| `io.github.comtel2000.javardpclient.protocol.x224` | ISO 8073 X.224 Connection Request / Confirm negotiation |
| `io.github.comtel2000.javardpclient.swing` | Embeddable `RdpPanel`, `SwingKeyMapper`, and standalone `RdpDesktopApp` |
| `scripts/start-rdp-mirror.ps1` | Standalone PowerShell host exposing Windows `IRDPSRAPISharingSession` (also bundled in `io/github/comtel2000/javardpclient/mirror/`) |

---

## Build & Verification Commands

```bash
# Format code with Google Java Format via Spotless
mvn spotless:apply
# or: mise run format

# Check formatting without modifying files
mvn spotless:check
# or: mise run format-check

# Compile, run headless unit tests, and package JAR + CycloneDX SBOM (target/bom.json, target/bom.xml)
mvn clean test package
# or: mise run verify

# Generate SBOM only
mvn cyclonedx:makeAggregateBom
# or: mise run sbom

# Launch the standalone Swing demo app
mise run run
```

---

## Code Style & Performance Guidelines

1. **Formatting & Headers**: Run `mvn spotless:apply` before finalizing changes. Do not add license header comments to individual `.java` source files (project licensing is declared in `LICENSE` and `pom.xml`).
2. **Compiler Strictness**: Keep code clean under `javac -Xlint:all -Werror --release 21`. Do not ignore warnings or suppress unchecked casts unnecessarily.
3. **Zero-Allocation Hot Paths**: Avoid per-tile/per-frame allocations in `RleBitmapDecoder`, `NsCodecDecoder`, `RemoteFxDecoder`, `PointerDecoder`, and `Framebuffer`. Reuse scratch arrays/buffers and operate on primitive `int[]` ARGB pixels directly.
4. **Swing Threading**: Never block the AWT Event Dispatch Thread (`EDT`) with network I/O. Perform socket/TLS reads on the session worker thread and coalesce repaints via `Framebuffer` + `VolatileImage` in `RdpPanel`.
5. **Windows Desktop Mirroring (`IRDPSRAPISharingSession`)**:
   - Mirror connections authenticate via `TS_INFO_PACKET` (`password="*"`, `AlternateShell` = invitation password, `WorkingDir` = invitation `ID`).
   - Windows `CTRL_LEVEL` starts at `1=NONE, 2=VIEW, 3=INTERACTIVE` (default control level for interactive mirroring is `3`), and the host script (`scripts/start-rdp-mirror.ps1`) must run with `-Sta` and pump WinForms events.

---

## Testing Guidelines

- All JUnit tests must run headlessly (`-Djava.awt.headless=true` is configured in `pom.xml`) without requiring a live Windows VM or external network access.
- Place tests under `src/test/java/io/github/comtel2000/javardpclient/...` mirroring the production package structure.
- After any code change, run `mvn spotless:check clean test package` to verify formatting, compilation, all unit tests, and SBOM generation.

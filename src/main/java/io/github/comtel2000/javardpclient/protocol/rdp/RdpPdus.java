package io.github.comtel2000.javardpclient.protocol.rdp;

import io.github.comtel2000.javardpclient.api.RdpConnectionConfig;
import io.github.comtel2000.javardpclient.protocol.io.ByteReader;
import io.github.comtel2000.javardpclient.protocol.io.ByteWriter;
import java.nio.charset.StandardCharsets;

/**
 * Builders and parsers for MS-RDPBCGR Security Info, Share Control, Share Data, and Licensing PDUs.
 */
public final class RdpPdus {

  private RdpPdus() {}

  public static byte[] buildClientInfoPdu(RdpConnectionConfig config, int userChannelId) {
    ByteWriter w = new ByteWriter(512);
    // TS_SECURITY_HEADER (4 bytes)
    w.writeU16LE(RdpConstants.SEC_INFO_PKT);
    w.writeU16LE(0);

    String wireDomain = config.isMirrorMode() ? "" : config.domain();
    String wireUser =
        config.isMirrorMode() && config.username().isBlank() ? "Viewer" : config.username();
    String rawPass = new String(config.password());
    String wirePassword = config.isMirrorMode() ? "*" : rawPass;
    String wireAltShell =
        config.isMirrorMode()
            ? (config.alternateShell().isEmpty() ? rawPass : config.alternateShell())
            : config.alternateShell();
    String wireWorkingDir =
        config.isMirrorMode()
            ? (config.workingDir().isEmpty() ? config.invitation().authId() : config.workingDir())
            : config.workingDir();

    // TS_INFO_PACKET
    w.writeU32LE(0); // CodePage
    int flags =
        0x00000001 // INFO_MOUSE
            | 0x00000002 // INFO_DISABLECTRLALTDEL
            | 0x00000010 // INFO_UNICODE
            | 0x00000020 // INFO_MAXIMIZESHELL
            | 0x00000040 // INFO_LOGONNOTIFY
            | 0x00000100; // INFO_ENABLEWINDOWSKEY
    if (!wirePassword.isEmpty() || !wireAltShell.isEmpty()) {
      flags |= 0x00000008; // INFO_AUTOLOGON
    }
    w.writeU32LE(flags);

    byte[] domBytes = wireDomain.getBytes(StandardCharsets.UTF_16LE);
    byte[] usrBytes = wireUser.getBytes(StandardCharsets.UTF_16LE);
    byte[] pwdBytes = wirePassword.getBytes(StandardCharsets.UTF_16LE);
    byte[] altBytes = wireAltShell.getBytes(StandardCharsets.UTF_16LE);
    byte[] wdBytes = wireWorkingDir.getBytes(StandardCharsets.UTF_16LE);

    w.writeU16LE(domBytes.length);
    w.writeU16LE(usrBytes.length);
    w.writeU16LE(pwdBytes.length);
    w.writeU16LE(altBytes.length);
    w.writeU16LE(wdBytes.length);

    w.writeBytes(domBytes);
    w.writeU16LE(0);
    w.writeBytes(usrBytes);
    w.writeU16LE(0);
    w.writeBytes(pwdBytes);
    w.writeU16LE(0);
    w.writeBytes(altBytes);
    w.writeU16LE(0);
    w.writeBytes(wdBytes);
    w.writeU16LE(0);

    // TS_EXTENDED_INFO_PACKET
    w.writeU16LE(2); // AF_INET
    byte[] clientIp = "127.0.0.1\0".getBytes(StandardCharsets.UTF_16LE);
    w.writeU16LE(clientIp.length);
    w.writeBytes(clientIp);
    byte[] clientDir = "C:\\Windows\\System32\\mstscax.dll\0".getBytes(StandardCharsets.UTF_16LE);
    w.writeU16LE(clientDir.length);
    w.writeBytes(clientDir);
    w.writeZeros(172); // clientTimeZone
    w.writeU32LE(0); // clientSessionId

    int perfFlags = 0x00000002 | 0x00000004; // DISABLE_FULLWINDOWDRAG | DISABLE_MENUANIMATIONS
    if (!config.enableWallpaper()) {
      perfFlags |= 0x00000001; // DISABLE_WALLPAPER
    }
    if (config.enableFontSmoothing()) {
      perfFlags |= 0x00000080; // ENABLE_FONT_SMOOTHING
    }
    w.writeU32LE(perfFlags);
    w.writeU16LE(0); // cbAutoReconnectLen

    return w.toByteArray();
  }

  public static byte[] buildConfirmActivePdu(
      int userChannelId, long shareId, RdpConnectionConfig config, DemandActiveInfo serverCaps) {
    RdpCapabilities.EncodedCapabilities caps =
        RdpCapabilities.buildConfirmCapabilities(config, serverCaps);
    byte[] sourceDesc = "MSTSC\0".getBytes(StandardCharsets.US_ASCII);

    ByteWriter body = new ByteWriter(64 + caps.data().length);
    body.writeU32LE(shareId);
    body.writeU16LE(0x03EA); // originatorId = 1002 (server channel)
    body.writeU16LE(sourceDesc.length);
    body.writeU16LE(4 + caps.data().length); // lengthCombinedCapabilities
    body.writeBytes(sourceDesc);
    body.writeU16LE(caps.count());
    body.writeU16LE(0); // pad2Octets
    body.writeBytes(caps.data());

    return wrapShareControlPdu(
        RdpConstants.PDUTYPE_CONFIRMACTIVEPDU, userChannelId, body.toByteArray());
  }

  public static byte[] buildFrameAcknowledgePdu(int userChannelId, long shareId, long frameId) {
    ByteWriter data = new ByteWriter(4);
    data.writeU32LE(frameId);
    return wrapShareDataPdu(
        RdpConstants.PDUTYPE2_FRAME_ACKNOWLEDGE, userChannelId, shareId, data.toByteArray());
  }

  public static byte[] buildSynchronizePdu(int userChannelId, long shareId, int targetChannelId) {
    ByteWriter data = new ByteWriter(4);
    data.writeU16LE(1); // messageType = SYNCMSGTYPE_SYNC
    data.writeU16LE(targetChannelId);
    return wrapShareDataPdu(
        RdpConstants.PDUTYPE2_SYNCHRONIZE, userChannelId, shareId, data.toByteArray());
  }

  public static byte[] buildControlPdu(int userChannelId, long shareId, int action) {
    ByteWriter data = new ByteWriter(8);
    data.writeU16LE(action);
    data.writeU16LE(0); // grantId
    data.writeU32LE(0); // controlId
    return wrapShareDataPdu(
        RdpConstants.PDUTYPE2_CONTROL, userChannelId, shareId, data.toByteArray());
  }

  public static byte[] buildFontListPdu(int userChannelId, long shareId) {
    ByteWriter data = new ByteWriter(8);
    data.writeU16LE(0); // numberFonts
    data.writeU16LE(0); // totalNumFonts
    data.writeU16LE(0x0003); // listFlags = FONTLIST_FIRST | FONTLIST_LAST
    data.writeU16LE(50); // entrySize
    return wrapShareDataPdu(
        RdpConstants.PDUTYPE2_FONT_LIST, userChannelId, shareId, data.toByteArray());
  }

  public static byte[] buildRefreshRectPdu(int userChannelId, long shareId, int width, int height) {
    ByteWriter data = new ByteWriter(12);
    data.writeU8(1); // numberOfAreas
    data.writeZeros(3); // pad3Octets
    data.writeU16LE(0);
    data.writeU16LE(0);
    data.writeU16LE(Math.max(0, width - 1));
    data.writeU16LE(Math.max(0, height - 1));
    return wrapShareDataPdu(
        RdpConstants.PDUTYPE2_REFRESH_RECT, userChannelId, shareId, data.toByteArray());
  }

  public static byte[] buildSuppressOutputPdu(
      int userChannelId, long shareId, boolean allowDisplayUpdates, int width, int height) {
    ByteWriter data = new ByteWriter(12);
    data.writeU8(allowDisplayUpdates ? 1 : 0);
    data.writeZeros(3);
    if (allowDisplayUpdates) {
      data.writeU16LE(0);
      data.writeU16LE(0);
      data.writeU16LE(Math.max(0, width - 1));
      data.writeU16LE(Math.max(0, height - 1));
    }
    return wrapShareDataPdu(
        RdpConstants.PDUTYPE2_SUPPRESS_OUTPUT, userChannelId, shareId, data.toByteArray());
  }

  public static byte[] buildNewLicenseRequestStub(byte[] clientRandom) {
    // Minimal CLIENT_NEW_LICENSE_REQUEST if server asks for license instead of VALID_CLIENT alert
    ByteWriter body = new ByteWriter(64);
    body.writeU32LE(0x00000102L); // KEY_EXCHANGE_ALG_RSA
    body.writeU32LE(0x00000002L); // PLATFORM_ID (Windows)
    body.writeBytes(clientRandom); // 32 bytes
    body.writeU16LE(0); // EncryptedPreMasterSecret type
    body.writeU16LE(0); // length
    body.writeU16LE(0x000F); // ClientUserName type
    body.writeU16LE(2);
    body.writeU16LE(0);
    body.writeU16LE(0x0010); // ClientMachineName type
    body.writeU16LE(2);
    body.writeU16LE(0);

    byte[] payload = body.toByteArray();
    ByteWriter sec = new ByteWriter(8 + payload.length);
    sec.writeU16LE(RdpConstants.SEC_LICENSE_PKT);
    sec.writeU16LE(0);
    sec.writeU8(RdpConstants.NEW_LICENSE_REQUEST);
    sec.writeU8(0x02); // PREAMBLE_VERSION_2_0
    sec.writeU16LE(4 + payload.length);
    sec.writeBytes(payload);
    return sec.toByteArray();
  }

  public static byte[] wrapShareControlPdu(int pduType, int sourceId, byte[] body) {
    int totalLen = 6 + body.length;
    ByteWriter w = new ByteWriter(totalLen);
    w.writeU16LE(totalLen);
    w.writeU16LE((pduType & 0x0F) | 0x0010); // version = 1 (0x0010)
    w.writeU16LE(sourceId);
    w.writeBytes(body);
    return w.toByteArray();
  }

  public static byte[] wrapShareDataPdu(int pduType2, int sourceId, long shareId, byte[] dataBody) {
    int totalLen = 18 + dataBody.length;
    ByteWriter w = new ByteWriter(totalLen);
    w.writeU16LE(totalLen);
    w.writeU16LE(RdpConstants.PDUTYPE_DATAPDU | 0x0010);
    w.writeU16LE(sourceId);
    w.writeU32LE(shareId);
    w.writeU8(0); // pad1
    w.writeU8(1); // streamId = STREAM_LOW
    w.writeU16LE(dataBody.length); // uncompressedLength
    w.writeU8(pduType2);
    w.writeU8(0); // compressedType
    w.writeU16LE(0); // compressedLength
    w.writeBytes(dataBody);
    return w.toByteArray();
  }

  public record DemandActiveInfo(
      long shareId,
      int serverChannelId,
      int desktopWidth,
      int desktopHeight,
      long serverMaxRequestSize,
      boolean serverSupportsSurfaceCmds,
      boolean serverSupportsRfx,
      boolean serverSupportsNsCodec) {}

  public static DemandActiveInfo parseDemandActive(ByteReader r, int pduSource) {
    long shareId = r.readU32LE();
    int lenSrcDesc = r.readU16LE();
    r.readU16LE(); // lenCombinedCaps
    r.skip(lenSrcDesc);
    int numCaps = r.readU16LE();
    r.skip(2); // pad

    int width = 0;
    int height = 0;
    long maxRequestSize = 0;
    boolean supportsSurfaceCmds = false;
    boolean supportsRfx = false;
    boolean supportsNsCodec = false;

    for (int i = 0; i < numCaps && r.remaining() >= 4; i++) {
      int capType = r.readU16LE();
      int capLen = r.readU16LE();
      if (capLen < 4 || capLen - 4 > r.remaining()) {
        break;
      }
      ByteReader cap = r.slice(capLen - 4);
      switch (capType) {
        case RdpCapabilities.CAPSTYPE_BITMAP -> {
          if (cap.remaining() >= 12) {
            cap.skip(8); // preferredBpp, receive1, receive4, receive8
            width = cap.readU16LE();
            height = cap.readU16LE();
          }
        }
        case RdpCapabilities.CAPSTYPE_MULTIFRAGMENTUPDATE -> {
          if (cap.remaining() >= 4) {
            maxRequestSize = cap.readU32LE();
          }
        }
        case RdpCapabilities.CAPSTYPE_SURFACE_COMMANDS -> supportsSurfaceCmds = true;
        case RdpCapabilities.CAPSTYPE_BITMAP_CODECS -> {
          byte[] raw = cap.readRemaining();
          supportsRfx =
              RdpCapabilities.containsCodecGuid(new ByteReader(raw), RdpCapabilities.GUID_REMOTEFX);
          supportsNsCodec =
              RdpCapabilities.containsCodecGuid(new ByteReader(raw), RdpCapabilities.GUID_NSCODEC);
        }
        default -> {
          // ignore other server capability sets
        }
      }
    }
    return new DemandActiveInfo(
        shareId,
        pduSource,
        width,
        height,
        maxRequestSize,
        supportsSurfaceCmds,
        supportsRfx,
        supportsNsCodec);
  }
}

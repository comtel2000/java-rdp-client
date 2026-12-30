package io.github.comtel2000.javardpclient.protocol.mcs;

import io.github.comtel2000.javardpclient.api.RdpConnectionConfig;
import io.github.comtel2000.javardpclient.protocol.io.ByteReader;
import io.github.comtel2000.javardpclient.protocol.io.ByteWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * T.124 GCC Conference Create Request builder and Conference Create Response parser carrying
 * MS-RDPBCGR Client/Server Core, Security, and Network data blocks.
 */
public final class GccConference {

  // Client GCC User Data Header Types
  private static final int CS_CORE = 0xC001;
  private static final int CS_SECURITY = 0xC002;
  private static final int CS_NET = 0xC003;

  // Server GCC User Data Header Types
  private static final int SC_CORE = 0x0C01;
  private static final int SC_SECURITY = 0x0C02;
  private static final int SC_NET = 0x0C03;

  // Core capability flags
  private static final int RNS_UD_CS_SUPPORT_ERRINFO_PDU = 0x0001;
  private static final int RNS_UD_CS_WANT_32BPP_SESSION = 0x0002;
  private static final int RNS_UD_CS_SUPPORT_STATUSINFO_PDU = 0x0004;
  private static final int RNS_UD_CS_STRONG_ASYMMETRIC_KEYS = 0x0008;
  private static final int RNS_UD_CS_VALID_CONNECTION_TYPE = 0x0020;
  private static final int RNS_UD_CS_SUPPORT_MONITOR_LAYOUT_PDU = 0x0040;

  private GccConference() {}

  public static byte[] buildConferenceCreateRequest(
      RdpConnectionConfig config, int selectedProtocol, List<String> channelNames) {
    ByteWriter userData = new ByteWriter(512);
    writeClientCoreData(userData, config, selectedProtocol);
    writeClientSecurityData(userData, selectedProtocol);
    writeClientNetworkData(userData, channelNames);
    byte[] gccUserData = userData.toByteArray();

    // T.124 ConnectPDU -> ConferenceCreateRequest (PER aligned)
    ByteWriter confBody = new ByteWriter(gccUserData.length + 32);
    // ConferenceName "1", length + "1" + userData count=1 + H.221 "Duca"
    confBody.writeU8(0x00);
    confBody.writeU8(0x08);
    confBody.writeU8(0x00);
    confBody.writeU8(0x10);
    confBody.writeU8(0x00);
    confBody.writeU8(0x01);
    confBody.writeU8(0xC0);
    confBody.writeU8(0x00);
    confBody.writeBytes("Duca".getBytes(StandardCharsets.US_ASCII));
    writePerLength(confBody, gccUserData.length);
    confBody.writeBytes(gccUserData);
    byte[] bodyBytes = confBody.toByteArray();

    ByteWriter gcc = new ByteWriter(bodyBytes.length + 16);
    // T.124 ConnectGCCPDU object key
    gcc.writeU8(0x00);
    gcc.writeU8(0x05);
    gcc.writeU8(0x00);
    gcc.writeU8(0x14);
    gcc.writeU8(0x7C);
    gcc.writeU8(0x00);
    gcc.writeU8(0x01);
    writePerLength(gcc, bodyBytes.length);
    gcc.writeBytes(bodyBytes);
    return gcc.toByteArray();
  }

  private static void writeClientCoreData(
      ByteWriter w, RdpConnectionConfig config, int selectedProtocol) {
    int blockStart = w.size();
    w.writeU16LE(CS_CORE);
    w.writeU16LE(0); // length placeholder

    w.writeU32LE(0x00080004L); // RDP version 5.0-10.x
    w.writeU16LE(config.desktopWidth());
    w.writeU16LE(config.desktopHeight());
    w.writeU16LE(0xCA01); // colorDepth 8bpp compat
    w.writeU16LE(0xAA03); // SASSequence
    w.writeU32LE(config.keyboardLayout());
    w.writeU32LE(19041); // clientBuild

    // clientName (32 bytes UTF-16LE)
    byte[] nameBytes = config.clientName().getBytes(StandardCharsets.UTF_16LE);
    int copyLen = Math.min(30, nameBytes.length);
    w.writeBytes(nameBytes, 0, copyLen);
    w.writeZeros(32 - copyLen);

    w.writeU32LE(4); // keyboardType: IBM enhanced 101/102
    w.writeU32LE(0); // keyboardSubType
    w.writeU32LE(12); // keyboardFunctionKey
    w.writeZeros(64); // imeFileName

    w.writeU16LE(0xCA01); // postBeta2ColorDepth
    w.writeU16LE(1); // clientProductId
    w.writeU32LE(0); // serialNumber

    int highColorDepth = config.colorDepth() == 16 ? 16 : 24;
    w.writeU16LE(highColorDepth);
    w.writeU16LE(0x000F); // supportedColorDepths: 24|16|15|32

    int earlyFlags =
        RNS_UD_CS_SUPPORT_ERRINFO_PDU
            | RNS_UD_CS_SUPPORT_STATUSINFO_PDU
            | RNS_UD_CS_STRONG_ASYMMETRIC_KEYS
            | RNS_UD_CS_VALID_CONNECTION_TYPE
            | RNS_UD_CS_SUPPORT_MONITOR_LAYOUT_PDU;
    if (config.colorDepth() == 32) {
      earlyFlags |= RNS_UD_CS_WANT_32BPP_SESSION;
    }
    w.writeU16LE(earlyFlags);
    w.writeZeros(64); // clientDigProductId
    w.writeU8(0x06); // connectionType: CONNECTION_TYPE_LAN
    w.writeU8(0x00); // pad1octet
    w.writeU32LE(selectedProtocol);

    w.patchU16LE(blockStart + 2, w.size() - blockStart);
  }

  private static void writeClientSecurityData(ByteWriter w, int selectedProtocol) {
    w.writeU16LE(CS_SECURITY);
    w.writeU16LE(12);
    if (selectedProtocol == 0) {
      // Standard RDP fallback encryption flags (128-bit + 56-bit + 40-bit)
      w.writeU32LE(0x0000001BL);
    } else {
      // TLS / CredSSP handles transport encryption
      w.writeU32LE(0);
    }
    w.writeU32LE(0); // extEncryptionMethods
  }

  private static void writeClientNetworkData(ByteWriter w, List<String> channelNames) {
    int count = channelNames != null ? channelNames.size() : 0;
    int len = 8 + count * 12;
    w.writeU16LE(CS_NET);
    w.writeU16LE(len);
    w.writeU32LE(count);
    if (channelNames != null) {
      for (String ch : channelNames) {
        byte[] ascii = ch.getBytes(StandardCharsets.US_ASCII);
        int n = Math.min(7, ascii.length);
        w.writeBytes(ascii, 0, n);
        w.writeZeros(8 - n);
        w.writeU32LE(0xC0800000L); // CHANNEL_OPTION_INITIALIZED | ENCRYPT_RDP
      }
    }
  }

  public record ServerGccData(
      int rdpVersion, int serverIoChannelId, List<Integer> staticChannelIds) {}

  public static ServerGccData parseConferenceCreateResponse(byte[] gccData) {
    ByteReader r = new ByteReader(gccData);
    // Locate H.221 "McDn" (0x4D 0x63 0x44 0x6E) marker after T.124 header
    int markerPos = indexOfAscii(gccData, "McDn");
    if (markerPos < 0) {
      throw new IllegalArgumentException("GCC ConferenceCreateResponse missing McDn key");
    }
    r.position(markerPos + 4);
    int userDataLen = readPerLength(r);
    ByteReader ud = r.slice(Math.min(userDataLen, r.remaining()));

    int rdpVersion = 0x00080004;
    int ioChannelId = 1003;
    List<Integer> channels = new ArrayList<>();

    while (ud.remaining() >= 4) {
      int type = ud.readU16LE();
      int len = ud.readU16LE();
      if (len < 4 || len - 4 > ud.remaining()) {
        break;
      }
      ByteReader block = ud.slice(len - 4);
      switch (type) {
        case SC_CORE -> {
          if (block.remaining() >= 4) {
            rdpVersion = block.readS32LE();
          }
        }
        case SC_NET -> {
          if (block.remaining() >= 4) {
            ioChannelId = block.readU16LE();
            int channelCount = block.readU16LE();
            for (int i = 0; i < channelCount && block.remaining() >= 2; i++) {
              channels.add(block.readU16LE());
            }
          }
        }
        case SC_SECURITY -> {
          // TLS / CredSSP requires no standard RDP RC4 keys
        }
        default -> {
          // Ignore optional blocks (SC_MCS_MSGCHANNEL, SC_MULTITRANSPORT)
        }
      }
    }
    return new ServerGccData(rdpVersion, ioChannelId, channels);
  }

  private static int indexOfAscii(byte[] hay, String needle) {
    byte[] n = needle.getBytes(StandardCharsets.US_ASCII);
    outer:
    for (int i = 0; i <= hay.length - n.length; i++) {
      for (int j = 0; j < n.length; j++) {
        if (hay[i + j] != n[j]) {
          continue outer;
        }
      }
      return i;
    }
    return -1;
  }

  public static void writePerLength(ByteWriter w, int len) {
    if (len < 0x80) {
      w.writeU8(len);
    } else {
      w.writeU16BE(0x8000 | len);
    }
  }

  public static int readPerLength(ByteReader r) {
    int b = r.readU8();
    if ((b & 0x80) == 0) {
      return b;
    }
    int b2 = r.readU8();
    return ((b & 0x7F) << 8) | b2;
  }
}

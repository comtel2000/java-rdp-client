package io.github.comtel2000.javardpclient.protocol.x224;

import io.github.comtel2000.javardpclient.protocol.io.ByteReader;
import io.github.comtel2000.javardpclient.protocol.io.ByteWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * ISO 8073 (X.224) Connection Request, Connection Confirm, and Data TPDU codec with MS-RDPBCGR RDP
 * Negotiation extensions.
 */
public final class X224Codec {

  public static final int TPDU_CR = 0xE0;
  public static final int TPDU_CC = 0xD0;
  public static final int TPDU_DR = 0x80;
  public static final int TPDU_DT = 0xF0;

  public static final int PROTOCOL_RDP = 0x00000000;
  public static final int PROTOCOL_SSL = 0x00000001;
  public static final int PROTOCOL_HYBRID = 0x00000002;
  public static final int PROTOCOL_HYBRID_EX = 0x00000008;

  private static final int TYPE_RDP_NEG_REQ = 0x01;
  private static final int TYPE_RDP_NEG_RSP = 0x02;
  private static final int TYPE_RDP_NEG_FAILURE = 0x03;

  private X224Codec() {}

  public static byte[] buildConnectionRequest(String username, int requestedProtocols) {
    String cookieUser = (username != null && !username.isBlank()) ? username : "rdpclient";
    if (cookieUser.length() > 9) {
      cookieUser = cookieUser.substring(0, 9);
    }
    byte[] cookie = ("Cookie: mstshash=" + cookieUser + "\r\n").getBytes(StandardCharsets.US_ASCII);
    int li = 6 + cookie.length + 8; // 6 bytes fixed CR fields + cookie + 8 bytes RDP_NEG_REQ

    ByteWriter w = new ByteWriter(li + 1);
    w.writeU8(li); // length indicator
    w.writeU8(TPDU_CR); // CR-TPDU
    w.writeU16BE(0); // dst-ref
    w.writeU16BE(0); // src-ref
    w.writeU8(0); // class 0
    w.writeBytes(cookie);
    // RDP_NEG_REQ
    w.writeU8(TYPE_RDP_NEG_REQ);
    w.writeU8(0x00); // flags
    w.writeU16LE(8); // length
    w.writeU32LE(requestedProtocols);
    return w.toByteArray();
  }

  public record NegotiationResult(int selectedProtocol) {}

  public static NegotiationResult parseConnectionConfirm(byte[] payload) throws IOException {
    ByteReader r = new ByteReader(payload);
    int li = r.readU8();
    int tpduCode = r.readU8() & 0xF0;
    if (tpduCode == TPDU_DR) {
      throw new IOException("X.224 Disconnect Request received from server");
    }
    if (tpduCode != TPDU_CC) {
      throw new IOException(
          "Expected X.224 CC-TPDU (0xD0), got 0x" + Integer.toHexString(tpduCode));
    }
    r.skip(5); // dst-ref (2), src-ref (2), class (1)
    if (r.remaining() >= 8) {
      int negType = r.readU8();
      int flags = r.readU8();
      int len = r.readU16LE();
      int val = r.readS32LE();
      if (negType == TYPE_RDP_NEG_FAILURE) {
        throw new IOException(
            String.format(
                "RDP Negotiation Failure: code=0x%08X (flags=0x%02X, len=%d)", val, flags, len));
      }
      if (negType == TYPE_RDP_NEG_RSP) {
        return new NegotiationResult(val);
      }
    }
    if (li < 6) {
      throw new IOException("Invalid X.224 CC length indicator: " + li);
    }
    return new NegotiationResult(PROTOCOL_RDP);
  }

  public static byte[] wrapData(byte[] mcsPayload) {
    ByteWriter w = new ByteWriter(3 + mcsPayload.length);
    w.writeU8(0x02); // LI = 2
    w.writeU8(TPDU_DT); // Data TPDU
    w.writeU8(0x80); // EOT = 1
    w.writeBytes(mcsPayload);
    return w.toByteArray();
  }

  public static byte[] unwrapData(byte[] tpktPayload) throws IOException {
    return unwrapDataSlice(tpktPayload, 0, tpktPayload.length).readRemaining();
  }

  public static ByteReader unwrapDataSlice(byte[] buf, int offset, int length) throws IOException {
    ByteReader r = new ByteReader(buf, offset, length);
    int li = r.readU8();
    int code = r.readU8() & 0xF0;
    if (code == TPDU_DR) {
      throw new IOException("X.224 Disconnect Request received");
    }
    if (code != TPDU_DT) {
      throw new IOException("Expected X.224 DT-TPDU (0xF0), got 0x" + Integer.toHexString(code));
    }
    // Skip remaining header bytes indicated by LI (LI excludes the LI byte itself)
    int skip = li - 1;
    if (skip > 0) {
      r.skip(skip);
    }
    return r.slice(r.remaining());
  }
}

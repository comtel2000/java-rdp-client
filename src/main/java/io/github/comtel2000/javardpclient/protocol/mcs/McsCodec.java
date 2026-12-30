package io.github.comtel2000.javardpclient.protocol.mcs;

import io.github.comtel2000.javardpclient.protocol.io.ByteReader;
import io.github.comtel2000.javardpclient.protocol.io.ByteWriter;
import java.io.IOException;
import java.math.BigInteger;

/** T.125 MCS PDU codec (BER Connect-Initial/Response and PER DomainMCSPDU). */
public final class McsCodec {

  public static final int MCS_ERECT_DOMAIN_REQUEST = 1;
  public static final int MCS_DISCONNECT_PROVIDER_ULTIMATUM = 8;
  public static final int MCS_ATTACH_USER_REQUEST = 10;
  public static final int MCS_ATTACH_USER_CONFIRM = 11;
  public static final int MCS_CHANNEL_JOIN_REQUEST = 14;
  public static final int MCS_CHANNEL_JOIN_CONFIRM = 15;
  public static final int MCS_SEND_DATA_REQUEST = 25;
  public static final int MCS_SEND_DATA_INDICATION = 26;

  private McsCodec() {}

  public static byte[] buildConnectInitial(byte[] gccConferenceCreateRequest) {
    ByteWriter inner = new ByteWriter(gccConferenceCreateRequest.length + 128);
    writeBerOctetString(inner, new byte[] {0x01}); // callingDomainSelector
    writeBerOctetString(inner, new byte[] {0x01}); // calledDomainSelector
    writeBerBoolean(inner, true); // upwardFlag
    writeDomainParams(inner, 34, 2, 0, 1, 0, 1, 0xFFFF, 2); // target
    writeDomainParams(inner, 1, 1, 1, 1, 0, 1, 0x420, 2); // min
    writeDomainParams(inner, 0xFFFF, 0xFC17, 0xFFFF, 1, 0, 1, 0xFFFF, 2); // max
    writeBerOctetString(inner, gccConferenceCreateRequest);
    byte[] innerBytes = inner.toByteArray();

    ByteWriter outer = new ByteWriter(innerBytes.length + 8);
    outer.writeU8(0x7F);
    outer.writeU8(0x65); // Application 101 Constructed
    writeBerLength(outer, innerBytes.length);
    outer.writeBytes(innerBytes);
    return outer.toByteArray();
  }

  public static byte[] parseConnectResponseUserData(byte[] mcsPayload) throws IOException {
    ByteReader r = new ByteReader(mcsPayload);
    int tag1 = r.readU8();
    int tag2 = r.readU8();
    if (tag1 != 0x7F || tag2 != 0x66) {
      throw new IOException(
          "Expected MCS Connect-Response (0x7F66), got 0x"
              + Integer.toHexString((tag1 << 8) | tag2));
    }
    int totalLen = readBerLength(r);
    ByteReader body = r.slice(Math.min(totalLen, r.remaining()));

    // result (ENUMERATED 0x0A)
    int resTag = body.readU8();
    if (resTag != 0x0A) {
      throw new IOException("Expected ENUMERATED result in MCS Connect-Response");
    }
    int resLen = readBerLength(body);
    int result = body.readU8();
    if (resLen > 1) {
      body.skip(resLen - 1);
    }
    if (result != 0) {
      throw new IOException("MCS Connect-Response failed with result code: " + result);
    }

    // calledConnectId (INTEGER 0x02)
    skipBerElement(body, 0x02);
    // domainParameters (SEQUENCE 0x30)
    skipBerElement(body, 0x30);
    // userData (OCTET STRING 0x04)
    int udTag = body.readU8();
    if (udTag != 0x04) {
      throw new IOException(
          "Expected OCTET STRING userData in MCS Connect-Response, got 0x"
              + Integer.toHexString(udTag));
    }
    int udLen = readBerLength(body);
    return body.readBytes(udLen);
  }

  public static byte[] buildErectDomainRequest() {
    return new byte[] {(byte) (MCS_ERECT_DOMAIN_REQUEST << 2), 0x01, 0x00, 0x01, 0x00};
  }

  public static byte[] buildAttachUserRequest() {
    return new byte[] {(byte) (MCS_ATTACH_USER_REQUEST << 2)};
  }

  public static int parseAttachUserConfirm(byte[] mcsPayload) throws IOException {
    ByteReader r = new ByteReader(mcsPayload);
    int choice = r.readU8();
    int pduType = (choice >>> 2) & 0x3F;
    if (pduType != MCS_ATTACH_USER_CONFIRM) {
      throw new IOException("Expected AttachUserConfirm (11), got " + pduType);
    }
    int result = r.readU8();
    if (result != 0) {
      throw new IOException("MCS AttachUserConfirm failed: result=" + result);
    }
    boolean hasInitiator = (choice & 0x02) != 0;
    if (!hasInitiator) {
      throw new IOException("AttachUserConfirm missing initiator user ID");
    }
    return r.readU16BE() + 1001;
  }

  public static byte[] buildChannelJoinRequest(int userId, int channelId) {
    ByteWriter w = new ByteWriter(5);
    w.writeU8(MCS_CHANNEL_JOIN_REQUEST << 2);
    w.writeU16BE(userId - 1001);
    w.writeU16BE(channelId);
    return w.toByteArray();
  }

  public static int parseChannelJoinConfirm(byte[] mcsPayload) throws IOException {
    ByteReader r = new ByteReader(mcsPayload);
    int choice = r.readU8();
    int pduType = (choice >>> 2) & 0x3F;
    if (pduType != MCS_CHANNEL_JOIN_CONFIRM) {
      throw new IOException("Expected ChannelJoinConfirm (15), got " + pduType);
    }
    int result = r.readU8();
    if (result != 0) {
      throw new IOException("MCS ChannelJoinConfirm failed: result=" + result);
    }
    r.readU16BE(); // initiator
    r.readU16BE(); // requested
    if ((choice & 0x02) != 0 && r.remaining() >= 2) {
      return r.readU16BE();
    }
    return -1;
  }

  public static byte[] buildSendDataRequest(int userId, int channelId, byte[] data) {
    ByteWriter w = new ByteWriter(8 + data.length);
    w.writeU8(MCS_SEND_DATA_REQUEST << 2);
    w.writeU16BE(userId - 1001);
    w.writeU16BE(channelId);
    w.writeU8(0x70); // high priority, begin | end
    GccConference.writePerLength(w, data.length);
    w.writeBytes(data);
    return w.toByteArray();
  }

  public record SendDataIndication(int initiatorId, int channelId, byte[] data) {}

  public static SendDataIndication parseDomainMcsPdu(byte[] mcsPayload) throws IOException {
    ByteReader r = new ByteReader(mcsPayload);
    int header = r.readU8();
    int pduType = (header >>> 2) & 0x3F;
    if (pduType == MCS_DISCONNECT_PROVIDER_ULTIMATUM) {
      throw new IOException("Server sent MCS DisconnectProviderUltimatum");
    }
    if (pduType != MCS_SEND_DATA_INDICATION) {
      throw new IOException("Unexpected MCS Domain PDU type: " + pduType);
    }
    int initiator = r.readU16BE() + 1001;
    int channelId = r.readU16BE();
    r.readU8(); // dataPriority + segmentation
    int dataLen = GccConference.readPerLength(r);
    byte[] data = r.readBytes(Math.min(dataLen, r.remaining()));
    return new SendDataIndication(initiator, channelId, data);
  }

  private static void writeDomainParams(
      ByteWriter w,
      int maxCh,
      int maxUsers,
      int maxTokens,
      int numPriorities,
      int minThroughput,
      int maxHeight,
      int maxMcsPduSize,
      int protocolVersion) {
    ByteWriter seq = new ByteWriter(32);
    writeBerInteger(seq, maxCh);
    writeBerInteger(seq, maxUsers);
    writeBerInteger(seq, maxTokens);
    writeBerInteger(seq, numPriorities);
    writeBerInteger(seq, minThroughput);
    writeBerInteger(seq, maxHeight);
    writeBerInteger(seq, maxMcsPduSize);
    writeBerInteger(seq, protocolVersion);
    byte[] body = seq.toByteArray();
    w.writeU8(0x30);
    writeBerLength(w, body.length);
    w.writeBytes(body);
  }

  private static void writeBerBoolean(ByteWriter w, boolean val) {
    w.writeU8(0x01);
    w.writeU8(0x01);
    w.writeU8(val ? 0xFF : 0x00);
  }

  private static void writeBerInteger(ByteWriter w, int val) {
    byte[] bytes = BigInteger.valueOf(val).toByteArray();
    w.writeU8(0x02);
    writeBerLength(w, bytes.length);
    w.writeBytes(bytes);
  }

  private static void writeBerOctetString(ByteWriter w, byte[] data) {
    w.writeU8(0x04);
    writeBerLength(w, data.length);
    w.writeBytes(data);
  }

  private static void writeBerLength(ByteWriter w, int len) {
    if (len < 0x80) {
      w.writeU8(len);
    } else if (len <= 0xFF) {
      w.writeU8(0x81);
      w.writeU8(len);
    } else {
      w.writeU8(0x82);
      w.writeU16BE(len);
    }
  }

  private static int readBerLength(ByteReader r) {
    int b = r.readU8();
    if ((b & 0x80) == 0) {
      return b;
    }
    int octets = b & 0x7F;
    int len = 0;
    for (int i = 0; i < octets; i++) {
      len = (len << 8) | r.readU8();
    }
    return len;
  }

  private static void skipBerElement(ByteReader r, int expectedTag) throws IOException {
    int tag = r.readU8();
    if (tag != expectedTag) {
      throw new IOException(
          "Expected BER tag 0x"
              + Integer.toHexString(expectedTag)
              + ", got 0x"
              + Integer.toHexString(tag));
    }
    int len = readBerLength(r);
    r.skip(len);
  }
}

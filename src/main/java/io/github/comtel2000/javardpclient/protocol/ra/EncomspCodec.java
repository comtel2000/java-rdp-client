package io.github.comtel2000.javardpclient.protocol.ra;

import io.github.comtel2000.javardpclient.protocol.io.ByteReader;
import java.nio.charset.StandardCharsets;

/**
 * Minimal decoder for the MS-RDPEIA {@code encomsp} static virtual channel used by {@code
 * IRDPSRAPISharingSession} to notify participant creation and control-level changes.
 */
public final class EncomspCodec {

  public static final String CHANNEL_NAME = "encomsp";

  public static final int TYPE_PARTICIPANT_REMOVED = 0x0007;
  public static final int TYPE_PARTICIPANT_CREATED = 0x0008;
  public static final int TYPE_CHANGE_CONTROL_LEVEL = 0x0009;

  public static final int FLAG_MAY_VIEW = 0x0001;
  public static final int FLAG_MAY_INTERACT = 0x0002;
  public static final int FLAG_IS_PARTICIPANT = 0x0004;

  public record ParticipantEvent(
      int orderType, long participantId, int flags, String friendlyName) {
    public boolean mayView() {
      return (flags & FLAG_MAY_VIEW) != 0;
    }

    public boolean mayInteract() {
      return (flags & FLAG_MAY_INTERACT) != 0;
    }
  }

  private EncomspCodec() {}

  /**
   * Parses a virtual-channel {@code CHANNEL_PDU_HEADER}-wrapped {@code encomsp} PDU, returning
   * {@code null} for unrecognized or fragmented orders.
   */
  public static ParticipantEvent parseChannelPdu(byte[] data) {
    if (data == null || data.length < 12) {
      return null;
    }
    ByteReader r = new ByteReader(data);
    r.readU32LE(); // totalLength
    int channelFlags = (int) r.readU32LE();
    if ((channelFlags & 0x03) != 0x03) {
      return null; // Wait for unfragmented FIRST|LAST notifications
    }
    if (r.remaining() < 4) {
      return null;
    }
    int type = r.readU16LE();
    r.readU16LE(); // length

    if (type == TYPE_PARTICIPANT_CREATED && r.remaining() >= 12) {
      long participantId = r.readU32LE();
      r.readU32LE(); // groupId
      int flags = r.readU16LE();
      int cchName = r.readU16LE();
      String name = "";
      if (cchName > 0 && cchName * 2 <= r.remaining()) {
        byte[] nameBytes = r.readBytes(cchName * 2);
        name = new String(nameBytes, StandardCharsets.UTF_16LE).replace("\0", "");
      }
      return new ParticipantEvent(type, participantId, flags, name);
    } else if (type == TYPE_CHANGE_CONTROL_LEVEL && r.remaining() >= 6) {
      int flags = r.readU16LE();
      long participantId = r.readU32LE();
      return new ParticipantEvent(type, participantId, flags, "");
    } else if (type == TYPE_PARTICIPANT_REMOVED && r.remaining() >= 4) {
      long participantId = r.readU32LE();
      return new ParticipantEvent(type, participantId, 0, "");
    }
    return null;
  }
}

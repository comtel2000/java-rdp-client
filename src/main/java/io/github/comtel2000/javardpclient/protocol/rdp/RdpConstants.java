package io.github.comtel2000.javardpclient.protocol.rdp;

/** MS-RDPBCGR protocol constants, PDU types, capability IDs, and Fast-Path update codes. */
public final class RdpConstants {

  // Security header flags
  public static final int SEC_INFO_PKT = 0x0040;
  public static final int SEC_LICENSE_PKT = 0x0080;

  // Share Control PDU types (low 4 bits of pduType)
  public static final int PDUTYPE_DEMANDACTIVEPDU = 1;
  public static final int PDUTYPE_CONFIRMACTIVEPDU = 3;
  public static final int PDUTYPE_DEACTIVATEALLPDU = 6;
  public static final int PDUTYPE_DATAPDU = 7;
  public static final int PDUTYPE_SERVER_REDIR_PKT = 10;

  // Share Data PDU types (pduType2)
  public static final int PDUTYPE2_UPDATE = 2;
  public static final int PDUTYPE2_CONTROL = 20;
  public static final int PDUTYPE2_POINTER = 27;
  public static final int PDUTYPE2_INPUT = 28;
  public static final int PDUTYPE2_SYNCHRONIZE = 31;
  public static final int PDUTYPE2_REFRESH_RECT = 33;
  public static final int PDUTYPE2_SUPPRESS_OUTPUT = 35;
  public static final int PDUTYPE2_SHUTDOWN_REQUEST = 36;
  public static final int PDUTYPE2_SHUTDOWN_DENIED = 37;
  public static final int PDUTYPE2_SAVE_SESSION_INFO = 38;
  public static final int PDUTYPE2_FONT_LIST = 39;
  public static final int PDUTYPE2_FONT_MAP = 40;
  public static final int PDUTYPE2_SET_ERROR_INFO_PDU = 47;
  public static final int PDUTYPE2_FRAME_ACKNOWLEDGE = 56;

  // Slow-Path Update types
  public static final int UPDATE_ORDERS = 0x0000;
  public static final int UPDATE_BITMAP = 0x0001;
  public static final int UPDATE_PALETTE = 0x0002;
  public static final int UPDATE_SYNCHRONIZE = 0x0003;

  // Fast-Path Output Update codes
  public static final int FASTPATH_UPDATETYPE_ORDERS = 0x0;
  public static final int FASTPATH_UPDATETYPE_BITMAP = 0x1;
  public static final int FASTPATH_UPDATETYPE_PALETTE = 0x2;
  public static final int FASTPATH_UPDATETYPE_SYNCHRONIZE = 0x3;
  public static final int FASTPATH_UPDATETYPE_SURFCMDS = 0x4;
  public static final int FASTPATH_UPDATETYPE_PTR_NULL = 0x5;
  public static final int FASTPATH_UPDATETYPE_PTR_DEFAULT = 0x6;
  public static final int FASTPATH_UPDATETYPE_PTR_POSITION = 0x8;
  public static final int FASTPATH_UPDATETYPE_COLOR = 0x9;
  public static final int FASTPATH_UPDATETYPE_CACHED = 0xA;
  public static final int FASTPATH_UPDATETYPE_POINTER = 0xB;

  // Fast-Path Output Fragmentation flags
  public static final int FASTPATH_FRAGMENT_SINGLE = 0x0;
  public static final int FASTPATH_FRAGMENT_LAST = 0x1;
  public static final int FASTPATH_FRAGMENT_FIRST = 0x2;
  public static final int FASTPATH_FRAGMENT_NEXT = 0x3;

  // Surface Command types
  public static final int CMDTYPE_SET_SURFACE_BITS = 0x0001;
  public static final int CMDTYPE_FRAME_MARKER = 0x0004;
  public static final int CMDTYPE_STREAM_SURFACE_BITS = 0x0006;

  // Assigned client codec IDs in BitmapCodecs capability
  public static final int CODEC_ID_NONE = 0x00;
  public static final int CODEC_ID_NSCODEC = 0x01;
  public static final int CODEC_ID_REMOTEFX = 0x03;

  // Bitmap flags
  public static final int BITMAP_COMPRESSION = 0x0001;
  public static final int NO_BITMAP_COMPRESSION_HDR = 0x0400;

  // Licensing PDU types
  public static final int LICENSE_REQUEST = 0x01;
  public static final int PLATFORM_CHALLENGE = 0x02;
  public static final int NEW_LICENSE = 0x03;
  public static final int UPGRADE_LICENSE = 0x04;
  public static final int LICENSE_INFO = 0x12;
  public static final int NEW_LICENSE_REQUEST = 0x13;
  public static final int PLATFORM_CHALLENGE_RESPONSE = 0x15;
  public static final int ERROR_ALERT = 0xFF;

  private RdpConstants() {}
}

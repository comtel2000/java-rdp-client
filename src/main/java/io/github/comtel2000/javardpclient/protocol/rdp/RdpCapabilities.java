package io.github.comtel2000.javardpclient.protocol.rdp;

import io.github.comtel2000.javardpclient.api.RdpConnectionConfig;
import io.github.comtel2000.javardpclient.protocol.io.ByteReader;
import io.github.comtel2000.javardpclient.protocol.io.ByteWriter;
import java.util.Arrays;

/**
 * Builds the MS-RDPBCGR Client Confirm Active capability sets, including Multifragment Update,
 * Surface Commands, RemoteFX, and NSCodec negotiation.
 */
public final class RdpCapabilities {

  public static final int MAX_FRAGMENT_SIZE = 16 * 1024 * 1024;
  public static final int POINTER_CACHE_SIZE = 25;

  public static final int CAPSTYPE_GENERAL = 1;
  public static final int CAPSTYPE_BITMAP = 2;
  public static final int CAPSTYPE_ORDER = 3;
  public static final int CAPSTYPE_CONTROL = 5;
  public static final int CAPSTYPE_ACTIVATION = 7;
  public static final int CAPSTYPE_POINTER = 8;
  public static final int CAPSTYPE_SHARE = 9;
  public static final int CAPSTYPE_SOUND = 12;
  public static final int CAPSTYPE_INPUT = 13;
  public static final int CAPSTYPE_BRUSH = 15;
  public static final int CAPSTYPE_GLYPHCACHE = 16;
  public static final int CAPSTYPE_OFFSCREENCACHE = 17;
  public static final int CAPSTYPE_BITMAPCACHE_REV2 = 19;
  public static final int CAPSTYPE_VIRTUALCHANNEL = 20;
  public static final int CAPSTYPE_MULTIFRAGMENTUPDATE = 26;
  public static final int CAPSTYPE_LARGE_POINTER = 27;
  public static final int CAPSTYPE_SURFACE_COMMANDS = 28;
  public static final int CAPSTYPE_BITMAP_CODECS = 29;
  public static final int CAPSTYPE_FRAME_ACKNOWLEDGE = 30;

  // CODEC_GUID_REMOTEFX {76772F12-BD72-4463-AFB3-B73C9C6F7886}
  public static final byte[] GUID_REMOTEFX = {
    0x12,
    0x2F,
    0x77,
    0x76,
    0x72,
    (byte) 0xBD,
    0x63,
    0x44,
    (byte) 0xAF,
    (byte) 0xB3,
    (byte) 0xB7,
    0x3C,
    (byte) 0x9C,
    0x6F,
    0x78,
    (byte) 0x86
  };

  // CODEC_GUID_NSCODEC {CA8D1BB9-000F-154F-589F-AE2D1A87E2D6}
  public static final byte[] GUID_NSCODEC = {
    (byte) 0xB9,
    0x1B,
    (byte) 0x8D,
    (byte) 0xCA,
    0x0F,
    0x00,
    0x4F,
    0x15,
    0x58,
    (byte) 0x9F,
    (byte) 0xAE,
    0x2D,
    0x1A,
    (byte) 0x87,
    (byte) 0xE2,
    (byte) 0xD6
  };

  private RdpCapabilities() {}

  public record EncodedCapabilities(int count, byte[] data) {}

  public static EncodedCapabilities buildConfirmCapabilities(RdpConnectionConfig config) {
    return buildConfirmCapabilities(config, null);
  }

  public static EncodedCapabilities buildConfirmCapabilities(
      RdpConnectionConfig config, RdpPdus.DemandActiveInfo serverCaps) {
    ByteWriter w = new ByteWriter(640);
    int count = 0;

    writeGeneral(w);
    count++;
    writeBitmap(w, config);
    count++;
    writeOrder(w);
    count++;
    writeBitmapCacheV2(w);
    count++;
    writeControl(w);
    count++;
    writeActivation(w);
    count++;
    writePointer(w);
    count++;
    writeShare(w);
    count++;
    writeInput(w, config);
    count++;
    writeBrush(w);
    count++;
    writeGlyphCache(w);
    count++;
    writeOffscreenCache(w);
    count++;
    writeVirtualChannel(w);
    count++;
    writeSound(w);
    count++;

    writeMultiFragmentUpdate(w, MAX_FRAGMENT_SIZE);
    count++;
    writeLargePointer(w);
    count++;

    boolean useSurfaceCmds = serverCaps == null || serverCaps.serverSupportsSurfaceCmds();
    if (useSurfaceCmds) {
      writeSurfaceCommands(w);
      count++;
      writeFrameAcknowledge(w);
      count++;
    }

    boolean useRfx = config.enableRfx() && (serverCaps == null || serverCaps.serverSupportsRfx());
    boolean useNsCodec =
        config.enableNsCodec() && (serverCaps == null || serverCaps.serverSupportsNsCodec());
    if (useSurfaceCmds && (useRfx || useNsCodec)) {
      writeBitmapCodecs(w, useRfx, useNsCodec);
      count++;
    }

    return new EncodedCapabilities(count, w.toByteArray());
  }

  public static boolean containsCodecGuid(ByteReader capBody, byte[] targetGuid) {
    if (capBody.remaining() < 1) {
      return false;
    }
    int codecCount = capBody.readU8();
    for (int i = 0; i < codecCount && capBody.remaining() >= 19; i++) {
      byte[] guid = capBody.readBytes(16);
      capBody.readU8(); // codecId
      int propsLen = capBody.readU16LE();
      if (propsLen > capBody.remaining()) {
        break;
      }
      capBody.skip(propsLen);
      if (Arrays.equals(guid, targetGuid)) {
        return true;
      }
    }
    return false;
  }

  private static void writeCapHeader(ByteWriter w, int type, int totalLen) {
    w.writeU16LE(type);
    w.writeU16LE(totalLen);
  }

  private static void writeGeneral(ByteWriter w) {
    writeCapHeader(w, CAPSTYPE_GENERAL, 24);
    w.writeU16LE(1); // osMajorType = Windows
    w.writeU16LE(3); // osMinorType = Windows NT
    w.writeU16LE(0x0200); // protocolVersion
    w.writeU16LE(0); // pad
    w.writeU16LE(0); // generalCompressionTypes
    // extraFlags: FASTPATH_OUTPUT_SUPPORTED | LONG_CREDENTIALS | AUTORECONNECT |
    // NO_BITMAP_COMPRESSION_HDR
    w.writeU16LE(0x0001 | 0x0004 | 0x0008 | 0x0400);
    w.writeU16LE(0); // updateCapabilityFlag
    w.writeU16LE(0); // remoteUnshareFlag
    w.writeU16LE(0); // generalCompressionLevel
    w.writeU8(1); // refreshRectSupport
    w.writeU8(1); // suppressOutputSupport
  }

  private static void writeBitmap(ByteWriter w, RdpConnectionConfig config) {
    writeCapHeader(w, CAPSTYPE_BITMAP, 28);
    w.writeU16LE(config.colorDepth());
    w.writeU16LE(1); // receive1BitPerPixel
    w.writeU16LE(1); // receive4BitsPerPixel
    w.writeU16LE(1); // receive8BitsPerPixel
    w.writeU16LE(config.desktopWidth());
    w.writeU16LE(config.desktopHeight());
    w.writeU16LE(0); // pad
    w.writeU16LE(1); // desktopResizeFlag
    w.writeU16LE(config.enableRle() ? 1 : 0); // bitmapCompressionFlag
    w.writeU8(0); // highColorFlags
    w.writeU8(0); // drawingFlags
    w.writeU16LE(1); // multipleRectangleSupport
    w.writeU16LE(0); // pad
  }

  private static void writeOrder(ByteWriter w) {
    writeCapHeader(w, CAPSTYPE_ORDER, 88);
    w.writeZeros(16); // terminalDescriptor
    w.writeU32LE(0); // pad4octetsA
    w.writeU16LE(1); // desktopSaveXGranularity
    w.writeU16LE(20); // desktopSaveYGranularity
    w.writeU16LE(0); // pad2octetsA
    w.writeU16LE(1); // maximumOrderLevel
    w.writeU16LE(0); // numberFonts
    // orderFlags: NEGOTIATEORDERSUPPORT (0x02) | ZEROBOUNDSDELTASSUPPORT (0x08)
    w.writeU16LE(0x000A);
    // orderSupport[32]: all 0 so server uses SurfaceCommands (RemoteFX/NSCodec) & Bitmap updates
    w.writeZeros(32);
    w.writeU16LE(0); // textFlags
    w.writeU16LE(0); // orderSupportExFlags
    w.writeU32LE(0); // pad4octetsB
    w.writeU32LE(230400); // desktopSaveSize
    w.writeU16LE(0); // pad2octetsC
    w.writeU16LE(0); // pad2octetsD
    w.writeU16LE(1252); // textANSICodePage
    w.writeU16LE(0); // pad2octetsE
  }

  private static void writeBitmapCacheV2(ByteWriter w) {
    writeCapHeader(w, CAPSTYPE_BITMAPCACHE_REV2, 40);
    w.writeU16LE(0); // cacheFlags
    w.writeU8(0); // pad2
    w.writeU8(0); // numCellCaches = 0 (use fast-path / surface commands)
    w.writeZeros(32);
  }

  private static void writeControl(ByteWriter w) {
    writeCapHeader(w, CAPSTYPE_CONTROL, 12);
    w.writeU16LE(0); // controlFlags
    w.writeU16LE(0); // remoteDetachFlag
    w.writeU16LE(2); // controlInterest
    w.writeU16LE(2); // detachInterest
  }

  private static void writeActivation(ByteWriter w) {
    writeCapHeader(w, CAPSTYPE_ACTIVATION, 12);
    w.writeU16LE(0); // helpKeyFlag
    w.writeU16LE(0); // helpKeyIndexFlag
    w.writeU16LE(0); // helpExtendedKeyFlag
    w.writeU16LE(0); // windowManagerKeyFlag
  }

  private static void writePointer(ByteWriter w) {
    writeCapHeader(w, CAPSTYPE_POINTER, 10);
    w.writeU16LE(1); // colorPointerFlag
    w.writeU16LE(POINTER_CACHE_SIZE); // colorPointerCacheSize
    w.writeU16LE(POINTER_CACHE_SIZE); // pointerCacheSize
  }

  private static void writeShare(ByteWriter w) {
    writeCapHeader(w, CAPSTYPE_SHARE, 8);
    w.writeU16LE(0); // nodeId
    w.writeU16LE(0); // pad
  }

  private static void writeInput(ByteWriter w, RdpConnectionConfig config) {
    writeCapHeader(w, CAPSTYPE_INPUT, 88);
    // SCANCODES(0x01) | MOUSEX(0x04) | FASTPATH_INPUT(0x08) | UNICODE(0x10) | FASTPATH_INPUT2(0x20)
    w.writeU16LE(0x003D);
    w.writeU16LE(0); // pad
    w.writeU32LE(config.keyboardLayout());
    w.writeU32LE(4); // keyboardType
    w.writeU32LE(0); // keyboardSubType
    w.writeU32LE(12); // keyboardFunctionKey
    w.writeZeros(64); // imeFileName
  }

  private static void writeBrush(ByteWriter w) {
    writeCapHeader(w, CAPSTYPE_BRUSH, 8);
    w.writeU32LE(0); // BRUSH_DEFAULT
  }

  private static void writeGlyphCache(ByteWriter w) {
    writeCapHeader(w, CAPSTYPE_GLYPHCACHE, 52);
    w.writeZeros(40); // 10 GlyphCache entries (0 entries)
    w.writeU32LE(0); // FragCache
    w.writeU16LE(0); // GlyphSupportLevel = GLYPH_SUPPORT_NONE
    w.writeU16LE(0); // pad
  }

  private static void writeOffscreenCache(ByteWriter w) {
    writeCapHeader(w, CAPSTYPE_OFFSCREENCACHE, 12);
    w.writeU32LE(0); // offscreenSupportLevel = FALSE
    w.writeU16LE(0);
    w.writeU16LE(0);
  }

  private static void writeVirtualChannel(ByteWriter w) {
    writeCapHeader(w, CAPSTYPE_VIRTUALCHANNEL, 12);
    w.writeU32LE(0); // flags
    w.writeU32LE(1600); // VCChunkSize
  }

  private static void writeSound(ByteWriter w) {
    writeCapHeader(w, CAPSTYPE_SOUND, 8);
    w.writeU16LE(0); // soundFlags
    w.writeU16LE(0); // pad
  }

  private static void writeMultiFragmentUpdate(ByteWriter w, long maxRequestSize) {
    writeCapHeader(w, CAPSTYPE_MULTIFRAGMENTUPDATE, 8);
    w.writeU32LE(maxRequestSize);
  }

  private static void writeLargePointer(ByteWriter w) {
    writeCapHeader(w, CAPSTYPE_LARGE_POINTER, 6);
    w.writeU16LE(1); // LARGE_POINTER_FLAG_96x96
  }

  private static void writeSurfaceCommands(ByteWriter w) {
    writeCapHeader(w, CAPSTYPE_SURFACE_COMMANDS, 12);
    // SURFCMDS_SETSURFACEBITS(0x02) | SURFCMDS_FRAMEMARKER(0x10) | SURFCMDS_STREAMSURFACEBITS(0x40)
    w.writeU32LE(0x00000052L);
    w.writeU32LE(0);
  }

  private static void writeFrameAcknowledge(ByteWriter w) {
    writeCapHeader(w, CAPSTYPE_FRAME_ACKNOWLEDGE, 8);
    w.writeU32LE(2); // maxUnacknowledgedFrameCount
  }

  private static void writeBitmapCodecs(ByteWriter w, boolean useRfx, boolean useNsCodec) {
    int start = w.size();
    w.writeU16LE(CAPSTYPE_BITMAP_CODECS);
    w.writeU16LE(0); // length placeholder

    int codecCount = (useRfx ? 1 : 0) + (useNsCodec ? 1 : 0);
    w.writeU8(codecCount);

    if (useRfx) {
      // TS_BITMAPCODEC for RemoteFX
      w.writeBytes(GUID_REMOTEFX);
      w.writeU8(RdpConstants.CODEC_ID_REMOTEFX);
      // TS_RFX_CLNT_CAPS_CONTAINER (49 bytes)
      ByteWriter rfx = new ByteWriter(56);
      rfx.writeU32LE(49); // length
      rfx.writeU32LE(1); // captureFlags = CARDP_CAPS_CAPTURE_NON_CAC
      rfx.writeU32LE(37); // capsLength
      // TS_RFX_CAPS
      rfx.writeU16LE(0xCBC0); // blockType = CBY_CAPS
      rfx.writeU32LE(8); // blockLen
      rfx.writeU16LE(1); // numCapsets
      // TS_RFX_CAPSET
      rfx.writeU16LE(0xCBC1); // blockType = CBY_CAPSET
      rfx.writeU32LE(29); // blockLen
      rfx.writeU8(1); // codecId = 1
      rfx.writeU16LE(0xCFC0); // capsetType = CLY_CAPSET
      rfx.writeU16LE(2); // numIcaps
      rfx.writeU16LE(8); // icapLen
      // TS_RFX_ICAP (RLGR1)
      rfx.writeU16LE(0x0100); // version 1.0
      rfx.writeU16LE(64); // tileSize
      rfx.writeU8(0x00); // flags
      rfx.writeU8(1); // colConvBits = ICT
      rfx.writeU8(1); // transformBits = DWT_53_A
      rfx.writeU8(1); // entropyBits = RLGR1
      // TS_RFX_ICAP (RLGR3)
      rfx.writeU16LE(0x0100); // version 1.0
      rfx.writeU16LE(64); // tileSize
      rfx.writeU8(0x00); // flags
      rfx.writeU8(1); // colConvBits = ICT
      rfx.writeU8(1); // transformBits = DWT_53_A
      rfx.writeU8(4); // entropyBits = RLGR3

      byte[] rfxBytes = rfx.toByteArray();
      w.writeU16LE(rfxBytes.length);
      w.writeBytes(rfxBytes);
    }

    if (useNsCodec) {
      w.writeBytes(GUID_NSCODEC);
      w.writeU8(RdpConstants.CODEC_ID_NSCODEC);
      w.writeU16LE(3); // codecPropertiesLength
      w.writeU8(1); // fAllowDynamicFidelity
      w.writeU8(1); // fAllowSubsampling
      w.writeU8(3); // colorLossLevel
    }

    w.patchU16LE(start + 2, w.size() - start);
  }
}

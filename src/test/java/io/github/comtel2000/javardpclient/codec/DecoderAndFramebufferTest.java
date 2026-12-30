package io.github.comtel2000.javardpclient.codec;

import static org.junit.jupiter.api.Assertions.*;

import io.github.comtel2000.javardpclient.graphics.Framebuffer;
import io.github.comtel2000.javardpclient.protocol.io.ByteWriter;
import java.awt.Rectangle;
import org.junit.jupiter.api.Test;

class DecoderAndFramebufferTest {

  @Test
  void framebufferRejectsOversizedDimensions() {
    assertThrows(
        IllegalArgumentException.class, () -> new Framebuffer(Framebuffer.MAX_WIDTH + 1, 1));
    assertThrows(IllegalArgumentException.class, () -> new Framebuffer(8192, 8192));
  }

  @Test
  void framebufferBlitCopyRectAndDirtyCoalescing() {
    Framebuffer fb = new Framebuffer(100, 100);
    fb.consumeDirtyRegion(); // clear initial full-frame dirty state

    fb.fillRect(10, 10, 20, 20, 0x00FF0000);
    fb.fillRect(50, 40, 10, 15, 0x0000FF00);
    Rectangle dirty = fb.consumeDirtyRegion();
    assertNotNull(dirty);
    assertEquals(new Rectangle(10, 10, 50, 45), dirty);
    assertNull(fb.consumeDirtyRegion());

    // Copy red square to (30, 10)
    fb.copyRect(10, 10, 30, 10, 20, 20);
    assertEquals(0xFFFF0000, fb.pixels()[15 * 100 + 35]);
  }

  @Test
  void rleDecoderHandlesRawAndRle16() {
    RleBitmapDecoder dec = new RleBitmapDecoder();

    // 2x2 uncompressed bottom-up 24bpp BGR (bottom row: blue, green; top row: red, white)
    byte[] raw24 =
        new byte[] {
          (byte) 0xFF,
          0x00,
          0x00,
          0x00,
          (byte) 0xFF,
          0x00, // bottom row (y=1)
          0x00,
          0x00,
          (byte) 0xFF,
          (byte) 0xFF,
          (byte) 0xFF,
          (byte) 0xFF // top row (y=0)
        };
    int[] out24 = dec.decode(raw24, 2, 2, 24, false, false, false);
    assertEquals(0xFFFF0000, out24[0]); // (0,0) red
    assertEquals(0xFFFFFFFF, out24[1]); // (1,0) white
    assertEquals(0xFF0000FF, out24[2]); // (0,1) blue
    assertEquals(0xFF00FF00, out24[3]); // (1,1) green

    // 4x1 RLE 16bpp COLOR_RUN (4 pixels of pure RGB565 red = 0xF800)
    byte[] rle16 =
        new byte[] {
          (byte) ((3 << 5) | 4), // REGULAR_COLOR_RUN, count=4
          0x00,
          (byte) 0xF8 // 0xF800 LE
        };
    int[] out16 = dec.decode(rle16, 4, 1, 16, true, false, false);
    for (int i = 0; i < 4; i++) {
      assertEquals(0xFFFF0000, out16[i]);
    }

    // Truncated 24-bit COLOR_RUN inside a larger shared buffer must not read stale trailing bytes
    byte[] sharedBuf =
        new byte[] {
          (byte) ((3 << 5) | 2), // REGULAR_COLOR_RUN, count=2 (needs 3 color bytes)
          0x11, // truncated after 1 byte
          (byte) 0xAA,
          (byte) 0xBB,
          (byte) 0xCC // stale trailing bytes beyond slice end
        };
    int[] truncatedOut = dec.decode(sharedBuf, 0, 2, 2, 1, 24, true, false, false);
    assertEquals(0xFF000000, truncatedOut[0]);
    assertEquals(0xFF000000, truncatedOut[1]);
  }

  @Test
  void nsCodecDecodesUncompressedYCoCgToRgb() {
    NsCodecDecoder dec = new NsCodecDecoder();
    // 2x2 uncompressed Y=200, Co=0, Cg=0 -> RGB=(200,200,200)
    ByteWriter w = new ByteWriter(32);
    w.writeU32LE(4); // yBytes
    w.writeU32LE(4); // coBytes
    w.writeU32LE(4); // cgBytes
    w.writeU32LE(0); // aBytes
    w.writeU8(3); // colorLossLevel
    w.writeU8(0); // no subsampling
    w.writeU16LE(0);
    w.writeBytes(new byte[] {(byte) 200, (byte) 200, (byte) 200, (byte) 200});
    w.writeBytes(new byte[] {0, 0, 0, 0});
    w.writeBytes(new byte[] {0, 0, 0, 0});

    int[] rgb = dec.decode(w.toByteArray(), 2, 2);
    for (int i = 0; i < 4; i++) {
      assertEquals(0xFFC8C8C8, rgb[i]);
    }

    // Verify cll=3 6-bit signed chroma sign-extension + bottom-up orientation
    ByteWriter w2 = new ByteWriter(32);
    w2.writeU32LE(4);
    w2.writeU32LE(4);
    w2.writeU32LE(4);
    w2.writeU32LE(0);
    w2.writeU8(3); // shift = 2
    w2.writeU8(0);
    w2.writeU16LE(0);
    // bottom row (y=0 in stream -> y=1 in output): Y=43; top row: Y=100
    w2.writeBytes(new byte[] {43, 43, 100, 100});
    // co=0x3B (-20 after <<2), cg=0x3F (-4 after <<2) -> RGB(27, 39, 67) for Y=43
    w2.writeBytes(new byte[] {0x3B, 0x3B, 0, 0});
    w2.writeBytes(new byte[] {0x3F, 0x3F, 0, 0});
    int[] rgb2 = dec.decode(w2.toByteArray(), 2, 2);
    assertEquals(0xFF646464, rgb2[0]); // top row gray (Y=100, Co=0, Cg=0)
    assertEquals(0xFF1B2743, rgb2[2]); // bottom row dark blue RGB(27, 39, 67)

    // Verify MS-RDPNSC RLE plane decoding (literal + RunValue/RunConfirm + EndData)
    // Expected 10 bytes: [1, 5, 5, 5, 5, 5, 2, 3, 4, 9]
    // Encoded: 1, (5, 5, factor1=3 -> 5x5), EndData=(2, 3, 4, 9)
    byte[] rlePlane = new byte[] {1, 5, 5, 3, 2, 3, 4, 9};
    byte[] decoded = NsCodecDecoder.decodePlane(rlePlane, 10);
    assertArrayEquals(new byte[] {1, 5, 5, 5, 5, 5, 2, 3, 4, 9}, decoded);
  }

  @Test
  void remoteFxDecodesSyntheticZeroTileToMidGray() {
    RemoteFxDecoder rfx = new RemoteFxDecoder();
    Framebuffer fb = new Framebuffer(64, 64);

    // Build TS_RFX_TILE with empty RLGR3 streams (all zero coefficients -> Y=128, Cb=0, Cr=0 ->
    // gray 0xFF808080)
    ByteWriter tile = new ByteWriter(32);
    tile.writeU16LE(0xCAC3); // CBT_TILE
    tile.writeU32LE(19); // blockLen
    tile.writeU8(0); // qIdxY
    tile.writeU8(0); // qIdxCb
    tile.writeU8(0); // qIdxCr
    tile.writeU16LE(0); // xIdx
    tile.writeU16LE(0); // yIdx
    tile.writeU16LE(0); // YLen
    tile.writeU16LE(0); // CbLen
    tile.writeU16LE(0); // CrLen
    byte[] tileBytes = tile.toByteArray();

    ByteWriter ext = new ByteWriter(64);
    ext.writeU16LE(0xCCC7); // WBT_EXTENSION
    ext.writeU32LE(6 + 2 + 14 + 5 + tileBytes.length);
    ext.writeU8(1); // codecId
    ext.writeU8(0); // channelId
    ext.writeU16LE(0xCAC2); // CBT_TILESET
    ext.writeU16LE(0); // idx
    ext.writeU16LE(4 << 9); // RLGR3
    ext.writeU8(1); // numQuant
    ext.writeU8(64); // tileSize
    ext.writeU16LE(1); // numTiles
    ext.writeU32LE(tileBytes.length);
    // 5 bytes quant table (all 6)
    ext.writeBytes(new byte[] {0x66, 0x66, 0x66, 0x66, 0x66});
    ext.writeBytes(tileBytes);

    rfx.decodeFrame(ext.toByteArray(), 0, 0, fb);
    assertEquals(0xFF808080, fb.pixels()[0]);
    assertEquals(0xFF808080, fb.pixels()[4095]);
  }

  @Test
  void pointerDecoderHandles32x32Monochrome1BppIBeamCursor() {
    // 32x32 1bpp cursor -> 128 bytes for XOR and AND masks
    byte[] andMask = new byte[128];
    byte[] xorMask = new byte[128];
    java.util.Arrays.fill(andMask, (byte) 0xFF); // all transparent/inverted background
    // Draw vertical I-beam stem in center (x=16 -> byte index 2, bit 7)
    for (int row = 0; row < 32; row++) {
      xorMask[row * 4 + 2] = (byte) 0x80;
    }
    java.awt.image.BufferedImage cursor = PointerDecoder.decodeCursor(32, 32, 1, xorMask, andMask);
    assertNotNull(cursor);
    assertEquals(0x00000000, cursor.getRGB(0, 0)); // transparent
    assertEquals(0xFF000000, cursor.getRGB(16, 16)); // visible I-beam pixel

    // Verify slice overload with non-zero offsets and 32bpp BGRA pixels
    byte[] paddedXor = new byte[128];
    // (0,1) bottom row in bottom-up mask -> offset 10 + 0: blue
    paddedXor[10] = (byte) 0xFF;
    paddedXor[11] = 0x00;
    paddedXor[12] = 0x00;
    paddedXor[13] = (byte) 0x80;
    // (0,0) top row in bottom-up mask -> offset 10 + 8: red
    paddedXor[18] = 0x00;
    paddedXor[19] = 0x00;
    paddedXor[20] = (byte) 0xFF;
    paddedXor[21] = (byte) 0xFF;
    byte[] paddedAnd = new byte[32];
    java.awt.image.BufferedImage cursor32 =
        PointerDecoder.decodeCursor(2, 2, 32, paddedXor, 10, 16, paddedAnd, 4, 4);
    assertNotNull(cursor32);
    assertEquals(0xFFFF0000, cursor32.getRGB(0, 0));
    assertEquals(0x800000FF, cursor32.getRGB(0, 1));
  }
}

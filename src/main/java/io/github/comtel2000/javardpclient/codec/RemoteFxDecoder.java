package io.github.comtel2000.javardpclient.codec;

import io.github.comtel2000.javardpclient.graphics.Framebuffer;
import io.github.comtel2000.javardpclient.protocol.io.ByteReader;
import java.awt.Rectangle;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * High-performance pure Java MS-RDPRFX (RemoteFX) decoder. Decodes WBT_REGION / WBT_TILESET /
 * TS_RFX_TILE frames using RLGR1/RLGR3 entropy decoding, 3-level 2D LeGall 5/3 inverse wavelet
 * transform, and fixed-point ICT YCbCr-to-RGB conversion with reusable per-instance scratch
 * buffers.
 */
public final class RemoteFxDecoder {

  private static final int WBT_SYNC = 0xCCC0;
  private static final int WBT_CODEC_VERSIONS = 0xCCC1;
  private static final int WBT_CHANNELS = 0xCCC2;
  private static final int WBT_CONTEXT = 0xCCC3;
  private static final int WBT_FRAME_BEGIN = 0xCCC4;
  private static final int WBT_FRAME_END =
      0xCCC5; // Note: in TS_RFX, REGION is 0xCCC6 or 0xCCC5? Checked below!
  private static final int WBT_REGION = 0xCCC6;
  private static final int WBT_EXTENSION = 0xCCC7;
  private static final int CBT_TILESET = 0xCAC2;
  private static final int CBT_TILE = 0xCAC3;

  private static final int ENTROPY_RLGR1 = 1;
  private static final int ENTROPY_RLGR3 = 4;

  private static final int KP_MAX = 80;
  private static final int LSGR = 3;
  private static final int UP_GR = 4;
  private static final int DN_GR = 6;

  private int entropyMode = ENTROPY_RLGR3;
  private final List<Rectangle> regionRects = new ArrayList<>();

  // Reusable 64x64 tile scratch buffers (zero per-tile allocations)
  private final int[] yCoeffs = new int[4096];
  private final int[] cbCoeffs = new int[4096];
  private final int[] crCoeffs = new int[4096];
  private final int[] dwtScratch = new int[4096];
  private final int[] dwtTemp = new int[64];
  private final int[] idwtTmp = new int[4096];
  private final int[] hl1Scratch = new int[1024];
  private final int[] lh1Scratch = new int[1024];
  private final int[] hh1Scratch = new int[1024];
  private final int[] tileRgb = new int[4096];

  /** Decodes a RemoteFX Surface Command payload and blits decoded tiles into {@code fb}. */
  public void decodeFrame(byte[] data, int destX, int destY, Framebuffer fb) {
    decodeFrame(data, 0, data.length, destX, destY, fb);
  }

  public void decodeFrame(
      byte[] data, int offset, int length, int destX, int destY, Framebuffer fb) {
    ByteReader r = new ByteReader(data, offset, length);
    while (r.remaining() >= 6) {
      int blockType = r.readU16LE();
      int blockLen = r.readS32LE();
      if (blockLen < 6 || blockLen - 6 > r.remaining()) {
        break;
      }
      ByteReader block = r.slice(blockLen - 6);

      switch (blockType) {
        case WBT_SYNC, WBT_CODEC_VERSIONS, WBT_CHANNELS, WBT_FRAME_BEGIN, WBT_FRAME_END -> {
          // Metadata/sync blocks require no stateful action beyond validation
        }
        case WBT_CONTEXT -> {
          if (block.remaining() >= 7) {
            block.skip(2); // codecId, channelId
            block.skip(1); // ctxId
            block.skip(2); // tileSize
            int props = block.readU16LE();
            int et = (props >>> 9) & 0x0F;
            if (et == ENTROPY_RLGR1 || et == ENTROPY_RLGR3) {
              entropyMode = et;
            }
          }
        }
        case WBT_REGION -> {
          regionRects.clear();
          if (block.remaining() >= 5) {
            block.skip(2); // codecId, channelId
            block.skip(1); // regionFlags
            int numRects = block.readU16LE();
            for (int i = 0; i < numRects && block.remaining() >= 8; i++) {
              int rx = block.readU16LE();
              int ry = block.readU16LE();
              int rw = block.readU16LE();
              int rh = block.readU16LE();
              regionRects.add(new Rectangle(rx, ry, rw, rh));
            }
          }
        }
        case WBT_EXTENSION -> decodeExtension(block, destX, destY, fb);
        default -> {
          // Ignore unknown blocks
        }
      }
    }
  }

  private void decodeExtension(ByteReader block, int destX, int destY, Framebuffer fb) {
    if (block.remaining() < 16) {
      return;
    }
    block.skip(2); // codecId, channelId
    int subtype = block.readU16LE();
    if (subtype != CBT_TILESET) {
      return;
    }
    block.readU16LE(); // idx
    int props = block.readU16LE();
    int et = (props >>> 9) & 0x0F;
    if (et == ENTROPY_RLGR1 || et == ENTROPY_RLGR3) {
      entropyMode = et;
    }
    int numQuant = block.readU8();
    int tileSize = block.readU8();
    int numTiles = block.readU16LE();
    block.readS32LE(); // tilesDataSize
    if (tileSize != 64) {
      return;
    }

    int[][] quantTables = new int[numQuant][10];
    for (int q = 0; q < numQuant && block.remaining() >= 5; q++) {
      for (int b = 0; b < 5; b++) {
        int packed = block.readU8();
        quantTables[q][b * 2] = packed & 0x0F;
        quantTables[q][b * 2 + 1] = (packed >>> 4) & 0x0F;
      }
    }

    for (int t = 0; t < numTiles && block.remaining() >= 6; t++) {
      int tileType = block.readU16LE();
      int tileLen = block.readS32LE();
      if (tileLen < 6 || tileLen - 6 > block.remaining()) {
        break;
      }
      ByteReader tile = block.slice(tileLen - 6);
      if (tileType == CBT_TILE && tile.remaining() >= 13) {
        decodeTile(tile, quantTables, destX, destY, fb);
      }
    }
  }

  private void decodeTile(
      ByteReader tile, int[][] quantTables, int destX, int destY, Framebuffer fb) {
    int qIdxY = tile.readU8();
    int qIdxCb = tile.readU8();
    int qIdxCr = tile.readU8();
    int xIdx = tile.readU16LE();
    int yIdx = tile.readU16LE();
    int yLen = tile.readU16LE();
    int cbLen = tile.readU16LE();
    int crLen = tile.readU16LE();

    if (qIdxY >= quantTables.length
        || qIdxCb >= quantTables.length
        || qIdxCr >= quantTables.length) {
      return;
    }
    if (yLen + cbLen + crLen > tile.remaining()) {
      return;
    }

    byte[] raw = tile.backingArray();
    int pos = tile.position();

    decodeComponent(raw, pos, yLen, quantTables[qIdxY], yCoeffs);
    decodeComponent(raw, pos + yLen, cbLen, quantTables[qIdxCb], cbCoeffs);
    decodeComponent(raw, pos + yLen + cbLen, crLen, quantTables[qIdxCr], crCoeffs);

    yCbCrToRgb64x64(yCoeffs, cbCoeffs, crCoeffs, tileRgb);

    int tileX = xIdx * 64;
    int tileY = yIdx * 64;
    if (regionRects.isEmpty()) {
      fb.blit(destX + tileX, destY + tileY, 64, 64, tileRgb, 0, 64);
    } else {
      for (Rectangle rect : regionRects) {
        int x0 = Math.max(tileX, rect.x);
        int y0 = Math.max(tileY, rect.y);
        int x1 = Math.min(tileX + 64, rect.x + rect.width);
        int y1 = Math.min(tileY + 64, rect.y + rect.height);
        if (x0 < x1 && y0 < y1) {
          int off = (y0 - tileY) * 64 + (x0 - tileX);
          fb.blit(destX + x0, destY + y0, x1 - x0, y1 - y0, tileRgb, off, 64);
        }
      }
    }
  }

  private void decodeComponent(byte[] src, int off, int len, int[] quant, int[] out) {
    if (entropyMode == ENTROPY_RLGR1) {
      decodeRlgr1(src, off, len, out);
    } else {
      decodeRlgr3(src, off, len, out);
    }

    // Inverse differential coding on LL3 band (indices 4032..4095)
    for (int i = 4033; i < 4096; i++) {
      out[i] += out[i - 1];
    }

    // Dequantize all 10 subbands into 11.5 fixed-point (shift = quant[band] - 1)
    dequantizeBand(out, 0, 1024, quant[8] - 1); // HL1
    dequantizeBand(out, 1024, 2048, quant[7] - 1); // LH1
    dequantizeBand(out, 2048, 3072, quant[9] - 1); // HH1
    dequantizeBand(out, 3072, 3328, quant[5] - 1); // HL2
    dequantizeBand(out, 3328, 3584, quant[4] - 1); // LH2
    dequantizeBand(out, 3584, 3840, quant[6] - 1); // HH2
    dequantizeBand(out, 3840, 3904, quant[2] - 1); // HL3
    dequantizeBand(out, 3904, 3968, quant[1] - 1); // LH3
    dequantizeBand(out, 3968, 4032, quant[3] - 1); // HH3
    dequantizeBand(out, 4032, 4096, quant[0] - 1); // LL3

    inverseDwt2d(out);
  }

  private static void dequantizeBand(int[] buf, int start, int end, int shift) {
    if (shift > 0) {
      for (int i = start; i < end; i++) {
        buf[i] <<= shift;
      }
    } else if (shift < 0) {
      int rShift = -shift;
      for (int i = start; i < end; i++) {
        buf[i] >>= rShift;
      }
    }
  }

  /**
   * 3-level 2D LeGall 5/3 Inverse DWT transforming subband layout in {@code buf} into spatial 64x64
   * pixels.
   */
  private void inverseDwt2d(int[] buf) {
    // Level 3: 8x8 subbands -> 16x16 in dwtScratch[0..255]
    idwt2dLevel(buf, 4032, 3840, 3904, 3968, 8, dwtScratch);
    // Level 2: 16x16 LL2 (in dwtScratch) + HL2/LH2/HH2 -> 32x32 in dwtScratch[0..1023]
    idwt2dLevelFromScratch(dwtScratch, buf, 3072, 3328, 3584, 16);
    // Level 1: 32x32 LL1 (in dwtScratch) + HL1/LH1/HH1 -> 64x64 in buf[0..4095]
    idwt2dLevelToOutput(dwtScratch, buf, 0, 1024, 2048, 32, buf);
  }

  private void idwt2dLevel(
      int[] src, int llOff, int hlOff, int lhOff, int hhOff, int half, int[] dst) {
    int size = half * 2;
    // Horizontal pass for top (LL + HL) and bottom (LH + HH)
    for (int y = 0; y < half; y++) {
      idwt1d(src, llOff + y * half, src, hlOff + y * half, half, dst, y * size, 1);
      idwt1d(src, lhOff + y * half, src, hhOff + y * half, half, dst, (y + half) * size, 1);
    }
    // Vertical pass on columns
    for (int x = 0; x < size; x++) {
      for (int y = 0; y < size; y++) {
        dwtTemp[y] = dst[y * size + x];
      }
      idwt1d(dwtTemp, 0, dwtTemp, half, half, dst, x, size);
    }
  }

  private void idwt2dLevelFromScratch(
      int[] llSrc, int[] bandSrc, int hlOff, int lhOff, int hhOff, int half) {
    int size = half * 2;
    int[] tmp = idwtTmp;
    for (int y = 0; y < half; y++) {
      idwt1d(llSrc, y * half, bandSrc, hlOff + y * half, half, tmp, y * size, 1);
      idwt1d(bandSrc, lhOff + y * half, bandSrc, hhOff + y * half, half, tmp, (y + half) * size, 1);
    }
    for (int x = 0; x < size; x++) {
      for (int y = 0; y < size; y++) {
        dwtTemp[y] = tmp[y * size + x];
      }
      idwt1d(dwtTemp, 0, dwtTemp, half, half, llSrc, x, size);
    }
  }

  private void idwt2dLevelToOutput(
      int[] llSrc, int[] bandSrc, int hlOff, int lhOff, int hhOff, int half, int[] dst) {
    int size = half * 2;
    int subLen = half * half;
    // Copy HL1, LH1, HH1 into reusable scratch before overwriting dst (buf)
    System.arraycopy(bandSrc, hlOff, hl1Scratch, 0, subLen);
    System.arraycopy(bandSrc, lhOff, lh1Scratch, 0, subLen);
    System.arraycopy(bandSrc, hhOff, hh1Scratch, 0, subLen);
    int[] tmp = idwtTmp;
    for (int y = 0; y < half; y++) {
      idwt1d(llSrc, y * half, hl1Scratch, y * half, half, tmp, y * size, 1);
      idwt1d(lh1Scratch, y * half, hh1Scratch, y * half, half, tmp, (y + half) * size, 1);
    }
    for (int x = 0; x < size; x++) {
      for (int y = 0; y < size; y++) {
        dwtTemp[y] = tmp[y * size + x];
      }
      idwt1d(dwtTemp, 0, dwtTemp, half, half, dst, x, size);
    }
  }

  /** 1D LeGall 5/3 Inverse DWT (MS-RDPRFX Section 3.1.8.1.4). */
  public static void idwt1d(
      int[] lo, int loOff, int[] hi, int hiOff, int half, int[] dst, int dstOff, int dstStride) {
    int h0 = hi[hiOff];
    int prevX = lo[loOff] - ((h0 + h0 + 1) >> 1);
    dst[dstOff] = prevX;

    for (int n = 1; n < half; n++) {
      int hPrev = hi[hiOff + n - 1];
      int hCurr = hi[hiOff + n];
      int even = lo[loOff + n] - ((hPrev + hCurr + 1) >> 1);
      dst[dstOff + (2 * n) * dstStride] = even;
      dst[dstOff + (2 * n - 1) * dstStride] = hPrev + ((prevX + even) >> 1);
      prevX = even;
    }
    // Symmetric extension for last odd sample
    dst[dstOff + (2 * half - 1) * dstStride] = hi[hiOff + half - 1] + prevX;
  }

  private static void yCbCrToRgb64x64(int[] yArr, int[] cbArr, int[] crArr, int[] rgb) {
    for (int i = 0; i < 4096; i++) {
      int y = (yArr[i] >> 5) + 128;
      int cb = cbArr[i] >> 5;
      int cr = crArr[i] >> 5;

      int r = clamp8(y + ((91881 * cr) >> 16));
      int g = clamp8(y - ((22553 * cb + 46802 * cr) >> 16));
      int b = clamp8(y + ((116130 * cb) >> 16));
      rgb[i] = 0xFF000000 | (r << 16) | (g << 8) | b;
    }
  }

  /** RLGR1 entropy decoder (MS-RDPRFX Section 3.1.8.1.7.1). */
  public static void decodeRlgr1(byte[] src, int off, int len, int[] out) {
    Arrays.fill(out, 0);
    BitStream bs = new BitStream(src, off, len);
    int kp = 1 << LSGR;
    int krp = 1 << LSGR;
    int idx = 0;
    int n = out.length;

    while (bs.hasBits() && idx < n) {
      int k = kp >>> LSGR;
      int kr = krp >>> LSGR;

      if (k > 0) {
        int run = 0;
        while (bs.hasBits() && bs.readBit() == 0) {
          run += 1 << k;
          kp = Math.min(KP_MAX, kp + UP_GR);
          k = kp >>> LSGR;
        }
        int rem = bs.readBits(k);
        kp = Math.max(0, kp - DN_GR);
        idx += run + rem;
        if (idx >= n || !bs.hasBits()) {
          break;
        }

        int sign = bs.readBit();
        int uq = 0;
        while (bs.hasBits() && bs.readBit() == 1) {
          uq++;
        }
        int magRem = bs.readBits(kr);
        int mag = ((uq << kr) | magRem) + 1;
        if (uq == 0) {
          krp = Math.max(0, krp - 2);
        } else if (uq > 1) {
          krp = Math.min(KP_MAX, krp + uq);
        }
        out[idx++] = sign != 0 ? -mag : mag;
      } else {
        int uq = 0;
        while (bs.hasBits() && bs.readBit() == 1) {
          uq++;
        }
        int magRem = bs.readBits(kr);
        int twoMag = (uq << kr) | magRem;
        if (uq == 0) {
          krp = Math.max(0, krp - 2);
        } else if (uq > 1) {
          krp = Math.min(KP_MAX, krp + uq);
        }
        if (twoMag == 0) {
          kp = Math.min(KP_MAX, kp + UP_GR);
          out[idx++] = 0;
        } else {
          kp = Math.max(0, kp - DN_GR);
          int mag = (twoMag + 1) >>> 1;
          out[idx++] = (twoMag & 1) != 0 ? -mag : mag;
        }
      }
    }
  }

  /** RLGR3 entropy decoder (MS-RDPRFX Section 3.1.8.1.7.2). */
  public static void decodeRlgr3(byte[] src, int off, int len, int[] out) {
    Arrays.fill(out, 0);
    BitStream bs = new BitStream(src, off, len);
    int kp = 1 << LSGR;
    int krp = 1 << LSGR;
    int idx = 0;
    int n = out.length;

    while (bs.hasBits() && idx < n) {
      int k = kp >>> LSGR;
      int kr = krp >>> LSGR;

      if (k > 0) {
        int run = 0;
        while (bs.hasBits() && bs.readBit() == 0) {
          run += 1 << k;
          kp = Math.min(KP_MAX, kp + UP_GR);
          k = kp >>> LSGR;
        }
        int rem = bs.readBits(k);
        kp = Math.max(0, kp - DN_GR);
        idx += run + rem;
        if (idx >= n || !bs.hasBits()) {
          break;
        }

        int sign = bs.readBit();
        int uq = 0;
        while (bs.hasBits() && bs.readBit() == 1) {
          uq++;
        }
        int magRem = bs.readBits(kr);
        int mag = ((uq << kr) | magRem) + 1;
        if (uq == 0) {
          krp = Math.max(0, krp - 2);
        } else if (uq > 1) {
          krp = Math.min(KP_MAX, krp + uq);
        }
        out[idx++] = sign != 0 ? -mag : mag;
      } else {
        // Golomb-Rice pair mode for RLGR3
        int uq = 0;
        while (bs.hasBits() && bs.readBit() == 1) {
          uq++;
        }
        int rem = bs.readBits(kr);
        int nSum = (uq << kr) | rem;
        if (uq == 0) {
          krp = Math.max(0, krp - 2);
        } else if (uq > 1) {
          krp = Math.min(KP_MAX, krp + uq);
        }

        int m1 = 0;
        int m2 = 0;
        if (nSum == 0) {
          kp = Math.min(KP_MAX, kp + UP_GR);
        } else {
          int numBits = 32 - Integer.numberOfLeadingZeros(nSum);
          m1 = Math.min(nSum, bs.readBits(numBits));
          m2 = nSum - m1;
          if (m1 == 0) {
            kp = Math.min(KP_MAX, kp + UP_GR);
          } else {
            kp = Math.max(0, kp - DN_GR);
          }
          if (m2 == 0) {
            kp = Math.min(KP_MAX, kp + UP_GR);
          } else {
            kp = Math.max(0, kp - DN_GR);
          }
        }
        out[idx++] = decodeSignedFromMapped(m1);
        if (idx < n) {
          out[idx++] = decodeSignedFromMapped(m2);
        }
      }
    }
  }

  private static int decodeSignedFromMapped(int mapped) {
    if (mapped == 0) {
      return 0;
    }
    int mag = (mapped + 1) >>> 1;
    return (mapped & 1) != 0 ? -mag : mag;
  }

  private static int clamp8(int v) {
    return v < 0 ? 0 : Math.min(255, v);
  }

  private static final class BitStream {
    private final byte[] buf;
    private final int endBit;
    private int bitPos;

    BitStream(byte[] buf, int off, int len) {
      this.buf = buf;
      this.bitPos = off * 8;
      this.endBit = Math.min(buf.length, off + len) * 8;
    }

    boolean hasBits() {
      return bitPos < endBit;
    }

    int readBit() {
      if (bitPos >= endBit) {
        return 0;
      }
      int b = (buf[bitPos >>> 3] >>> (7 - (bitPos & 7))) & 1;
      bitPos++;
      return b;
    }

    int readBits(int count) {
      int val = 0;
      for (int i = 0; i < count; i++) {
        val = (val << 1) | readBit();
      }
      return val;
    }
  }
}

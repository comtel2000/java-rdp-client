package io.github.comtel2000.javardpclient.codec;

import io.github.comtel2000.javardpclient.protocol.io.ByteReader;
import java.util.Arrays;

/**
 * High-performance MS-RDPBCGR / MS-RDPEGDI bitmap decoder. Supports uncompressed bottom-up bitmaps
 * (15/16/24/32 bpp), RLE compressed bitmaps (15/16/24 bpp), and RDP 6.0 Planar 32bpp bitmaps.
 */
public final class RleBitmapDecoder {

  private static final int REGULAR_BG_RUN = 0x00;
  private static final int REGULAR_FG_RUN = 0x01;
  private static final int REGULAR_FGBG_IMAGE = 0x02;
  private static final int REGULAR_COLOR_RUN = 0x03;
  private static final int REGULAR_COLOR_IMAGE = 0x04;

  private static final int MEGA_MEGA_BG_RUN = 0xF0;
  private static final int MEGA_MEGA_FG_RUN = 0xF1;
  private static final int MEGA_MEGA_FGBG_IMAGE = 0xF2;
  private static final int MEGA_MEGA_COLOR_RUN = 0xF3;
  private static final int MEGA_MEGA_COLOR_IMAGE = 0xF4;
  private static final int MEGA_MEGA_SET_FGBG_IMAGE = 0xF6;
  private static final int MEGA_MEGA_SET_FG_RUN = 0xF7;
  private static final int LITE_SET_FG_FGBG_IMAGE = 0xC0;
  private static final int LITE_SET_FG_FG_RUN = 0xD0;
  private static final int LITE_DITHERED_RUN = 0xE0;
  private static final int SPECIAL_FGBG_1 = 0xF9;
  private static final int SPECIAL_FGBG_2 = 0xFA;
  private static final int WHITE = 0xFD;
  private static final int BLACK = 0xFE;

  private int[] scratch = new int[4096];
  private int[] rleTemp = new int[4096];
  private byte[] planarA = new byte[0];
  private byte[] planarR = new byte[0];
  private byte[] planarG = new byte[0];
  private byte[] planarB = new byte[0];

  /** Decodes a bitmap buffer (top-down output) into {@code int[]} ARGB (0xFFRRGGBB). */
  public int[] decode(
      byte[] data,
      int width,
      int height,
      int bpp,
      boolean compressed,
      boolean hasRleHeader,
      boolean topDownUncompressed) {
    return decode(
        data, 0, data.length, width, height, bpp, compressed, hasRleHeader, topDownUncompressed);
  }

  public int[] decode(
      byte[] data,
      int offset,
      int length,
      int width,
      int height,
      int bpp,
      boolean compressed,
      boolean hasRleHeader,
      boolean topDownUncompressed) {
    if (width <= 0 || height <= 0 || width > 8192 || height > 8192) {
      throw new IllegalArgumentException("Invalid bitmap dimensions: " + width + "x" + height);
    }
    long pixelCountLong = (long) width * height;
    if (pixelCountLong > 33_554_432L) {
      throw new IllegalArgumentException("Bitmap dimensions exceed size limit");
    }
    int pixelCount = (int) pixelCountLong;
    if (scratch.length < pixelCount) {
      scratch = new int[pixelCount];
    }
    int[] out = scratch;

    if (!compressed) {
      decodeRaw(data, offset, length, width, height, bpp, topDownUncompressed, out);
      return out;
    }

    if (bpp == 32) {
      decodePlanarRdp6(data, offset, length, width, height, out);
      return out;
    }

    int start = offset;
    int end = offset + length;
    if (hasRleHeader && length >= 8) {
      // Skip 8-byte TS_CD_HEADER (cbCompFirstRowSize, cbCompMainBodySize, cbScanWidth,
      // cbUncompressedSize)
      start += 8;
    }

    if (rleTemp.length < pixelCount) {
      rleTemp = new int[pixelCount];
    }

    if (bpp == 16 || bpp == 15) {
      decompressRle16(data, start, end, width, height, bpp == 15, rleTemp, out);
    } else if (bpp == 24) {
      decompressRle24(data, start, end, width, height, rleTemp, out);
    } else {
      Arrays.fill(out, 0, pixelCount, 0xFF000000);
    }
    return out;
  }

  private static void decodeRaw(
      byte[] data,
      int baseOff,
      int length,
      int width,
      int height,
      int bpp,
      boolean topDown,
      int[] out) {
    int bytesPerPixel = (bpp + 7) / 8;
    int stride = width * bytesPerPixel;
    int limit = baseOff + length;
    for (int y = 0; y < height; y++) {
      int srcRow = topDown ? y : (height - 1 - y);
      int srcOff = baseOff + srcRow * stride;
      int dstOff = y * width;
      if (srcOff + stride > limit) {
        break;
      }
      if (bpp == 32) {
        for (int x = 0; x < width; x++) {
          int p = srcOff + (x << 2);
          int b = data[p] & 0xFF;
          int g = data[p + 1] & 0xFF;
          int r = data[p + 2] & 0xFF;
          out[dstOff + x] = 0xFF000000 | (r << 16) | (g << 8) | b;
        }
      } else if (bpp == 24) {
        for (int x = 0; x < width; x++) {
          int p = srcOff + x * 3;
          int b = data[p] & 0xFF;
          int g = data[p + 1] & 0xFF;
          int r = data[p + 2] & 0xFF;
          out[dstOff + x] = 0xFF000000 | (r << 16) | (g << 8) | b;
        }
      } else if (bpp == 16) {
        for (int x = 0; x < width; x++) {
          int p = srcOff + (x << 1);
          int v = (data[p] & 0xFF) | ((data[p + 1] & 0xFF) << 8);
          out[dstOff + x] = rgb565ToArgb(v);
        }
      } else if (bpp == 15) {
        for (int x = 0; x < width; x++) {
          int p = srcOff + (x << 1);
          int v = (data[p] & 0xFF) | ((data[p + 1] & 0xFF) << 8);
          out[dstOff + x] = rgb555ToArgb(v);
        }
      }
    }
  }

  /** Decodes MS-RDPBCGR 15/16-bit RLE bottom-up stream into top-down ARGB {@code out}. */
  private static void decompressRle16(
      byte[] src, int pos, int end, int width, int height, boolean is15bpp, int[] temp, int[] out) {
    int dst = 0;
    int total = width * height;
    int fgPel = 0xFFFF;
    boolean insertFgPel = false;
    boolean firstLine = true;

    while (pos < end && dst < total) {
      int hdr = src[pos++] & 0xFF;
      int code;
      int runLen;
      boolean writeFgPel = false;

      if ((hdr & 0xE0) == 0xC0) {
        // Lite set fg or fg/bg or dithered
        int low = hdr & 0x0F;
        if (hdr >= LITE_DITHERED_RUN) {
          code = LITE_DITHERED_RUN;
          runLen = low == 0 ? (pos < end ? (src[pos++] & 0xFF) : 0) + 1 : low;
        } else if (hdr >= LITE_SET_FG_FG_RUN) {
          code = MEGA_MEGA_SET_FG_RUN;
          runLen = low == 0 ? (pos < end ? (src[pos++] & 0xFF) : 0) + 1 : low;
        } else {
          code = MEGA_MEGA_SET_FGBG_IMAGE;
          runLen = low == 0 ? (pos < end ? (src[pos++] & 0xFF) : 0) + 1 : low * 8;
        }
      } else if (hdr >= 0xF0) {
        code = hdr;
        runLen =
            switch (code) {
              case MEGA_MEGA_BG_RUN,
                  MEGA_MEGA_FG_RUN,
                  MEGA_MEGA_COLOR_RUN,
                  MEGA_MEGA_COLOR_IMAGE,
                  MEGA_MEGA_SET_FG_RUN ->
                  readU16LE(src, pos, end);
              case MEGA_MEGA_FGBG_IMAGE, MEGA_MEGA_SET_FGBG_IMAGE -> readU16LE(src, pos, end);
              case SPECIAL_FGBG_1, SPECIAL_FGBG_2 -> 8;
              case WHITE, BLACK -> 1;
              default -> 0;
            };
        if (code >= MEGA_MEGA_BG_RUN && code <= MEGA_MEGA_SET_FG_RUN && code != 0xF5) {
          pos += 2;
        }
      } else {
        int opcode = hdr >>> 5;
        int low = hdr & 0x1F;
        code = opcode;
        if (opcode == REGULAR_FGBG_IMAGE) {
          runLen = low == 0 ? (pos < end ? (src[pos++] & 0xFF) : 0) + 1 : low * 8;
        } else {
          runLen = low == 0 ? (pos < end ? (src[pos++] & 0xFF) : 0) + 32 : low;
        }
      }

      if (code == REGULAR_BG_RUN || code == MEGA_MEGA_BG_RUN) {
        for (int i = 0; i < runLen && dst < total; i++) {
          int val = firstLine ? 0 : temp[dst - width];
          if (i == 0 && insertFgPel) {
            val ^= fgPel;
          }
          temp[dst++] = val;
        }
        insertFgPel = true;
      } else {
        insertFgPel = false;
        switch (code) {
          case MEGA_MEGA_SET_FG_RUN -> {
            fgPel = readU16LE(src, pos, end);
            pos += 2;
            writeFgPel = true;
          }
          case REGULAR_FG_RUN, MEGA_MEGA_FG_RUN -> writeFgPel = true;
          case REGULAR_COLOR_RUN, MEGA_MEGA_COLOR_RUN -> {
            int color = readU16LE(src, pos, end);
            pos += 2;
            for (int i = 0; i < runLen && dst < total; i++) {
              temp[dst++] = color;
            }
          }
          case REGULAR_COLOR_IMAGE, MEGA_MEGA_COLOR_IMAGE -> {
            for (int i = 0; i < runLen && dst < total && pos + 1 < end; i++) {
              temp[dst++] = readU16LE(src, pos, end);
              pos += 2;
            }
          }
          case MEGA_MEGA_SET_FGBG_IMAGE -> {
            fgPel = readU16LE(src, pos, end);
            pos += 2;
            dst = applyFgBgMask(src, pos, end, runLen, fgPel, width, firstLine, temp, dst, total);
            pos += (runLen + 7) / 8;
          }
          case REGULAR_FGBG_IMAGE, MEGA_MEGA_FGBG_IMAGE -> {
            dst = applyFgBgMask(src, pos, end, runLen, fgPel, width, firstLine, temp, dst, total);
            pos += (runLen + 7) / 8;
          }
          case SPECIAL_FGBG_1 -> {
            dst = applyFgBgByte(0x03, 8, fgPel, width, firstLine, temp, dst, total);
          }
          case SPECIAL_FGBG_2 -> {
            dst = applyFgBgByte(0x05, 8, fgPel, width, firstLine, temp, dst, total);
          }
          case LITE_DITHERED_RUN -> {
            int c1 = readU16LE(src, pos, end);
            int c2 = readU16LE(src, pos + 2, end);
            pos += 4;
            for (int i = 0; i < runLen && dst < total; i++) {
              temp[dst++] = c1;
              if (dst < total) {
                temp[dst++] = c2;
              }
            }
          }
          case WHITE -> {
            if (dst < total) {
              temp[dst++] = is15bpp ? 0x7FFF : 0xFFFF;
            }
          }
          case BLACK -> {
            if (dst < total) {
              temp[dst++] = 0x0000;
            }
          }
          default -> {
            // Bail safely on unknown opcode
            pos = end;
          }
        }
      }

      if (writeFgPel) {
        for (int i = 0; i < runLen && dst < total; i++) {
          int above = firstLine ? 0 : temp[dst - width];
          temp[dst++] = above ^ fgPel;
        }
      }
      if (firstLine && dst >= width) {
        firstLine = false;
      }
    }

    // Convert bottom-up 15/16bpp temp to top-down ARGB out
    for (int y = 0; y < height; y++) {
      int srcOff = (height - 1 - y) * width;
      int dstOff = y * width;
      if (is15bpp) {
        for (int x = 0; x < width; x++) {
          out[dstOff + x] = rgb555ToArgb(temp[srcOff + x]);
        }
      } else {
        for (int x = 0; x < width; x++) {
          out[dstOff + x] = rgb565ToArgb(temp[srcOff + x]);
        }
      }
    }
  }

  /** Decodes MS-RDPBCGR 24-bit RLE bottom-up stream into top-down ARGB {@code out}. */
  private static void decompressRle24(
      byte[] src, int pos, int end, int width, int height, int[] temp, int[] out) {
    int dst = 0;
    int total = width * height;
    int fgPel = 0xFFFFFF;
    boolean insertFgPel = false;
    boolean firstLine = true;

    while (pos < end && dst < total) {
      int hdr = src[pos++] & 0xFF;
      int code;
      int runLen;
      boolean writeFgPel = false;

      if ((hdr & 0xE0) == 0xC0) {
        int low = hdr & 0x0F;
        if (hdr >= LITE_DITHERED_RUN) {
          code = LITE_DITHERED_RUN;
          runLen = low == 0 ? (pos < end ? (src[pos++] & 0xFF) : 0) + 1 : low;
        } else if (hdr >= LITE_SET_FG_FG_RUN) {
          code = MEGA_MEGA_SET_FG_RUN;
          runLen = low == 0 ? (pos < end ? (src[pos++] & 0xFF) : 0) + 1 : low;
        } else {
          code = MEGA_MEGA_SET_FGBG_IMAGE;
          runLen = low == 0 ? (pos < end ? (src[pos++] & 0xFF) : 0) + 1 : low * 8;
        }
      } else if (hdr >= 0xF0) {
        code = hdr;
        runLen =
            switch (code) {
              case MEGA_MEGA_BG_RUN,
                  MEGA_MEGA_FG_RUN,
                  MEGA_MEGA_COLOR_RUN,
                  MEGA_MEGA_COLOR_IMAGE,
                  MEGA_MEGA_SET_FG_RUN,
                  MEGA_MEGA_FGBG_IMAGE,
                  MEGA_MEGA_SET_FGBG_IMAGE ->
                  readU16LE(src, pos, end);
              case SPECIAL_FGBG_1, SPECIAL_FGBG_2 -> 8;
              case WHITE, BLACK -> 1;
              default -> 0;
            };
        if (code >= MEGA_MEGA_BG_RUN && code <= MEGA_MEGA_SET_FG_RUN && code != 0xF5) {
          pos += 2;
        }
      } else {
        int opcode = hdr >>> 5;
        int low = hdr & 0x1F;
        code = opcode;
        if (opcode == REGULAR_FGBG_IMAGE) {
          runLen = low == 0 ? (pos < end ? (src[pos++] & 0xFF) : 0) + 1 : low * 8;
        } else {
          runLen = low == 0 ? (pos < end ? (src[pos++] & 0xFF) : 0) + 32 : low;
        }
      }

      if (code == REGULAR_BG_RUN || code == MEGA_MEGA_BG_RUN) {
        for (int i = 0; i < runLen && dst < total; i++) {
          int val = firstLine ? 0 : temp[dst - width];
          if (i == 0 && insertFgPel) {
            val ^= fgPel;
          }
          temp[dst++] = val;
        }
        insertFgPel = true;
      } else {
        insertFgPel = false;
        switch (code) {
          case MEGA_MEGA_SET_FG_RUN -> {
            fgPel = readU24LE(src, pos, end);
            pos += 3;
            writeFgPel = true;
          }
          case REGULAR_FG_RUN, MEGA_MEGA_FG_RUN -> writeFgPel = true;
          case REGULAR_COLOR_RUN, MEGA_MEGA_COLOR_RUN -> {
            int color = readU24LE(src, pos, end);
            pos += 3;
            for (int i = 0; i < runLen && dst < total; i++) {
              temp[dst++] = color;
            }
          }
          case REGULAR_COLOR_IMAGE, MEGA_MEGA_COLOR_IMAGE -> {
            for (int i = 0; i < runLen && dst < total && pos + 2 < end; i++) {
              temp[dst++] = readU24LE(src, pos, end);
              pos += 3;
            }
          }
          case MEGA_MEGA_SET_FGBG_IMAGE -> {
            fgPel = readU24LE(src, pos, end);
            pos += 3;
            dst = applyFgBgMask(src, pos, end, runLen, fgPel, width, firstLine, temp, dst, total);
            pos += (runLen + 7) / 8;
          }
          case REGULAR_FGBG_IMAGE, MEGA_MEGA_FGBG_IMAGE -> {
            dst = applyFgBgMask(src, pos, end, runLen, fgPel, width, firstLine, temp, dst, total);
            pos += (runLen + 7) / 8;
          }
          case SPECIAL_FGBG_1 ->
              dst = applyFgBgByte(0x03, 8, fgPel, width, firstLine, temp, dst, total);
          case SPECIAL_FGBG_2 ->
              dst = applyFgBgByte(0x05, 8, fgPel, width, firstLine, temp, dst, total);
          case LITE_DITHERED_RUN -> {
            int c1 = readU24LE(src, pos, end);
            int c2 = readU24LE(src, pos + 3, end);
            pos += 6;
            for (int i = 0; i < runLen && dst < total; i++) {
              temp[dst++] = c1;
              if (dst < total) {
                temp[dst++] = c2;
              }
            }
          }
          case WHITE -> {
            if (dst < total) {
              temp[dst++] = 0xFFFFFF;
            }
          }
          case BLACK -> {
            if (dst < total) {
              temp[dst++] = 0x000000;
            }
          }
          default -> pos = end;
        }
      }

      if (writeFgPel) {
        for (int i = 0; i < runLen && dst < total; i++) {
          int above = firstLine ? 0 : temp[dst - width];
          temp[dst++] = above ^ fgPel;
        }
      }
      if (firstLine && dst >= width) {
        firstLine = false;
      }
    }

    // Convert bottom-up 24bpp BGR (stored as 0x00RRGGBB in readU24LE) to top-down ARGB
    for (int y = 0; y < height; y++) {
      int srcOff = (height - 1 - y) * width;
      int dstOff = y * width;
      for (int x = 0; x < width; x++) {
        out[dstOff + x] = 0xFF000000 | temp[srcOff + x];
      }
    }
  }

  /** Decodes MS-RDPEGDI RDP 6.0 Planar 32bpp bitmap stream (top-down). */
  private void decodePlanarRdp6(
      byte[] src, int offset, int length, int width, int height, int[] out) {
    if (length < 1) {
      return;
    }
    ByteReader r = new ByteReader(src, offset, length);
    int hdr = r.readU8();
    int cll = hdr & 0x07;
    boolean cs = (hdr & 0x08) != 0;
    boolean rle = (hdr & 0x10) != 0;
    boolean noAlpha = (hdr & 0x20) != 0;

    int planeSize = width * height;
    int chromaW = cs ? (width + 1) / 2 : width;
    int chromaH = cs ? (height + 1) / 2 : height;
    int chromaSize = chromaW * chromaH;

    if (!noAlpha && planarA.length < planeSize) {
      planarA = new byte[planeSize];
    }
    if (planarR.length < planeSize) {
      planarR = new byte[planeSize];
    }
    if (planarG.length < chromaSize) {
      planarG = new byte[chromaSize];
    }
    if (planarB.length < chromaSize) {
      planarB = new byte[chromaSize];
    }
    byte[] aPlane = noAlpha ? null : planarA;
    byte[] rPlane = planarR;
    byte[] gPlane = planarG;
    byte[] bPlane = planarB;

    if (rle) {
      if (aPlane != null) {
        decodePlanarRlePlane(r, width, height, aPlane);
      }
      decodePlanarRlePlane(r, width, height, rPlane);
      decodePlanarRlePlane(r, chromaW, chromaH, gPlane);
      decodePlanarRlePlane(r, chromaW, chromaH, bPlane);
    } else {
      if (aPlane != null) {
        r.readBytes(aPlane, 0, Math.min(planeSize, r.remaining()));
      }
      r.readBytes(rPlane, 0, Math.min(planeSize, r.remaining()));
      r.readBytes(gPlane, 0, Math.min(chromaSize, r.remaining()));
      r.readBytes(bPlane, 0, Math.min(chromaSize, r.remaining()));
    }

    if (cll > 0) {
      // Color loss reduction: Co/Cg (stored in gPlane/bPlane) are shifted by cll - 1
      int shift = cll - 1;
      for (int y = 0; y < height; y++) {
        int rowOff = y * width;
        int cy = cs ? (y >>> 1) : y;
        int cRowOff = cy * chromaW;
        for (int x = 0; x < width; x++) {
          int cx = cs ? (x >>> 1) : x;
          int yVal = rPlane[rowOff + x] & 0xFF;
          int co = (gPlane[cRowOff + cx]) << shift;
          int cg = (bPlane[cRowOff + cx]) << shift;
          int rVal = clamp8(yVal + co - cg);
          int gVal = clamp8(yVal + cg);
          int bVal = clamp8(yVal - co - cg);
          out[rowOff + x] = 0xFF000000 | (rVal << 16) | (gVal << 8) | bVal;
        }
      }
    } else {
      for (int i = 0; i < planeSize; i++) {
        int rVal = rPlane[i] & 0xFF;
        int gVal = gPlane[i] & 0xFF;
        int bVal = bPlane[i] & 0xFF;
        out[i] = 0xFF000000 | (rVal << 16) | (gVal << 8) | bVal;
      }
    }
  }

  private static void decodePlanarRlePlane(ByteReader src, int width, int height, byte[] dst) {
    int total = width * height;
    int pos = 0;
    for (int y = 0; y < height && src.hasRemaining(); y++) {
      int rowEnd = pos + width;
      int lastRaw = 0;
      while (pos < rowEnd && src.hasRemaining() && pos < total) {
        int ctrl = src.readU8();
        int runLen = ctrl & 0x0F;
        int rawBytes = (ctrl >>> 4) & 0x0F;
        if (runLen == 1) {
          runLen = 16 + rawBytes;
          rawBytes = 0;
        } else if (runLen == 2) {
          runLen = 32 + rawBytes;
          rawBytes = 0;
        }

        for (int i = 0; i < rawBytes && pos < rowEnd && src.hasRemaining(); i++) {
          int raw = src.readU8();
          lastRaw = raw;
          if (y == 0) {
            dst[pos] = (byte) raw;
          } else {
            int delta = (raw & 1) != 0 ? -((raw + 1) >>> 1) : (raw >>> 1);
            dst[pos] = (byte) ((dst[pos - width] & 0xFF) + delta);
          }
          pos++;
        }

        for (int i = 0; i < runLen && pos < rowEnd; i++) {
          if (y == 0) {
            dst[pos] = (byte) lastRaw;
          } else {
            int delta = (lastRaw & 1) != 0 ? -((lastRaw + 1) >>> 1) : (lastRaw >>> 1);
            dst[pos] = (byte) ((dst[pos - width] & 0xFF) + delta);
          }
          pos++;
        }
      }
    }
  }

  private static int applyFgBgMask(
      byte[] src,
      int pos,
      int end,
      int runLen,
      int fgPel,
      int width,
      boolean firstLine,
      int[] temp,
      int dst,
      int total) {
    int remaining = runLen;
    int p = pos;
    while (remaining > 0 && dst < total && p < end) {
      int mask = src[p++] & 0xFF;
      int bits = Math.min(8, remaining);
      dst = applyFgBgByte(mask, bits, fgPel, width, firstLine, temp, dst, total);
      remaining -= bits;
    }
    return dst;
  }

  private static int applyFgBgByte(
      int mask, int bits, int fgPel, int width, boolean firstLine, int[] temp, int dst, int total) {
    for (int b = 0; b < bits && dst < total; b++) {
      int above = firstLine ? 0 : temp[dst - width];
      temp[dst++] = ((mask & (1 << b)) != 0) ? (above ^ fgPel) : above;
    }
    return dst;
  }

  private static int readU16LE(byte[] src, int pos, int end) {
    if (pos + 1 >= end) {
      return 0;
    }
    return (src[pos] & 0xFF) | ((src[pos + 1] & 0xFF) << 8);
  }

  private static int readU24LE(byte[] src, int pos, int end) {
    if (pos + 2 >= end) {
      return 0;
    }
    // In 24bpp BGR, byte0=B, byte1=G, byte2=R -> return 0x00RRGGBB
    return (src[pos] & 0xFF) | ((src[pos + 1] & 0xFF) << 8) | ((src[pos + 2] & 0xFF) << 16);
  }

  private static int rgb565ToArgb(int v) {
    int r = ((v >>> 11) & 0x1F) * 255 / 31;
    int g = ((v >>> 5) & 0x3F) * 255 / 63;
    int b = (v & 0x1F) * 255 / 31;
    return 0xFF000000 | (r << 16) | (g << 8) | b;
  }

  private static int rgb555ToArgb(int v) {
    int r = ((v >>> 10) & 0x1F) * 255 / 31;
    int g = ((v >>> 5) & 0x1F) * 255 / 31;
    int b = (v & 0x1F) * 255 / 31;
    return 0xFF000000 | (r << 16) | (g << 8) | b;
  }

  private static int clamp8(int v) {
    return v < 0 ? 0 : Math.min(255, v);
  }
}

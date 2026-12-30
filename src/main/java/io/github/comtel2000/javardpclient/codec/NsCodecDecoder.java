package io.github.comtel2000.javardpclient.codec;

import io.github.comtel2000.javardpclient.protocol.io.ByteReader;
import java.util.Arrays;

/**
 * MS-RDPNSC NSCodec bitmap decoder (YCoCg + optional 4:2:0 subsampling + RLE plane compression).
 * Reuses internal plane and RGB scratch buffers so decoding tiles allocates zero arrays.
 */
public final class NsCodecDecoder {

  private byte[] yScratch = new byte[4096];
  private byte[] coScratch = new byte[4096];
  private byte[] cgScratch = new byte[4096];
  private int[] scratchRgb = new int[4096];

  public int[] decode(byte[] data, int width, int height) {
    return decode(data, 0, data.length, width, height);
  }

  public int[] decode(byte[] data, int offset, int length, int width, int height) {
    if (width <= 0 || height <= 0 || width > 8192 || height > 8192) {
      throw new IllegalArgumentException("Invalid NSCodec dimensions: " + width + "x" + height);
    }
    long pixelCountLong = (long) width * height;
    if (pixelCountLong > 33_554_432L) {
      throw new IllegalArgumentException("NSCodec dimensions exceed size limit");
    }
    if (length < 20) {
      throw new IllegalArgumentException("NSCodec packet too short: " + length);
    }
    ByteReader r = new ByteReader(data, offset, length);
    int yByteCount = r.readS32LE();
    int coByteCount = r.readS32LE();
    int cgByteCount = r.readS32LE();
    int aByteCount = r.readS32LE();
    int colorLossLevel = r.readU8();
    int chromaSubsampling = r.readU8();
    r.readU16LE(); // reserved

    // MS-RDPNSC Section 2.2.2: when chroma subsampling is enabled, luma width is rounded up to 8,
    // height to 2
    boolean subsampled = chromaSubsampling != 0;
    int rw = subsampled ? ((width + 7) & ~7) : width;
    int rh = subsampled ? ((height + 1) & ~1) : height;
    int lumaPlaneSize = rw * rh;
    int chromaW = subsampled ? (rw >>> 1) : rw;
    int chromaH = subsampled ? (rh >>> 1) : rh;
    int chromaPlaneSize = chromaW * chromaH;

    if (yScratch.length < lumaPlaneSize) {
      yScratch = new byte[lumaPlaneSize];
    }
    if (coScratch.length < chromaPlaneSize) {
      coScratch = new byte[chromaPlaneSize];
    }
    if (cgScratch.length < chromaPlaneSize) {
      cgScratch = new byte[chromaPlaneSize];
    }

    int yOff = r.position();
    r.skip(yByteCount);
    decodePlaneInto(data, yOff, yByteCount, yScratch, lumaPlaneSize);

    int coOff = r.position();
    r.skip(coByteCount);
    decodePlaneInto(data, coOff, coByteCount, coScratch, chromaPlaneSize);

    int cgOff = r.position();
    r.skip(cgByteCount);
    decodePlaneInto(data, cgOff, cgByteCount, cgScratch, chromaPlaneSize);

    if (aByteCount > 0) {
      r.skip(Math.min(aByteCount, r.remaining()));
    }

    int pixelCount = width * height;
    if (scratchRgb.length < pixelCount) {
      scratchRgb = new int[pixelCount];
    }
    int[] out = scratchRgb;
    int shift = Math.max(0, colorLossLevel - 1);

    for (int y = 0; y < height; y++) {
      int lumaRow = y * rw;
      int cy = subsampled ? (y >>> 1) : y;
      int chromaRow = cy * chromaW;
      // NSCodec planes are stored bottom-up
      int dstRow = (height - 1 - y) * width;
      for (int x = 0; x < width; x++) {
        int cx = subsampled ? (x >>> 1) : x;
        int yVal = yScratch[lumaRow + x] & 0xFF;
        int co = (byte) ((coScratch[chromaRow + cx] & 0xFF) << shift);
        int cg = (byte) ((cgScratch[chromaRow + cx] & 0xFF) << shift);

        int t = yVal - cg;
        int rVal = clamp8(t + co);
        int gVal = clamp8(yVal + cg);
        int bVal = clamp8(t - co);
        out[dstRow + x] = 0xFF000000 | (rVal << 16) | (gVal << 8) | bVal;
      }
    }
    return out;
  }

  /** Decodes a single NSCodec plane (MS-RDPNSC Section 2.2.2.2) into a new array. */
  public static byte[] decodePlane(byte[] src, int expectedSize) {
    byte[] dst = new byte[expectedSize];
    decodePlaneInto(src, 0, src.length, dst, expectedSize);
    return dst;
  }

  /** Decodes a single NSCodec plane into a pre-allocated destination buffer. */
  public static void decodePlaneInto(
      byte[] src, int srcOff, int srcLen, byte[] dst, int expectedSize) {
    if (srcLen >= expectedSize) {
      System.arraycopy(src, srcOff, dst, 0, expectedSize);
      return;
    }
    if (srcLen < 4) {
      Arrays.fill(dst, 0, expectedSize, (byte) 0);
      return;
    }
    int endRle = srcOff + srcLen - 4;
    int inPos = srcOff;
    int outPos = 0;

    while (inPos < endRle && outPos < expectedSize) {
      byte val = src[inPos++];
      if (inPos < endRle && src[inPos] == val) {
        // Run Segment: RunValue == RunConfirm
        inPos++;
        if (inPos >= endRle) {
          break;
        }
        int factor1 = src[inPos++] & 0xFF;
        long runLen;
        if (factor1 < 255) {
          runLen = factor1 + 2L;
        } else {
          if (inPos + 4 > endRle) {
            break;
          }
          runLen =
              (src[inPos] & 0xFFL)
                  | ((src[inPos + 1] & 0xFFL) << 8)
                  | ((src[inPos + 2] & 0xFFL) << 16)
                  | ((src[inPos + 3] & 0xFFL) << 24);
          inPos += 4;
        }
        int count = (int) Math.min(runLen, expectedSize - outPos);
        if (count > 0) {
          Arrays.fill(dst, outPos, outPos + count, val);
          outPos += count;
        }
      } else {
        // Literal Segment
        dst[outPos++] = val;
      }
    }

    // Copy trailing 4 raw EndData bytes
    int tail = Math.min(4, expectedSize - outPos);
    if (tail > 0) {
      System.arraycopy(src, endRle, dst, outPos, tail);
      outPos += tail;
    }
    if (outPos < expectedSize) {
      Arrays.fill(dst, outPos, expectedSize, (byte) 0);
    }
  }

  private static int clamp8(int v) {
    return v < 0 ? 0 : Math.min(255, v);
  }
}

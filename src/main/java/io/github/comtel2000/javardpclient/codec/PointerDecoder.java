package io.github.comtel2000.javardpclient.codec;

import java.awt.image.BufferedImage;
import java.awt.image.DataBufferInt;

/**
 * Decodes Windows RDP pointer attributes (XOR color mask + 1bpp AND mask) into transparent {@link
 * BufferedImage} cursors.
 */
public final class PointerDecoder {

  private PointerDecoder() {}

  public static BufferedImage decodeCursor(
      int width, int height, int xorBpp, byte[] xorMask, byte[] andMask) {
    return decodeCursor(
        width,
        height,
        xorBpp,
        xorMask,
        0,
        xorMask != null ? xorMask.length : 0,
        andMask,
        0,
        andMask != null ? andMask.length : 0);
  }

  public static BufferedImage decodeCursor(
      int width,
      int height,
      int xorBpp,
      byte[] xorMask,
      int xorOffset,
      int xorLength,
      byte[] andMask,
      int andOffset,
      int andLength) {
    if (width <= 0 || height <= 0 || width > 256 || height > 256) {
      return null;
    }
    BufferedImage img = new BufferedImage(width, height, BufferedImage.TYPE_INT_ARGB);
    int[] dst = ((DataBufferInt) img.getRaster().getDataBuffer()).getData();
    int xorStride = xorBpp == 1 ? ((width + 15) / 16) * 2 : ((width * ((xorBpp + 7) / 8) + 1) & ~1);
    int andStride = ((width + 15) / 16) * 2;
    int xorEnd = xorOffset + xorLength;
    int andEnd = andOffset + andLength;

    for (int y = 0; y < height; y++) {
      int srcRow = height - 1 - y; // bottom-up masks
      int xorRowOff = xorOffset + srcRow * xorStride;
      int andRowOff = andOffset + srcRow * andStride;
      int dstRowOff = y * width;

      for (int x = 0; x < width; x++) {
        int andBit = 0;
        int andByteIdx = andRowOff + (x >>> 3);
        if (andMask != null && andByteIdx >= andOffset && andByteIdx < andEnd) {
          andBit = (andMask[andByteIdx] >>> (7 - (x & 7))) & 1;
        }

        int argb =
            xorMask != null ? readXorPixel(xorMask, xorRowOff, xorOffset, xorEnd, x, xorBpp) : 0;
        int rgb = argb & 0x00FFFFFF;
        int alpha = (argb >>> 24) & 0xFF;

        int finalPixel;
        if (xorBpp == 32 && alpha != 0) {
          finalPixel = argb;
        } else if (andBit == 0) {
          finalPixel = 0xFF000000 | rgb;
        } else if (rgb == 0) {
          finalPixel = 0x00000000; // transparent
        } else {
          // Inverted cursor pixel (e.g., I-beam outline) -> make visible
          finalPixel = 0xFF000000 | (rgb ^ 0xFFFFFF);
        }
        dst[dstRowOff + x] = finalPixel;
      }
    }
    return img;
  }

  private static int readXorPixel(
      byte[] xor, int rowOff, int xorStart, int xorEnd, int x, int bpp) {
    if (bpp == 32) {
      int p = rowOff + (x << 2);
      if (p < xorStart || p + 3 >= xorEnd) {
        return 0;
      }
      int b = xor[p] & 0xFF;
      int g = xor[p + 1] & 0xFF;
      int r = xor[p + 2] & 0xFF;
      int a = xor[p + 3] & 0xFF;
      return (a << 24) | (r << 16) | (g << 8) | b;
    } else if (bpp == 24) {
      int p = rowOff + x * 3;
      if (p < xorStart || p + 2 >= xorEnd) {
        return 0;
      }
      int b = xor[p] & 0xFF;
      int g = xor[p + 1] & 0xFF;
      int r = xor[p + 2] & 0xFF;
      return 0xFF000000 | (r << 16) | (g << 8) | b;
    } else if (bpp == 16) {
      int p = rowOff + (x << 1);
      if (p < xorStart || p + 1 >= xorEnd) {
        return 0;
      }
      int v = (xor[p] & 0xFF) | ((xor[p + 1] & 0xFF) << 8);
      int r = ((v >>> 11) & 0x1F) * 255 / 31;
      int g = ((v >>> 5) & 0x3F) * 255 / 63;
      int b = (v & 0x1F) * 255 / 31;
      return 0xFF000000 | (r << 16) | (g << 8) | b;
    } else if (bpp == 15) {
      int p = rowOff + (x << 1);
      if (p < xorStart || p + 1 >= xorEnd) {
        return 0;
      }
      int v = (xor[p] & 0xFF) | ((xor[p + 1] & 0xFF) << 8);
      int r = ((v >>> 10) & 0x1F) * 255 / 31;
      int g = ((v >>> 5) & 0x1F) * 255 / 31;
      int b = (v & 0x1F) * 255 / 31;
      return 0xFF000000 | (r << 16) | (g << 8) | b;
    } else if (bpp == 1) {
      int idx = rowOff + (x >>> 3);
      if (idx < xorStart || idx >= xorEnd) {
        return 0;
      }
      int bit = (xor[idx] >>> (7 - (x & 7))) & 1;
      return bit != 0 ? 0xFFFFFFFF : 0xFF000000;
    }
    return 0;
  }
}

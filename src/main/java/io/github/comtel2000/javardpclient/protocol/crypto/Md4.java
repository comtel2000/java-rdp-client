package io.github.comtel2000.javardpclient.protocol.crypto;

import java.util.Arrays;

/**
 * Pure Java RFC 1320 MD4 message digest implementation. Required by NTLMv2 for computing the NT
 * password hash ({@code MD4(UTF-16LE(password))}).
 */
public final class Md4 {

  private static final int[] S1 = {3, 7, 11, 19};
  private static final int[] S2 = {3, 5, 9, 13};
  private static final int[] S3 = {3, 9, 11, 15};

  private Md4() {}

  public static byte[] digest(byte[] input) {
    int origLen = input.length;
    long bitLen = ((long) origLen) << 3;
    int padLen = ((origLen + 8) / 64 + 1) * 64;
    byte[] padded = Arrays.copyOf(input, padLen);
    padded[origLen] = (byte) 0x80;
    for (int i = 0; i < 8; i++) {
      padded[padLen - 8 + i] = (byte) (bitLen >>> (i * 8));
    }

    int a = 0x67452301;
    int b = 0xEFCDAB89;
    int c = 0x98BADCFE;
    int d = 0x10325476;

    int[] x = new int[16];
    for (int offset = 0; offset < padLen; offset += 64) {
      for (int i = 0; i < 16; i++) {
        int j = offset + i * 4;
        x[i] =
            (padded[j] & 0xFF)
                | ((padded[j + 1] & 0xFF) << 8)
                | ((padded[j + 2] & 0xFF) << 16)
                | ((padded[j + 3] & 0xFF) << 24);
      }

      int aa = a;
      int bb = b;
      int cc = c;
      int dd = d;

      // Round 1
      for (int i = 0; i < 16; i++) {
        int s = S1[i & 3];
        int f = (b & c) | ((~b) & d);
        int t = Integer.rotateLeft(a + f + x[i], s);
        a = d;
        d = c;
        c = b;
        b = t;
      }

      // Round 2
      for (int i = 0; i < 16; i++) {
        int k = ((i & 3) << 2) | (i >>> 2);
        int s = S2[i & 3];
        int g = (b & c) | (b & d) | (c & d);
        int t = Integer.rotateLeft(a + g + x[k] + 0x5A827999, s);
        a = d;
        d = c;
        c = b;
        b = t;
      }

      // Round 3
      final int[] order = {0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15};
      for (int i = 0; i < 16; i++) {
        int s = S3[i & 3];
        int h = b ^ c ^ d;
        int t = Integer.rotateLeft(a + h + x[order[i]] + 0x6ED9EBA1, s);
        a = d;
        d = c;
        c = b;
        b = t;
      }

      a += aa;
      b += bb;
      c += cc;
      d += dd;
    }

    byte[] out = new byte[16];
    writeLeInt(out, 0, a);
    writeLeInt(out, 4, b);
    writeLeInt(out, 8, c);
    writeLeInt(out, 12, d);
    return out;
  }

  private static void writeLeInt(byte[] dst, int off, int v) {
    dst[off] = (byte) v;
    dst[off + 1] = (byte) (v >>> 8);
    dst[off + 2] = (byte) (v >>> 16);
    dst[off + 3] = (byte) (v >>> 24);
  }
}

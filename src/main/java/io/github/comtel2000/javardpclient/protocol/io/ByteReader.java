package io.github.comtel2000.javardpclient.protocol.io;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** High-speed little-endian and big-endian binary buffer reader/writer for RDP PDUs. */
public final class ByteReader {
  private final byte[] data;
  private int pos;
  private final int limit;

  public ByteReader(byte[] data) {
    this(data, 0, data.length);
  }

  public ByteReader(byte[] data, int offset, int length) {
    this.data = data;
    this.pos = offset;
    this.limit = offset + length;
  }

  public int position() {
    return pos;
  }

  public void position(int newPos) {
    if (newPos < 0 || newPos > limit) {
      throw new IllegalArgumentException("Position out of bounds: " + newPos);
    }
    this.pos = newPos;
  }

  public int remaining() {
    return limit - pos;
  }

  public boolean hasRemaining() {
    return pos < limit;
  }

  public void skip(int count) {
    if (count < 0 || pos + count > limit) {
      throw new IllegalArgumentException(
          "Cannot skip " + count + " bytes (remaining=" + remaining() + ")");
    }
    pos += count;
  }

  public int readU8() {
    ensure(1);
    return data[pos++] & 0xFF;
  }

  public int readU16LE() {
    ensure(2);
    int v = (data[pos] & 0xFF) | ((data[pos + 1] & 0xFF) << 8);
    pos += 2;
    return v;
  }

  public int readS16LE() {
    return (short) readU16LE();
  }

  public int readU16BE() {
    ensure(2);
    int v = ((data[pos] & 0xFF) << 8) | (data[pos + 1] & 0xFF);
    pos += 2;
    return v;
  }

  public int readU24LE() {
    ensure(3);
    int v = (data[pos] & 0xFF) | ((data[pos + 1] & 0xFF) << 8) | ((data[pos + 2] & 0xFF) << 16);
    pos += 3;
    return v;
  }

  public int readS32LE() {
    ensure(4);
    int v =
        (data[pos] & 0xFF)
            | ((data[pos + 1] & 0xFF) << 8)
            | ((data[pos + 2] & 0xFF) << 16)
            | ((data[pos + 3] & 0xFF) << 24);
    pos += 4;
    return v;
  }

  public long readU32LE() {
    return readS32LE() & 0xFFFFFFFFL;
  }

  public int readS32BE() {
    ensure(4);
    int v =
        ((data[pos] & 0xFF) << 24)
            | ((data[pos + 1] & 0xFF) << 16)
            | ((data[pos + 2] & 0xFF) << 8)
            | (data[pos + 3] & 0xFF);
    pos += 4;
    return v;
  }

  public long readU64LE() {
    long lo = readU32LE();
    long hi = readU32LE();
    return lo | (hi << 32);
  }

  public byte[] readBytes(int len) {
    ensure(len);
    byte[] out = Arrays.copyOfRange(data, pos, pos + len);
    pos += len;
    return out;
  }

  public void readBytes(byte[] dst, int offset, int len) {
    ensure(len);
    System.arraycopy(data, pos, dst, offset, len);
    pos += len;
  }

  public byte[] readRemaining() {
    return readBytes(remaining());
  }

  public String readUtf16LeFixed(int byteLen) {
    byte[] raw = readBytes(byteLen);
    int actual = raw.length;
    while (actual >= 2 && raw[actual - 1] == 0 && raw[actual - 2] == 0) {
      actual -= 2;
    }
    return new String(raw, 0, actual, StandardCharsets.UTF_16LE);
  }

  public byte[] backingArray() {
    return data;
  }

  public ByteReader slice(int len) {
    ensure(len);
    ByteReader sub = new ByteReader(data, pos, len);
    pos += len;
    return sub;
  }

  private void ensure(int len) {
    if (len < 0 || pos + len > limit) {
      throw new IllegalStateException(
          "Buffer underflow: need " + len + " bytes, remaining=" + remaining());
    }
  }
}

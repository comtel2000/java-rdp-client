package io.github.comtel2000.javardpclient.protocol.io;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Growable little-endian and big-endian binary packet writer. */
public final class ByteWriter {
  private byte[] buf;
  private int pos;

  public ByteWriter() {
    this(256);
  }

  public ByteWriter(int initialCapacity) {
    this.buf = new byte[Math.max(16, initialCapacity)];
  }

  public int size() {
    return pos;
  }

  public void writeU8(int v) {
    ensure(1);
    buf[pos++] = (byte) v;
  }

  public void writeU16LE(int v) {
    ensure(2);
    buf[pos++] = (byte) v;
    buf[pos++] = (byte) (v >>> 8);
  }

  public void writeU16BE(int v) {
    ensure(2);
    buf[pos++] = (byte) (v >>> 8);
    buf[pos++] = (byte) v;
  }

  public void writeU32LE(long v) {
    ensure(4);
    buf[pos++] = (byte) v;
    buf[pos++] = (byte) (v >>> 8);
    buf[pos++] = (byte) (v >>> 16);
    buf[pos++] = (byte) (v >>> 24);
  }

  public void writeU32BE(long v) {
    ensure(4);
    buf[pos++] = (byte) (v >>> 24);
    buf[pos++] = (byte) (v >>> 16);
    buf[pos++] = (byte) (v >>> 8);
    buf[pos++] = (byte) v;
  }

  public void writeU64LE(long v) {
    writeU32LE(v);
    writeU32LE(v >>> 32);
  }

  public void writeBytes(byte[] src) {
    writeBytes(src, 0, src.length);
  }

  public void writeBytes(byte[] src, int off, int len) {
    ensure(len);
    System.arraycopy(src, off, buf, pos, len);
    pos += len;
  }

  public void writeZeros(int count) {
    if (count <= 0) {
      return;
    }
    ensure(count);
    Arrays.fill(buf, pos, pos + count, (byte) 0);
    pos += count;
  }

  public void writeUtf16LE(String s) {
    if (s != null && !s.isEmpty()) {
      writeBytes(s.getBytes(StandardCharsets.UTF_16LE));
    }
  }

  public void writeUtf16LENullTerminated(String s) {
    writeUtf16LE(s);
    writeU16LE(0);
  }

  public void patchU16LE(int offset, int v) {
    buf[offset] = (byte) v;
    buf[offset + 1] = (byte) (v >>> 8);
  }

  public void patchU16BE(int offset, int v) {
    buf[offset] = (byte) (v >>> 8);
    buf[offset + 1] = (byte) v;
  }

  public byte[] backingArray() {
    return buf;
  }

  public byte[] toByteArray() {
    return Arrays.copyOf(buf, pos);
  }

  public void reset() {
    pos = 0;
  }

  private void ensure(int extra) {
    int needed = pos + extra;
    if (needed > buf.length) {
      int next = Math.max(needed, buf.length << 1);
      buf = Arrays.copyOf(buf, next);
    }
  }
}

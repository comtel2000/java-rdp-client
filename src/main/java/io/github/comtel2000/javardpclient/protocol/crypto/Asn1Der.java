package io.github.comtel2000.javardpclient.protocol.crypto;

import io.github.comtel2000.javardpclient.protocol.io.ByteWriter;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Minimal ASN.1 DER encoder and parser for CredSSP ({@code TSRequest}, {@code TSCredentials}),
 * SPNEGO tokens, and X.509 {@code SubjectPublicKeyInfo} extraction.
 */
public final class Asn1Der {

  public static final int TAG_INTEGER = 0x02;
  public static final int TAG_BIT_STRING = 0x03;
  public static final int TAG_OCTET_STRING = 0x04;
  public static final int TAG_SEQUENCE = 0x30;

  private Asn1Der() {}

  public static byte[] encodeTlv(int tag, byte[] content) {
    ByteWriter w = new ByteWriter(content.length + 6);
    w.writeU8(tag);
    writeLength(w, content.length);
    w.writeBytes(content);
    return w.toByteArray();
  }

  public static byte[] encodeSequence(byte[]... elements) {
    ByteWriter body = new ByteWriter();
    for (byte[] el : elements) {
      if (el != null) {
        body.writeBytes(el);
      }
    }
    return encodeTlv(TAG_SEQUENCE, body.toByteArray());
  }

  public static byte[] encodeInteger(long value) {
    byte[] bytes = BigInteger.valueOf(value).toByteArray();
    return encodeTlv(TAG_INTEGER, bytes);
  }

  public static byte[] encodeOctetString(byte[] data) {
    return encodeTlv(TAG_OCTET_STRING, data);
  }

  public static byte[] encodeContextExplicit(int index, byte[] innerTlv) {
    return encodeTlv(0xA0 | (index & 0x1F), innerTlv);
  }

  private static void writeLength(ByteWriter w, int len) {
    if (len < 0x80) {
      w.writeU8(len);
    } else if (len <= 0xFF) {
      w.writeU8(0x81);
      w.writeU8(len);
    } else if (len <= 0xFFFF) {
      w.writeU8(0x82);
      w.writeU16BE(len);
    } else {
      w.writeU8(0x83);
      w.writeU8((len >>> 16) & 0xFF);
      w.writeU8((len >>> 8) & 0xFF);
      w.writeU8(len & 0xFF);
    }
  }

  /** Parsed ASN.1 DER TLV element. */
  public record Element(int tag, byte[] content, int totalLength) {

    public boolean isContextSpecific() {
      return (tag & 0xC0) == 0x80;
    }

    public int contextTagNumber() {
      return tag & 0x1F;
    }

    public List<Element> children() {
      return parseAll(content);
    }

    public Element firstChild() {
      return parseOne(content, 0);
    }

    public long asInt() {
      return new BigInteger(content).longValue();
    }
  }

  public static Element parseOne(byte[] data, int offset) {
    if (offset >= data.length) {
      throw new IllegalArgumentException("ASN.1 offset out of range: " + offset);
    }
    int pos = offset;
    int tag = data[pos++] & 0xFF;
    if ((tag & 0x1F) == 0x1F) {
      // Multi-byte tag not needed for CredSSP/X509 SPKI, skip safely if encountered
      while (pos < data.length && (data[pos++] & 0x80) != 0) {
        // advance
      }
    }
    if (pos >= data.length) {
      throw new IllegalArgumentException("Truncated ASN.1 length");
    }
    int lenByte = data[pos++] & 0xFF;
    int len;
    if ((lenByte & 0x80) == 0) {
      len = lenByte;
    } else {
      int numOctets = lenByte & 0x7F;
      if (numOctets == 0 || numOctets > 4 || pos + numOctets > data.length) {
        throw new IllegalArgumentException("Unsupported ASN.1 length encoding: " + lenByte);
      }
      len = 0;
      for (int i = 0; i < numOctets; i++) {
        len = (len << 8) | (data[pos++] & 0xFF);
      }
    }
    if (len < 0 || pos + len > data.length) {
      throw new IllegalArgumentException("Truncated ASN.1 content: len=" + len);
    }
    byte[] content = Arrays.copyOfRange(data, pos, pos + len);
    return new Element(tag, content, (pos + len) - offset);
  }

  public static List<Element> parseAll(byte[] data) {
    List<Element> list = new ArrayList<>();
    int off = 0;
    while (off < data.length) {
      Element el = parseOne(data, off);
      list.add(el);
      off += el.totalLength();
    }
    return list;
  }

  /**
   * Extracts the raw {@code subjectPublicKey} BIT STRING payload (without the leading unused-bits
   * byte) from an X.509 DER-encoded {@code SubjectPublicKeyInfo} structure.
   */
  public static byte[] extractSubjectPublicKeyBytes(byte[] spkiDer) {
    Element root = parseOne(spkiDer, 0);
    if (root.tag() != TAG_SEQUENCE) {
      throw new IllegalArgumentException("Expected SubjectPublicKeyInfo SEQUENCE");
    }
    List<Element> kids = root.children();
    if (kids.size() < 2 || kids.get(1).tag() != TAG_BIT_STRING) {
      throw new IllegalArgumentException("Missing subjectPublicKey BIT STRING");
    }
    byte[] bitString = kids.get(1).content();
    if (bitString.length < 2) {
      throw new IllegalArgumentException("Invalid BIT STRING length");
    }
    // First byte of BIT STRING content is number of unused bits (0)
    return Arrays.copyOfRange(bitString, 1, bitString.length);
  }
}

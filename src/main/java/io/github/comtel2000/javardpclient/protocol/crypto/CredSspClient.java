package io.github.comtel2000.javardpclient.protocol.crypto;

import io.github.comtel2000.javardpclient.api.RdpConnectionConfig;
import io.github.comtel2000.javardpclient.protocol.io.ByteWriter;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.List;

/** Pure Java CredSSP / NLA (MS-CSSP v2–v6) client over an established TLS connection. */
public final class CredSspClient {

  private static final int CLIENT_VERSION = 6;
  private static final byte[] C2S_BINDING_MAGIC =
      "CredSSP Client-To-Server Binding Hash\0".getBytes(StandardCharsets.US_ASCII);
  private static final byte[] S2C_BINDING_MAGIC =
      "CredSSP Server-To-Client Binding Hash\0".getBytes(StandardCharsets.US_ASCII);

  private CredSspClient() {}

  public static void authenticate(
      InputStream in, OutputStream out, RdpConnectionConfig config, byte[] serverPublicKeyBytes)
      throws IOException {
    String targetSpn = "TERMSRV/" + config.host();
    NtlmV2 ntlm =
        new NtlmV2(
            config.domain(), config.username(), config.password(), config.clientName(), targetSpn);

    // 1. Send TSRequest(version=6, negoTokens=[NTLM NEGOTIATE])
    byte[] negToken = ntlm.createNegotiateMessage();
    sendTsRequest(out, CLIENT_VERSION, negToken, null, null, null);

    // 2. Receive TSRequest with NTLM CHALLENGE
    TsRequest chalReq = readTsRequest(in);
    if (chalReq.errorCode() != null && chalReq.errorCode() != 0) {
      throw new IOException(
          String.format("CredSSP server error during NTLM negotiate: 0x%08X", chalReq.errorCode()));
    }
    if (chalReq.negoToken() == null) {
      throw new IOException("CredSSP server response missing negoToken");
    }
    int negotiatedVersion = (int) Math.min(CLIENT_VERSION, Math.max(2, chalReq.version()));

    // 3. Process challenge & compute pubKeyAuth
    byte[] authToken = ntlm.processChallengeAndCreateAuthenticate(chalReq.negoToken());
    byte[] clientNonce = null;
    byte[] pubKeyPlain;
    if (negotiatedVersion >= 5) {
      clientNonce = new byte[32];
      new SecureRandom().nextBytes(clientNonce);
      pubKeyPlain = sha256BindingHash(C2S_BINDING_MAGIC, clientNonce, serverPublicKeyBytes);
    } else {
      pubKeyPlain = serverPublicKeyBytes;
    }
    byte[] sealedPubKey = ntlm.seal(pubKeyPlain);
    sendTsRequest(out, negotiatedVersion, authToken, null, sealedPubKey, clientNonce);

    // 4. Receive TSRequest with server pubKeyAuth verification
    TsRequest pubKeyResp = readTsRequest(in);
    if (pubKeyResp.errorCode() != null && pubKeyResp.errorCode() != 0) {
      throw new IOException(
          String.format(
              "CredSSP server rejected credentials/binding: 0x%08X", pubKeyResp.errorCode()));
    }
    if (pubKeyResp.pubKeyAuth() == null) {
      throw new IOException("CredSSP server missing pubKeyAuth confirmation");
    }
    byte[] serverPlainPubKey = ntlm.unseal(pubKeyResp.pubKeyAuth());
    verifyServerPubKey(negotiatedVersion, clientNonce, serverPublicKeyBytes, serverPlainPubKey);

    // 5. Encrypt and send TSPasswordCreds wrapped in TSCredentials
    byte[] tsCredentials =
        encodeTsPasswordCredentials(config.domain(), config.username(), config.password());
    byte[] sealedAuthInfo = ntlm.seal(tsCredentials);
    sendTsRequest(out, negotiatedVersion, null, sealedAuthInfo, null, null);
  }

  private static void verifyServerPubKey(
      int version, byte[] clientNonce, byte[] serverPubKey, byte[] receivedPlain)
      throws IOException {
    if (version >= 5) {
      byte[] expected = sha256BindingHash(S2C_BINDING_MAGIC, clientNonce, serverPubKey);
      if (!MessageDigest.isEqual(expected, receivedPlain)) {
        throw new IOException("CredSSP v5/v6 server pubKeyAuth binding hash mismatch");
      }
    } else {
      if (receivedPlain.length != serverPubKey.length) {
        throw new IOException("CredSSP v2-v4 server pubKeyAuth length mismatch");
      }
      byte[] expected = serverPubKey.clone();
      expected[0] = (byte) ((expected[0] & 0xFF) + 1);
      if (!MessageDigest.isEqual(expected, receivedPlain)) {
        throw new IOException("CredSSP v2-v4 server pubKeyAuth mismatch");
      }
    }
  }

  private static byte[] sha256BindingHash(byte[] magic, byte[] clientNonce, byte[] serverPubKey) {
    try {
      MessageDigest sha = MessageDigest.getInstance("SHA-256");
      sha.update(magic);
      sha.update(clientNonce);
      sha.update(serverPubKey);
      return sha.digest();
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("SHA-256 unavailable", e);
    }
  }

  public static byte[] encodeTsPasswordCredentials(
      String domain, String username, char[] password) {
    byte[] domBytes = (domain != null ? domain : "").getBytes(StandardCharsets.UTF_16LE);
    byte[] usrBytes = (username != null ? username : "").getBytes(StandardCharsets.UTF_16LE);
    byte[] pwdBytes =
        new String(password != null ? password : new char[0]).getBytes(StandardCharsets.UTF_16LE);

    byte[] tsPasswordCreds =
        Asn1Der.encodeSequence(
            Asn1Der.encodeContextExplicit(0, Asn1Der.encodeOctetString(domBytes)),
            Asn1Der.encodeContextExplicit(1, Asn1Der.encodeOctetString(usrBytes)),
            Asn1Der.encodeContextExplicit(2, Asn1Der.encodeOctetString(pwdBytes)));
    return Asn1Der.encodeSequence(
        Asn1Der.encodeContextExplicit(0, Asn1Der.encodeInteger(1)),
        Asn1Der.encodeContextExplicit(1, Asn1Der.encodeOctetString(tsPasswordCreds)));
  }

  public static byte[] encodeTsRequest(
      int version, byte[] negoToken, byte[] authInfo, byte[] pubKeyAuth, byte[] clientNonce) {
    byte[] vField = Asn1Der.encodeContextExplicit(0, Asn1Der.encodeInteger(version));
    byte[] negoField = null;
    if (negoToken != null) {
      byte[] negoDataItem =
          Asn1Der.encodeSequence(
              Asn1Der.encodeContextExplicit(0, Asn1Der.encodeOctetString(negoToken)));
      byte[] negoData = Asn1Der.encodeSequence(negoDataItem);
      negoField = Asn1Der.encodeContextExplicit(1, negoData);
    }
    byte[] authField =
        authInfo != null
            ? Asn1Der.encodeContextExplicit(2, Asn1Der.encodeOctetString(authInfo))
            : null;
    byte[] pubKeyField =
        pubKeyAuth != null
            ? Asn1Der.encodeContextExplicit(3, Asn1Der.encodeOctetString(pubKeyAuth))
            : null;
    byte[] nonceField =
        clientNonce != null
            ? Asn1Der.encodeContextExplicit(5, Asn1Der.encodeOctetString(clientNonce))
            : null;
    return Asn1Der.encodeSequence(vField, negoField, authField, pubKeyField, nonceField);
  }

  private static void sendTsRequest(
      OutputStream out,
      int version,
      byte[] negoToken,
      byte[] authInfo,
      byte[] pubKeyAuth,
      byte[] clientNonce)
      throws IOException {
    byte[] der = encodeTsRequest(version, negoToken, authInfo, pubKeyAuth, clientNonce);
    out.write(der);
    out.flush();
  }

  public record TsRequest(
      long version, byte[] negoToken, byte[] authInfo, byte[] pubKeyAuth, Long errorCode) {}

  public static TsRequest decodeTsRequest(byte[] der) {
    Asn1Der.Element seq = Asn1Der.parseOne(der, 0);
    if (seq.tag() != Asn1Der.TAG_SEQUENCE) {
      throw new IllegalArgumentException("Expected TSRequest SEQUENCE");
    }
    long version = 2;
    byte[] negoToken = null;
    byte[] authInfo = null;
    byte[] pubKeyAuth = null;
    Long errorCode = null;

    for (Asn1Der.Element field : seq.children()) {
      int ctx = field.contextTagNumber();
      Asn1Der.Element inner = field.firstChild();
      switch (ctx) {
        case 0 -> version = inner.asInt();
        case 1 -> {
          List<Asn1Der.Element> items = inner.children();
          if (!items.isEmpty()) {
            for (Asn1Der.Element itemField : items.get(0).children()) {
              if (itemField.contextTagNumber() == 0) {
                negoToken = itemField.firstChild().content();
              }
            }
          }
        }
        case 2 -> authInfo = inner.content();
        case 3 -> pubKeyAuth = inner.content();
        case 4 -> errorCode = inner.asInt();
        default -> {
          // ignore unknown optional fields
        }
      }
    }
    return new TsRequest(version, negoToken, authInfo, pubKeyAuth, errorCode);
  }

  private static TsRequest readTsRequest(InputStream in) throws IOException {
    int tag = in.read();
    if (tag < 0) {
      throw new EOFException("EOF while reading CredSSP TSRequest");
    }
    if (tag != Asn1Der.TAG_SEQUENCE) {
      throw new IOException(
          "Expected ASN.1 SEQUENCE (0x30) for TSRequest, got 0x" + Integer.toHexString(tag));
    }
    int lenByte = in.read();
    if (lenByte < 0) {
      throw new EOFException("EOF reading TSRequest length");
    }
    ByteWriter raw = new ByteWriter(128);
    raw.writeU8(tag);
    raw.writeU8(lenByte);

    int contentLen;
    if ((lenByte & 0x80) == 0) {
      contentLen = lenByte;
    } else {
      int numOctets = lenByte & 0x7F;
      if (numOctets == 0 || numOctets > 4) {
        throw new IOException("Invalid ASN.1 length header: 0x" + Integer.toHexString(lenByte));
      }
      contentLen = 0;
      for (int i = 0; i < numOctets; i++) {
        int b = in.read();
        if (b < 0) {
          throw new EOFException("EOF reading TSRequest length octets");
        }
        raw.writeU8(b);
        contentLen = (contentLen << 8) | b;
      }
    }
    if (contentLen < 0 || contentLen > 1_048_576) {
      throw new IOException("Unreasonable TSRequest size: " + contentLen);
    }
    byte[] content = in.readNBytes(contentLen);
    if (content.length != contentLen) {
      throw new EOFException("Truncated TSRequest body");
    }
    raw.writeBytes(content);
    return decodeTsRequest(raw.toByteArray());
  }
}

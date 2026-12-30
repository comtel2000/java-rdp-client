package io.github.comtel2000.javardpclient.protocol.crypto;

import io.github.comtel2000.javardpclient.protocol.io.ByteReader;
import io.github.comtel2000.javardpclient.protocol.io.ByteWriter;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Pure Java NTLMv2 client with Extended Session Security (ESS), MIC, and RC4 sealing/unsealing for
 * CredSSP (MS-NLMP / MS-CSSP).
 */
public final class NtlmV2 {

  private static final byte[] SIGNATURE = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};

  private static final int NTLMSSP_NEGOTIATE_UNICODE = 0x00000001;
  private static final int NTLMSSP_REQUEST_TARGET = 0x00000004;
  private static final int NTLMSSP_NEGOTIATE_SIGN = 0x00000010;
  private static final int NTLMSSP_NEGOTIATE_SEAL = 0x00000020;
  private static final int NTLMSSP_NEGOTIATE_ALWAYS_SIGN = 0x00008000;
  private static final int NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY = 0x00080000;
  private static final int NTLMSSP_NEGOTIATE_TARGET_INFO = 0x00800000;
  private static final int NTLMSSP_NEGOTIATE_VERSION = 0x02000000;
  private static final int NTLMSSP_NEGOTIATE_128 = 0x20000000;
  private static final int NTLMSSP_NEGOTIATE_KEY_EXCH = 0x40000000;
  private static final int NTLMSSP_NEGOTIATE_56 = 0x80000000;

  private static final int BASE_FLAGS =
      NTLMSSP_NEGOTIATE_UNICODE
          | NTLMSSP_REQUEST_TARGET
          | NTLMSSP_NEGOTIATE_SIGN
          | NTLMSSP_NEGOTIATE_SEAL
          | NTLMSSP_NEGOTIATE_ALWAYS_SIGN
          | NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
          | NTLMSSP_NEGOTIATE_VERSION
          | NTLMSSP_NEGOTIATE_128
          | NTLMSSP_NEGOTIATE_KEY_EXCH
          | NTLMSSP_NEGOTIATE_56;

  private static final byte[] CLIENT_SIGN_MAGIC =
      "session key to client-to-server signing key magic constant\0"
          .getBytes(StandardCharsets.US_ASCII);
  private static final byte[] SERVER_SIGN_MAGIC =
      "session key to server-to-client signing key magic constant\0"
          .getBytes(StandardCharsets.US_ASCII);
  private static final byte[] CLIENT_SEAL_MAGIC =
      "session key to client-to-server sealing key magic constant\0"
          .getBytes(StandardCharsets.US_ASCII);
  private static final byte[] SERVER_SEAL_MAGIC =
      "session key to server-to-client sealing key magic constant\0"
          .getBytes(StandardCharsets.US_ASCII);

  private static final int AV_EOL = 0x0000;
  private static final int AV_FLAGS = 0x0006;
  private static final int AV_TIMESTAMP = 0x0007;
  private static final int AV_TARGET_NAME = 0x0009;

  private final String domain;
  private final String username;
  private final char[] password;
  private final String workstation;
  private final String targetSpn;
  private final SecureRandom random = new SecureRandom();

  private byte[] negotiateMsg;
  private byte[] challengeMsg;
  private int negotiatedFlags;
  private byte[] exportedSessionKey;
  private byte[] clientSigningKey;
  private byte[] serverSigningKey;
  private Cipher clientSealRc4;
  private Cipher serverSealRc4;
  private int clientSeqNum;
  private int serverSeqNum;

  public NtlmV2(
      String domain, String username, char[] password, String workstation, String targetSpn) {
    this.domain = domain != null ? domain : "";
    this.username = username != null ? username : "";
    this.password = password != null ? password.clone() : new char[0];
    this.workstation = workstation != null ? workstation : "JAVARDP";
    this.targetSpn = targetSpn;
  }

  public byte[] createNegotiateMessage() {
    ByteWriter w = new ByteWriter(40);
    w.writeBytes(SIGNATURE);
    w.writeU32LE(1); // NEGOTIATE_MESSAGE
    w.writeU32LE(BASE_FLAGS);
    // DomainNameFields (8 bytes zeros)
    w.writeU16LE(0);
    w.writeU16LE(0);
    w.writeU32LE(0);
    // WorkstationFields (8 bytes zeros)
    w.writeU16LE(0);
    w.writeU16LE(0);
    w.writeU32LE(0);
    // Version (8 bytes): Windows 10.0.19041, NTLMSSP_REVISION_W2K3 = 15
    w.writeU8(10);
    w.writeU8(0);
    w.writeU16LE(19041);
    w.writeU8(0);
    w.writeU8(0);
    w.writeU8(0);
    w.writeU8(15);

    this.negotiateMsg = w.toByteArray();
    return this.negotiateMsg.clone();
  }

  public byte[] processChallengeAndCreateAuthenticate(byte[] challengeBytes) {
    this.challengeMsg = challengeBytes.clone();
    ByteReader r = new ByteReader(challengeBytes);
    byte[] sig = r.readBytes(8);
    if (!Arrays.equals(sig, SIGNATURE)) {
      throw new IllegalArgumentException("Invalid NTLM CHALLENGE signature");
    }
    int msgType = r.readS32LE();
    if (msgType != 2) {
      throw new IllegalArgumentException("Expected NTLM CHALLENGE (2), got " + msgType);
    }

    // TargetNameFields (offset 12..19)
    r.skip(8);
    this.negotiatedFlags = r.readS32LE();
    byte[] serverChallenge = r.readBytes(8);
    // Reserved (8 bytes)
    r.skip(8);
    int targetInfoLen = r.readU16LE();
    r.readU16LE(); // maxLen
    int targetInfoOff = r.readS32LE();

    byte[] serverTargetInfo = new byte[0];
    if (targetInfoLen > 0 && targetInfoOff + targetInfoLen <= challengeBytes.length) {
      serverTargetInfo =
          Arrays.copyOfRange(challengeBytes, targetInfoOff, targetInfoOff + targetInfoLen);
    }

    byte[] serverTimestamp = extractTimestamp(serverTargetInfo);
    boolean hasServerTimestamp = serverTimestamp != null;
    byte[] timestamp = hasServerTimestamp ? serverTimestamp : currentFileTimeLe();
    byte[] updatedTargetInfo = buildUpdatedTargetInfo(serverTargetInfo, targetSpn);

    byte[] clientChallenge = new byte[8];
    random.nextBytes(clientChallenge);

    byte[] ntHash = Md4.digest(toUtf16Le(password));
    byte[] userDomBytes = (username.toUpperCase() + domain).getBytes(StandardCharsets.UTF_16LE);
    byte[] responseKeyNt = hmacMd5(ntHash, userDomBytes);

    // Build NTLMv2 temp blob
    ByteWriter tempW = new ByteWriter(32 + updatedTargetInfo.length);
    tempW.writeU8(1); // RespType
    tempW.writeU8(1); // HiRespType
    tempW.writeU16LE(0); // Reserved1
    tempW.writeU32LE(0); // Reserved2
    tempW.writeBytes(timestamp); // 8 bytes
    tempW.writeBytes(clientChallenge); // 8 bytes
    tempW.writeU32LE(0); // Reserved3
    tempW.writeBytes(updatedTargetInfo);
    tempW.writeU32LE(0); // Reserved4
    byte[] temp = tempW.toByteArray();

    byte[] ntProofInput = concat(serverChallenge, temp);
    byte[] ntProofStr = hmacMd5(responseKeyNt, ntProofInput);
    byte[] ntChallengeResponse = concat(ntProofStr, temp);

    byte[] lmChallengeResponse;
    if (hasServerTimestamp) {
      lmChallengeResponse = new byte[24];
    } else {
      byte[] lmHash = hmacMd5(responseKeyNt, concat(serverChallenge, clientChallenge));
      lmChallengeResponse = concat(lmHash, clientChallenge);
    }

    byte[] sessionBaseKey = hmacMd5(responseKeyNt, ntProofStr);
    this.exportedSessionKey = new byte[16];
    random.nextBytes(this.exportedSessionKey);

    byte[] encryptedRandomSessionKey;
    if ((negotiatedFlags & NTLMSSP_NEGOTIATE_KEY_EXCH) != 0) {
      encryptedRandomSessionKey = rc4OneShot(sessionBaseKey, exportedSessionKey);
    } else {
      this.exportedSessionKey = sessionBaseKey;
      encryptedRandomSessionKey = new byte[0];
    }

    initSealAndSignKeys();

    byte[] domainBytes = domain.getBytes(StandardCharsets.UTF_16LE);
    byte[] userBytes = username.getBytes(StandardCharsets.UTF_16LE);
    byte[] workstationBytes = workstation.getBytes(StandardCharsets.UTF_16LE);

    int authFlags =
        (negotiatedFlags
                & (NTLMSSP_NEGOTIATE_UNICODE
                    | NTLMSSP_NEGOTIATE_SIGN
                    | NTLMSSP_NEGOTIATE_SEAL
                    | NTLMSSP_NEGOTIATE_ALWAYS_SIGN
                    | NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
                    | NTLMSSP_NEGOTIATE_TARGET_INFO
                    | NTLMSSP_NEGOTIATE_VERSION
                    | NTLMSSP_NEGOTIATE_128
                    | NTLMSSP_NEGOTIATE_KEY_EXCH
                    | NTLMSSP_NEGOTIATE_56))
            | NTLMSSP_NEGOTIATE_UNICODE
            | NTLMSSP_NEGOTIATE_VERSION;

    int headerSize = 88; // 64 fixed + 8 version + 16 MIC
    int offset = headerSize;
    int lmOff = offset;
    offset += lmChallengeResponse.length;
    int ntOff = offset;
    offset += ntChallengeResponse.length;
    int domOff = offset;
    offset += domainBytes.length;
    int usrOff = offset;
    offset += userBytes.length;
    int wksOff = offset;
    offset += workstationBytes.length;
    int keyOff = offset;
    offset += encryptedRandomSessionKey.length;

    ByteWriter w = new ByteWriter(offset);
    w.writeBytes(SIGNATURE);
    w.writeU32LE(3); // AUTHENTICATE_MESSAGE
    writeSecBuf(w, lmChallengeResponse.length, lmOff);
    writeSecBuf(w, ntChallengeResponse.length, ntOff);
    writeSecBuf(w, domainBytes.length, domOff);
    writeSecBuf(w, userBytes.length, usrOff);
    writeSecBuf(w, workstationBytes.length, wksOff);
    writeSecBuf(w, encryptedRandomSessionKey.length, keyOff);
    w.writeU32LE(authFlags);
    // Version (8 bytes)
    w.writeU8(10);
    w.writeU8(0);
    w.writeU16LE(19041);
    w.writeU8(0);
    w.writeU8(0);
    w.writeU8(0);
    w.writeU8(15);
    // MIC placeholder (16 bytes zeroed) at offset 72
    w.writeZeros(16);

    w.writeBytes(lmChallengeResponse);
    w.writeBytes(ntChallengeResponse);
    w.writeBytes(domainBytes);
    w.writeBytes(userBytes);
    w.writeBytes(workstationBytes);
    w.writeBytes(encryptedRandomSessionKey);

    byte[] authMsg = w.toByteArray();
    // Compute MIC = HMAC_MD5(ExportedSessionKey, NegMsg || ChalMsg || AuthMsgWithZeroMic)
    byte[] micInput = new byte[negotiateMsg.length + challengeMsg.length + authMsg.length];
    System.arraycopy(negotiateMsg, 0, micInput, 0, negotiateMsg.length);
    System.arraycopy(challengeMsg, 0, micInput, negotiateMsg.length, challengeMsg.length);
    System.arraycopy(
        authMsg, 0, micInput, negotiateMsg.length + challengeMsg.length, authMsg.length);
    byte[] mic = hmacMd5(exportedSessionKey, micInput);
    System.arraycopy(mic, 0, authMsg, 72, 16);

    return authMsg;
  }

  /**
   * Seals plaintext with NTLMSSP Extended Session Security (returns 16-byte signature +
   * ciphertext).
   */
  public byte[] seal(byte[] plaintext) {
    byte[] ciphertext = clientSealRc4.update(plaintext);
    byte[] seqAndPlain = new byte[4 + plaintext.length];
    writeLeInt(seqAndPlain, 0, clientSeqNum);
    System.arraycopy(plaintext, 0, seqAndPlain, 4, plaintext.length);
    byte[] hmac = hmacMd5(clientSigningKey, seqAndPlain);
    byte[] digest8 = Arrays.copyOf(hmac, 8);
    byte[] checksum =
        (negotiatedFlags & NTLMSSP_NEGOTIATE_KEY_EXCH) != 0
            ? clientSealRc4.update(digest8)
            : digest8;

    ByteWriter out = new ByteWriter(16 + ciphertext.length);
    out.writeU32LE(1); // Version
    out.writeBytes(checksum);
    out.writeU32LE(clientSeqNum);
    out.writeBytes(ciphertext);
    clientSeqNum++;
    return out.toByteArray();
  }

  /** Unseals and verifies a server-sealed NTLMSSP message (16-byte signature + ciphertext). */
  public byte[] unseal(byte[] sealedWithSignature) {
    if (sealedWithSignature.length < 16) {
      throw new IllegalArgumentException(
          "Sealed NTLM message too short: " + sealedWithSignature.length);
    }
    ByteReader r = new ByteReader(sealedWithSignature);
    int version = r.readS32LE();
    if (version != 1) {
      throw new IllegalArgumentException("Unexpected NTLM signature version: " + version);
    }
    byte[] receivedChecksum = r.readBytes(8);
    int seq = r.readS32LE();
    if (seq != serverSeqNum) {
      throw new IllegalStateException(
          "Unexpected NTLM server sequence number: " + seq + " != " + serverSeqNum);
    }
    byte[] ciphertext = r.readRemaining();
    byte[] plaintext = serverSealRc4.update(ciphertext);

    byte[] seqAndPlain = new byte[4 + plaintext.length];
    writeLeInt(seqAndPlain, 0, serverSeqNum);
    System.arraycopy(plaintext, 0, seqAndPlain, 4, plaintext.length);
    byte[] hmac = hmacMd5(serverSigningKey, seqAndPlain);
    byte[] digest8 = Arrays.copyOf(hmac, 8);
    byte[] expectedChecksum =
        (negotiatedFlags & NTLMSSP_NEGOTIATE_KEY_EXCH) != 0
            ? serverSealRc4.update(digest8)
            : digest8;

    if (!MessageDigest.isEqual(receivedChecksum, expectedChecksum)) {
      throw new SecurityException("NTLMSSP server signature verification failed");
    }
    serverSeqNum++;
    return plaintext;
  }

  private void initSealAndSignKeys() {
    try {
      this.clientSigningKey = md5(concat(exportedSessionKey, CLIENT_SIGN_MAGIC));
      this.serverSigningKey = md5(concat(exportedSessionKey, SERVER_SIGN_MAGIC));
      byte[] clientSealingKey = md5(concat(exportedSessionKey, CLIENT_SEAL_MAGIC));
      byte[] serverSealingKey = md5(concat(exportedSessionKey, SERVER_SEAL_MAGIC));

      this.clientSealRc4 = Cipher.getInstance("ARCFOUR");
      this.clientSealRc4.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(clientSealingKey, "ARCFOUR"));

      this.serverSealRc4 = Cipher.getInstance("ARCFOUR");
      this.serverSealRc4.init(Cipher.DECRYPT_MODE, new SecretKeySpec(serverSealingKey, "ARCFOUR"));

      this.clientSeqNum = 0;
      this.serverSeqNum = 0;
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("Failed to initialize NTLM RC4 ciphers", e);
    }
  }

  private static byte[] extractTimestamp(byte[] targetInfo) {
    if (targetInfo == null || targetInfo.length < 4) {
      return null;
    }
    ByteReader r = new ByteReader(targetInfo);
    while (r.remaining() >= 4) {
      int avId = r.readU16LE();
      int avLen = r.readU16LE();
      if (avId == AV_EOL) {
        break;
      }
      if (r.remaining() < avLen) {
        break;
      }
      byte[] val = r.readBytes(avLen);
      if (avId == AV_TIMESTAMP && avLen == 8) {
        return val;
      }
    }
    return null;
  }

  private static byte[] buildUpdatedTargetInfo(byte[] serverTargetInfo, String targetSpn) {
    ByteWriter w = new ByteWriter(serverTargetInfo.length + 64);
    boolean sawFlags = false;
    boolean sawTargetName = false;
    if (serverTargetInfo != null && serverTargetInfo.length >= 4) {
      ByteReader r = new ByteReader(serverTargetInfo);
      while (r.remaining() >= 4) {
        int avId = r.readU16LE();
        int avLen = r.readU16LE();
        if (avId == AV_EOL) {
          break;
        }
        if (r.remaining() < avLen) {
          break;
        }
        byte[] val = r.readBytes(avLen);
        if (avId == AV_FLAGS && avLen == 4) {
          sawFlags = true;
          int existing =
              (val[0] & 0xFF)
                  | ((val[1] & 0xFF) << 8)
                  | ((val[2] & 0xFF) << 16)
                  | ((val[3] & 0xFF) << 24);
          w.writeU16LE(AV_FLAGS);
          w.writeU16LE(4);
          w.writeU32LE(existing | 0x00000002); // MIC present
        } else {
          if (avId == AV_TARGET_NAME) {
            sawTargetName = true;
          }
          w.writeU16LE(avId);
          w.writeU16LE(avLen);
          w.writeBytes(val);
        }
      }
    }
    if (!sawFlags) {
      w.writeU16LE(AV_FLAGS);
      w.writeU16LE(4);
      w.writeU32LE(0x00000002);
    }
    if (!sawTargetName && targetSpn != null && !targetSpn.isEmpty()) {
      byte[] spnBytes = targetSpn.getBytes(StandardCharsets.UTF_16LE);
      w.writeU16LE(AV_TARGET_NAME);
      w.writeU16LE(spnBytes.length);
      w.writeBytes(spnBytes);
    }
    w.writeU16LE(AV_EOL);
    w.writeU16LE(0);
    return w.toByteArray();
  }

  private static void writeSecBuf(ByteWriter w, int len, int offset) {
    w.writeU16LE(len);
    w.writeU16LE(len);
    w.writeU32LE(offset);
  }

  private static byte[] currentFileTimeLe() {
    long fileTime = (System.currentTimeMillis() + 11644473600000L) * 10000L;
    byte[] b = new byte[8];
    for (int i = 0; i < 8; i++) {
      b[i] = (byte) (fileTime >>> (i * 8));
    }
    return b;
  }

  private static byte[] toUtf16Le(char[] chars) {
    return new String(chars).getBytes(StandardCharsets.UTF_16LE);
  }

  private static byte[] hmacMd5(byte[] key, byte[] data) {
    try {
      Mac mac = Mac.getInstance("HmacMD5");
      mac.init(new SecretKeySpec(key, "HmacMD5"));
      return mac.doFinal(data);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("HmacMD5 unavailable", e);
    }
  }

  private static byte[] md5(byte[] data) {
    try {
      return MessageDigest.getInstance("MD5").digest(data);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("MD5 unavailable", e);
    }
  }

  private static byte[] rc4OneShot(byte[] key, byte[] data) {
    try {
      Cipher c = Cipher.getInstance("ARCFOUR");
      c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "ARCFOUR"));
      return c.doFinal(data);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("ARCFOUR unavailable", e);
    }
  }

  private static byte[] concat(byte[] a, byte[] b) {
    byte[] out = new byte[a.length + b.length];
    System.arraycopy(a, 0, out, 0, a.length);
    System.arraycopy(b, 0, out, a.length, b.length);
    return out;
  }

  private static void writeLeInt(byte[] dst, int off, int v) {
    dst[off] = (byte) v;
    dst[off + 1] = (byte) (v >>> 8);
    dst[off + 2] = (byte) (v >>> 16);
    dst[off + 3] = (byte) (v >>> 24);
  }
}

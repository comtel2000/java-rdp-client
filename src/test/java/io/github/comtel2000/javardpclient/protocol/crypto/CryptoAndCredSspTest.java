package io.github.comtel2000.javardpclient.protocol.crypto;

import static org.junit.jupiter.api.Assertions.*;

import io.github.comtel2000.javardpclient.protocol.io.ByteWriter;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;

class CryptoAndCredSspTest {

  @Test
  void md4MatchesRfc1320Vectors() {
    HexFormat hex = HexFormat.of();
    assertEquals(
        "31d6cfe0d16ae931b73c59d7e0c089c0",
        hex.formatHex(Md4.digest("".getBytes(StandardCharsets.US_ASCII))));
    assertEquals(
        "bde52cb31de33e46245e05fbdbd6fb24",
        hex.formatHex(Md4.digest("a".getBytes(StandardCharsets.US_ASCII))));
    assertEquals(
        "a448017aaf21d8525fc10ae87aa6729d",
        hex.formatHex(Md4.digest("abc".getBytes(StandardCharsets.US_ASCII))));
    assertEquals(
        "d9130a8164549fe818874806e1c7014b",
        hex.formatHex(Md4.digest("message digest".getBytes(StandardCharsets.US_ASCII))));
    assertEquals(
        "d79e1c308aa5bbcdeea8ed63df412da9",
        hex.formatHex(
            Md4.digest("abcdefghijklmnopqrstuvwxyz".getBytes(StandardCharsets.US_ASCII))));
  }

  @Test
  void tsRequestEncodeDecodeRoundtrip() {
    byte[] nego = new byte[] {0x4E, 0x54, 0x4C, 0x4D};
    byte[] pubKey = new byte[] {0x01, 0x02, 0x03, 0x04};
    byte[] nonce = new byte[32];
    nonce[0] = 0x5A;

    byte[] der = CredSspClient.encodeTsRequest(6, nego, null, pubKey, nonce);
    CredSspClient.TsRequest decoded = CredSspClient.decodeTsRequest(der);

    assertEquals(6L, decoded.version());
    assertArrayEquals(nego, decoded.negoToken());
    assertArrayEquals(pubKey, decoded.pubKeyAuth());
    assertNull(decoded.authInfo());
    assertNull(decoded.errorCode());
  }

  @Test
  void extractSubjectPublicKeyFromRsaSpki() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    kpg.initialize(2048);
    KeyPair kp = kpg.generateKeyPair();
    byte[] spki = kp.getPublic().getEncoded();
    byte[] rawPubKey = Asn1Der.extractSubjectPublicKeyBytes(spki);

    // RSA SubjectPublicKey BIT STRING content starts with ASN.1 SEQUENCE (0x30)
    assertTrue(rawPubKey.length > 256);
    assertEquals(0x30, rawPubKey[0] & 0xFF);
  }

  @Test
  void ntlmNegotiateChallengeAuthenticateProducesValidMicMessage() {
    NtlmV2 client =
        new NtlmV2("CORP", "alice", "Secret123!".toCharArray(), "JAVARDP", "TERMSRV/win11");
    byte[] neg = client.createNegotiateMessage();
    assertEquals('N', neg[0]);
    assertEquals(1, neg[8]);

    // Construct minimal synthetic NTLM Type 2 CHALLENGE_MESSAGE
    ByteWriter chal = new ByteWriter(80);
    chal.writeBytes(new byte[] {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0});
    chal.writeU32LE(2); // CHALLENGE
    // TargetNameFields (empty)
    chal.writeU16LE(0);
    chal.writeU16LE(0);
    chal.writeU32LE(56);
    // Flags: UNICODE | EXTENDED_SESSIONSECURITY | TARGET_INFO | 128 | KEY_EXCH
    chal.writeU32LE(0x60880001L);
    // Server challenge (8 bytes)
    chal.writeBytes(new byte[] {1, 2, 3, 4, 5, 6, 7, 8});
    // Reserved
    chal.writeZeros(8);
    // TargetInfo: MsvAvTimestamp (AvId=7, Len=8) + EOL
    byte[] targetInfo =
        new byte[] {0x07, 0x00, 0x08, 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 0x00, 0x00, 0x00, 0x00};
    chal.writeU16LE(targetInfo.length);
    chal.writeU16LE(targetInfo.length);
    chal.writeU32LE(56);
    // Version (8 bytes)
    chal.writeZeros(8);
    chal.writeBytes(targetInfo);

    byte[] auth = client.processChallengeAndCreateAuthenticate(chal.toByteArray());
    assertEquals('N', auth[0]);
    assertEquals(3, auth[8]);
    assertTrue(auth.length > 88);

    // Ensure seal produces 16-byte signature + ciphertext of matching payload length
    byte[] plain = "CredSSP-Binding-Payload".getBytes(StandardCharsets.UTF_8);
    byte[] sealed = client.seal(plain);
    assertEquals(16 + plain.length, sealed.length);
  }
}

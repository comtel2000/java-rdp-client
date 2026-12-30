package io.github.comtel2000.javardpclient.protocol.rdp;

import static org.junit.jupiter.api.Assertions.*;

import io.github.comtel2000.javardpclient.api.RdpConnectionConfig;
import io.github.comtel2000.javardpclient.api.TrustVerifier;
import io.github.comtel2000.javardpclient.protocol.io.ByteReader;
import io.github.comtel2000.javardpclient.protocol.io.ByteWriter;
import io.github.comtel2000.javardpclient.protocol.mcs.GccConference;
import io.github.comtel2000.javardpclient.protocol.mcs.McsCodec;
import io.github.comtel2000.javardpclient.protocol.x224.X224Codec;
import java.io.IOException;
import java.util.List;
import org.junit.jupiter.api.Test;

class ProtocolCodecTest {

  @Test
  void connectionConfigUsesSystemTlsVerificationByDefault() {
    RdpConnectionConfig cfg = RdpConnectionConfig.builder("winhost").desktopSize(1280, 800).build();
    assertNotNull(cfg.trustVerifier());
    assertTrue(cfg.trustVerifier().isSystemVerifier());
    assertTrue(cfg.trustVerifier().enforceHostname());

    RdpConnectionConfig trusted =
        RdpConnectionConfig.builder("winhost").trustVerifier((host, port, chain) -> true).build();
    assertFalse(trusted.trustVerifier().isSystemVerifier());
    assertTrue(trusted.trustVerifier().enforceHostname());

    RdpConnectionConfig trustAll =
        RdpConnectionConfig.builder("winhost").trustVerifier(TrustVerifier.trustAll()).build();
    assertFalse(trustAll.trustVerifier().isSystemVerifier());
    assertFalse(trustAll.trustVerifier().enforceHostname());
    assertThrows(
        IllegalArgumentException.class,
        () -> RdpConnectionConfig.builder("winhost").desktopSize(8192, 8192));
  }

  @Test
  void x224ConnectionConfirmAndDataWrapUnwrap() throws IOException {
    byte[] cr =
        X224Codec.buildConnectionRequest(
            "alice", X224Codec.PROTOCOL_HYBRID | X224Codec.PROTOCOL_SSL);
    assertEquals(X224Codec.TPDU_CR, cr[1] & 0xF0);

    // Synthetic X.224 Connection Confirm selecting PROTOCOL_HYBRID (0x02)
    ByteWriter cc = new ByteWriter(19);
    cc.writeU8(14);
    cc.writeU8(X224Codec.TPDU_CC);
    cc.writeU16BE(0);
    cc.writeU16BE(0);
    cc.writeU8(0);
    cc.writeU8(0x02); // TYPE_RDP_NEG_RSP
    cc.writeU8(0x0F);
    cc.writeU16LE(8);
    cc.writeU32LE(X224Codec.PROTOCOL_HYBRID);

    X224Codec.NegotiationResult res = X224Codec.parseConnectionConfirm(cc.toByteArray());
    assertEquals(X224Codec.PROTOCOL_HYBRID, res.selectedProtocol());

    byte[] inner = new byte[] {10, 20, 30, 40};
    byte[] wrapped = X224Codec.wrapData(inner);
    assertArrayEquals(inner, X224Codec.unwrapData(wrapped));
  }

  @Test
  void mcsConnectInitialAndDomainPdus() throws IOException {
    RdpConnectionConfig cfg =
        RdpConnectionConfig.builder("winhost").username("admin").desktopSize(1920, 1080).build();
    byte[] gcc =
        GccConference.buildConferenceCreateRequest(cfg, X224Codec.PROTOCOL_HYBRID, List.of());
    byte[] ci = McsCodec.buildConnectInitial(gcc);
    assertEquals(0x7F, ci[0] & 0xFF);
    assertEquals(0x65, ci[1] & 0xFF);

    // SendDataRequest -> verify header structure
    byte[] payload = new byte[] {0x01, 0x02, 0x03};
    byte[] sdr = McsCodec.buildSendDataRequest(1004, 1003, payload);
    assertEquals(McsCodec.MCS_SEND_DATA_REQUEST << 2, sdr[0] & 0xFC);

    // AttachUserConfirm with userId = 1007 (initiator = 6)
    byte[] auc =
        new byte[] {(byte) ((McsCodec.MCS_ATTACH_USER_CONFIRM << 2) | 0x02), 0x00, 0x00, 0x06};
    assertEquals(1007, McsCodec.parseAttachUserConfirm(auc));
  }

  @Test
  void rdpCapabilitiesAndInputEncoders() {
    RdpConnectionConfig cfg =
        RdpConnectionConfig.builder("10.0.0.5")
            .username("user")
            .password("pass")
            .desktopSize(1280, 800)
            .build();

    RdpCapabilities.EncodedCapabilities caps = RdpCapabilities.buildConfirmCapabilities(cfg);
    assertTrue(caps.count() >= 17);
    assertTrue(caps.data().length > 200);

    // Verify Confirm Active contains CAPSTYPE_MULTIFRAGMENTUPDATE (26) and CLY_CAPSET (0xCFC0)
    byte[] capBytes = caps.data();
    boolean foundCfc0 = false;
    for (int i = 0; i < capBytes.length - 1; i++) {
      if ((capBytes[i] & 0xFF) == 0xC0 && (capBytes[i + 1] & 0xFF) == 0xCF) {
        foundCfc0 = true;
        break;
      }
    }
    assertTrue(foundCfc0, "RemoteFX capsetType CLY_CAPSET (0xCFC0) must be present");

    RdpPdus.DemandActiveInfo largeServerCaps =
        new RdpPdus.DemandActiveInfo(1L, 1003, 1280, 800, 0x0200_0000L, true, true, true);
    RdpCapabilities.EncodedCapabilities boundedCaps =
        RdpCapabilities.buildConfirmCapabilities(cfg, largeServerCaps);
    ByteReader capReader = new ByteReader(boundedCaps.data());
    long advertisedMaxFrag = -1;
    for (int i = 0; i < boundedCaps.count() && capReader.remaining() >= 4; i++) {
      int capType = capReader.readU16LE();
      int capLen = capReader.readU16LE();
      ByteReader body = capReader.slice(capLen - 4);
      if (capType == RdpCapabilities.CAPSTYPE_MULTIFRAGMENTUPDATE && body.remaining() >= 4) {
        advertisedMaxFrag = body.readU32LE();
      }
    }
    assertEquals(RdpCapabilities.MAX_FRAGMENT_SIZE, advertisedMaxFrag);

    byte[] cad = RdpInputEncoder.encodeCtrlAltDelete();
    assertEquals(6 << 2, cad[0] & 0xFF);
    assertEquals(14, cad[1] & 0xFF);

    byte[] mouse = RdpInputEncoder.encodeMouse(RdpInputEncoder.PTRFLAGS_MOVE, 640, 400);
    ByteReader mr = new ByteReader(mouse);
    assertEquals(1 << 2, mr.readU8());
    assertEquals(9, mr.readU8());
    assertEquals(RdpInputEncoder.FASTPATH_INPUT_EVENT_MOUSE << 5, mr.readU8());
    assertEquals(RdpInputEncoder.PTRFLAGS_MOVE, mr.readU16LE());
    assertEquals(640, mr.readU16LE());
    assertEquals(400, mr.readU16LE());

    byte[] tabRelease = RdpInputEncoder.encodeScancode(0x0F, false, true);
    assertEquals(4, tabRelease.length);
    assertEquals(
        (RdpInputEncoder.FASTPATH_INPUT_EVENT_SCANCODE << 5) | RdpInputEncoder.KBD_RELEASE,
        tabRelease[2] & 0xFF);
    assertEquals(0x0F, tabRelease[3] & 0xFF);

    byte[] uniPress = RdpInputEncoder.encodeUnicode('€', false);
    assertEquals(5, uniPress.length);
    assertEquals(RdpInputEncoder.FASTPATH_INPUT_EVENT_UNICODE << 5, uniPress[2] & 0xFF);
  }
}

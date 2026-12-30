package io.github.comtel2000.javardpclient.protocol.ra;

import static org.junit.jupiter.api.Assertions.*;

import io.github.comtel2000.javardpclient.api.RdpConnectionConfig;
import io.github.comtel2000.javardpclient.mirror.RdpMirrorHost;
import io.github.comtel2000.javardpclient.protocol.io.ByteReader;
import io.github.comtel2000.javardpclient.protocol.io.ByteWriter;
import io.github.comtel2000.javardpclient.protocol.rdp.RdpPdus;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.Test;

class MirrorAndRaTest {

  @Test
  void parsesInvitationAndRanksEndpoints() {
    byte[] sampleCert = new byte[] {0x30, 0x03, 0x02, 0x01, 0x01};
    String ceWithNewlines = Base64.getEncoder().encodeToString(sampleCert);
    String xml =
        "<E><A KH=\"abc=\" KH2=\"sha256:def=\" CE=\""
            + ceWithNewlines
            + "&#xA;\" ID=\"java-rdp\"/>"
            + "<C><T ID=\"1\" SID=\"0\">"
            + "<L P=\"3391\" N=\"fe80::1%4\"/>"
            + "<L P=\"3391\" N=\"169.254.10.20\"/>"
            + "<L P=\"3391\" N=\"192.168.178.47\"/>"
            + "</T></C></E>";

    RaInvitation inv = RaInvitation.parse(xml);
    assertEquals("java-rdp", inv.authId());
    assertEquals("abc=", inv.kh());
    assertEquals("sha256:def=", inv.kh2());
    assertArrayEquals(sampleCert, inv.certificateDer());
    assertFalse(inv.trustVerifier().isSystemVerifier());
    assertFalse(inv.trustVerifier().enforceHostname());
    assertEquals(3, inv.endpoints().size());
    assertEquals(new RaInvitation.Endpoint("192.168.178.47", 3391), inv.bestEndpoint());
    List<RaInvitation.Endpoint> ranked = inv.rankedEndpoints();
    assertEquals("192.168.178.47", ranked.get(0).host());
    assertEquals("169.254.10.20", ranked.get(1).host());
    assertEquals("fe80::1%4", ranked.get(2).host());
  }

  @Test
  void rejectsMalformedInvitationXml() {
    assertThrows(IllegalArgumentException.class, () -> RaInvitation.parse(""));
    assertThrows(IllegalArgumentException.class, () -> RaInvitation.parse("<E><C/></E>"));
    assertThrows(IllegalArgumentException.class, () -> RaInvitation.parse("<E><A ID=\"x\"/></E>"));
  }

  @Test
  void decodesEncomspParticipantCreatedAndControlChange() {
    ByteWriter w = new ByteWriter(64);
    w.writeU32LE(36); // CHANNEL_PDU_HEADER length
    w.writeU32LE(3); // FIRST | LAST
    w.writeU16LE(EncomspCodec.TYPE_PARTICIPANT_CREATED);
    w.writeU16LE(36);
    w.writeU32LE(1); // participantId
    w.writeU32LE(0); // groupId
    w.writeU16LE(EncomspCodec.FLAG_MAY_VIEW | EncomspCodec.FLAG_MAY_INTERACT);
    byte[] nameBytes = "Alice".getBytes(StandardCharsets.UTF_16LE);
    w.writeU16LE(5);
    w.writeBytes(nameBytes);

    EncomspCodec.ParticipantEvent ev = EncomspCodec.parseChannelPdu(w.toByteArray());
    assertNotNull(ev);
    assertEquals(EncomspCodec.TYPE_PARTICIPANT_CREATED, ev.orderType());
    assertEquals(1L, ev.participantId());
    assertTrue(ev.mayView());
    assertTrue(ev.mayInteract());
    assertEquals("Alice", ev.friendlyName());
  }

  @Test
  void buildsMirrorClientInfoPduWithPasswordInAlternateShell() {
    String xml =
        "<E><A KH=\"k\" ID=\"ticket42\"/><C><T ID=\"1\" SID=\"0\">"
            + "<L P=\"3395\" N=\"192.168.1.50\"/></T></C></E>";
    RaInvitation inv = RaInvitation.parse(xml);
    RdpConnectionConfig cfg =
        RdpConnectionConfig.builder(inv)
            .host("127.0.0.1")
            .port(13395)
            .username("Expert")
            .password("secret99")
            .build();

    assertEquals("127.0.0.1", cfg.host());
    assertEquals(13395, cfg.port());
    assertFalse(cfg.enableNla());
    assertTrue(cfg.isMirrorMode());

    byte[] pdu = RdpPdus.buildClientInfoPdu(cfg, 1005);
    ByteReader r = new ByteReader(pdu);
    r.skip(4 + 4 + 4); // TS_SECURITY_HEADER + CodePage + Flags
    int cbDomain = r.readU16LE();
    int cbUser = r.readU16LE();
    int cbPass = r.readU16LE();
    int cbAltShell = r.readU16LE();
    int cbWorkDir = r.readU16LE();

    String domain = readUtf16WithNull(r, cbDomain);
    String user = readUtf16WithNull(r, cbUser);
    String pass = readUtf16WithNull(r, cbPass);
    String altShell = readUtf16WithNull(r, cbAltShell);
    String workDir = readUtf16WithNull(r, cbWorkDir);

    assertEquals("", domain);
    assertEquals("Expert", user);
    assertEquals("*", pass);
    assertEquals("secret99", altShell);
    assertEquals("ticket42", workDir);
  }

  @Test
  void buildsMirrorHostPowerShellCommandAndValidatesOptions() {
    RdpMirrorHost host =
        RdpMirrorHost.builder()
            .port(3392)
            .password("demo-pass")
            .authId("auth-1")
            .controlLevel(RdpMirrorHost.CONTROL_INTERACTIVE)
            .attendeeLimit(2)
            .colorDepth(32)
            .build();

    assertEquals("demo-pass", host.password());
    assertEquals(3392, host.port());

    List<String> cmd = host.buildCommand(Path.of("scripts", "start-rdp-mirror.ps1"));
    assertTrue(cmd.contains("-Sta"));
    assertTrue(cmd.contains("3392"));
    assertTrue(cmd.contains("demo-pass"));
    assertTrue(cmd.contains("auth-1"));
    assertTrue(cmd.contains("3")); // CTRL_LEVEL_INTERACTIVE

    RdpMirrorHost autoPassHost = RdpMirrorHost.builder().port(3391).build();
    assertFalse(autoPassHost.password().isEmpty());

    assertThrows(IllegalArgumentException.class, () -> RdpMirrorHost.builder().port(70000));
    assertThrows(IllegalArgumentException.class, () -> RdpMirrorHost.builder().controlLevel(9));
    assertThrows(IllegalArgumentException.class, () -> RdpMirrorHost.builder().colorDepth(8));
  }

  private static String readUtf16WithNull(ByteReader r, int byteLen) {
    byte[] data = r.readBytes(byteLen);
    r.readU16LE(); // NUL terminator
    return new String(data, StandardCharsets.UTF_16LE);
  }
}

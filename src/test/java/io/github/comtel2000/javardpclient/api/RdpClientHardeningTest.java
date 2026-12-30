package io.github.comtel2000.javardpclient.api;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

class RdpClientHardeningTest {

  @Test
  void updateDimensionsAreBoundedByNegotiatedDesktopSize() {
    assertTrue(RdpClient.isValidUpdateDimensions(64, 64, 1280, 800));
    assertTrue(RdpClient.isValidUpdateDimensions(1280, 832, 1280, 800));
    assertFalse(RdpClient.isValidUpdateDimensions(0, 64, 1280, 800));
    assertFalse(RdpClient.isValidUpdateDimensions(64, 0, 1280, 800));
    assertFalse(RdpClient.isValidUpdateDimensions(8192, 4096, 1280, 800));
    assertFalse(RdpClient.isValidUpdateDimensions(8192, 8192, 8192, 8192));
  }

  @Test
  void disconnectWithoutConnectResetsCleanly() {
    RdpConnectionConfig cfg =
        RdpConnectionConfig.builder("127.0.0.1")
            .desktopSize(1280, 800)
            .trustVerifier(TrustVerifier.trustAll())
            .build();
    try (RdpClient client = new RdpClient(cfg)) {
      client.disconnect();
      assertEquals(RdpSessionState.DISCONNECTED, client.state());
    }
  }

  @Test
  void staleGenerationCannotOverwriteNewSessionState() {
    RdpConnectionConfig cfg =
        RdpConnectionConfig.builder("127.0.0.1")
            .desktopSize(1280, 800)
            .trustVerifier(TrustVerifier.trustAll())
            .build();
    try (RdpClient client = new RdpClient(cfg)) {
      long gen0 = client.currentGeneration();
      client.disconnect();
      long gen1 = client.currentGeneration();
      assertTrue(gen1 > gen0);

      assertNotNull(client.transitionState(gen1, RdpSessionState.CONNECTED));
      assertEquals(RdpSessionState.CONNECTED, client.state());

      // Stale generation (e.g. concurrent older disconnect finishing later) must be ignored
      assertNull(client.transitionState(gen0, RdpSessionState.DISCONNECTED));
      assertEquals(RdpSessionState.CONNECTED, client.state());
    }
  }
}

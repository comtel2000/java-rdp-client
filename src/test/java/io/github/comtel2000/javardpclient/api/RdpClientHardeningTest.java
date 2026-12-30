package io.github.comtel2000.javardpclient.api;

import static org.junit.jupiter.api.Assertions.*;

import io.github.comtel2000.javardpclient.protocol.io.ByteWriter;
import io.github.comtel2000.javardpclient.protocol.rdp.RdpCapabilities;
import io.github.comtel2000.javardpclient.protocol.rdp.RdpConstants;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class RdpClientHardeningTest {

  @Test
  void cursorCacheIsBoundedToNegotiatedCapacityWithLruEviction() throws Exception {
    RdpConnectionConfig cfg =
        RdpConnectionConfig.builder("127.0.0.1")
            .desktopSize(1280, 800)
            .trustVerifier(TrustVerifier.trustAll())
            .build();
    try (RdpClient client = new RdpClient(cfg)) {
      List<Integer> emittedCacheIndices = new ArrayList<>();
      client.addListener(
          new RdpSessionListener() {
            @Override
            public void onCursorChanged(RdpCursor cursor) {
              emittedCacheIndices.add(cursor.cacheIndex());
            }
          });

      // Populate more than POINTER_CACHE_SIZE distinct cursor indices
      for (int idx = 0; idx < RdpCapabilities.POINTER_CACHE_SIZE + 10; idx++) {
        byte[] colorUpdate = buildFastPathColorPointer(idx);
        client.handleFastPathOutput(null, colorUpdate, 0, colorUpdate.length);
      }
      assertEquals(RdpCapabilities.POINTER_CACHE_SIZE, client.cursorCacheSize());

      // Touch index 10 (the current oldest retained entry in 10..34) via
      // FASTPATH_UPDATETYPE_CACHED
      int beforeCached = emittedCacheIndices.size();
      byte[] cachedRef = buildFastPathCachedPointer(10);
      client.handleFastPathOutput(null, cachedRef, 0, cachedRef.length);
      assertEquals(beforeCached + 1, emittedCacheIndices.size());
      assertEquals(10, emittedCacheIndices.get(emittedCacheIndices.size() - 1));

      // Inserting one more new entry must evict 11 (next oldest) while preserving 10 (LRU)
      byte[] extra = buildFastPathColorPointer(100);
      client.handleFastPathOutput(null, extra, 0, extra.length);
      assertEquals(RdpCapabilities.POINTER_CACHE_SIZE, client.cursorCacheSize());

      int beforeRecheckTen = emittedCacheIndices.size();
      client.handleFastPathOutput(null, cachedRef, 0, cachedRef.length);
      assertEquals(beforeRecheckTen + 1, emittedCacheIndices.size());
      assertEquals(10, emittedCacheIndices.get(emittedCacheIndices.size() - 1));

      int beforeEvictedEleven = emittedCacheIndices.size();
      byte[] evictedEleven = buildFastPathCachedPointer(11);
      client.handleFastPathOutput(null, evictedEleven, 0, evictedEleven.length);
      assertEquals(beforeEvictedEleven, emittedCacheIndices.size());
    }
  }

  @Test
  void fastPathFragmentReassemblyDecodesSliceAtNonZeroOffset() throws Exception {
    RdpConnectionConfig cfg =
        RdpConnectionConfig.builder("127.0.0.1")
            .desktopSize(200, 200)
            .trustVerifier(TrustVerifier.trustAll())
            .build();
    try (RdpClient client = new RdpClient(cfg)) {
      // Build TS_UPDATE_BITMAP payload for 1x1 24bpp solid red (BGR: 00 00 FF)
      ByteWriter bitmap = new ByteWriter(32);
      bitmap.writeU16LE(RdpConstants.UPDATE_BITMAP);
      bitmap.writeU16LE(1); // numRects
      bitmap.writeU16LE(0); // destLeft
      bitmap.writeU16LE(0); // destTop
      bitmap.writeU16LE(0); // destRight (inclusive)
      bitmap.writeU16LE(0); // destBottom (inclusive)
      bitmap.writeU16LE(1); // width
      bitmap.writeU16LE(1); // height
      bitmap.writeU16LE(24); // bpp
      bitmap.writeU16LE(0); // flags (uncompressed)
      bitmap.writeU16LE(3); // bitmapLength
      bitmap.writeU8(0x00); // B
      bitmap.writeU8(0x00); // G
      bitmap.writeU8(0xFF); // R
      byte[] full = bitmap.toByteArray();

      int split1 = 8;
      int split2 = 16;
      ByteWriter frags = new ByteWriter(128);
      frags.writeZeros(5); // non-zero offset guard
      writeFastPathFragment(
          frags,
          RdpConstants.FASTPATH_UPDATETYPE_BITMAP,
          RdpConstants.FASTPATH_FRAGMENT_FIRST,
          full,
          0,
          split1);
      writeFastPathFragment(
          frags,
          RdpConstants.FASTPATH_UPDATETYPE_BITMAP,
          RdpConstants.FASTPATH_FRAGMENT_NEXT,
          full,
          split1,
          split2 - split1);
      writeFastPathFragment(
          frags,
          RdpConstants.FASTPATH_UPDATETYPE_BITMAP,
          RdpConstants.FASTPATH_FRAGMENT_LAST,
          full,
          split2,
          full.length - split2);

      byte[] raw = frags.toByteArray();
      client.handleFastPathOutput(null, raw, 5, raw.length - 5);
      assertEquals(0xFFFF0000, client.framebuffer().pixels()[0]);
    }
  }

  private static byte[] buildFastPathColorPointer(int cacheIdx) {
    ByteWriter w = new ByteWriter(32);
    w.writeU8(
        (RdpConstants.FASTPATH_FRAGMENT_SINGLE << 4) | RdpConstants.FASTPATH_UPDATETYPE_COLOR);
    w.writeU16LE(18); // size
    w.writeU16LE(cacheIdx);
    w.writeU16LE(0); // hotX
    w.writeU16LE(0); // hotY
    w.writeU16LE(1); // width
    w.writeU16LE(1); // height
    w.writeU16LE(2); // lenAndMask
    w.writeU16LE(2); // lenXorMask
    w.writeU16LE(0); // xor data (24bpp / 1bpp short stub)
    w.writeU16LE(0); // and data
    return w.toByteArray();
  }

  private static byte[] buildFastPathCachedPointer(int cacheIdx) {
    ByteWriter w = new ByteWriter(8);
    w.writeU8(
        (RdpConstants.FASTPATH_FRAGMENT_SINGLE << 4) | RdpConstants.FASTPATH_UPDATETYPE_CACHED);
    w.writeU16LE(2);
    w.writeU16LE(cacheIdx);
    return w.toByteArray();
  }

  private static void writeFastPathFragment(
      ByteWriter w, int code, int frag, byte[] src, int off, int len) {
    w.writeU8((frag << 4) | code);
    w.writeU16LE(len);
    w.writeBytes(src, off, len);
  }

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

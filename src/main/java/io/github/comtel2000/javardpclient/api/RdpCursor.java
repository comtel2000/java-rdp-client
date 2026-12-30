package io.github.comtel2000.javardpclient.api;

import java.awt.image.BufferedImage;

/** Represents a decoded remote mouse pointer shape and hotspot. */
public record RdpCursor(
    int cacheIndex,
    int hotSpotX,
    int hotSpotY,
    BufferedImage image,
    boolean hidden,
    boolean systemDefault) {
  public static final RdpCursor HIDDEN = new RdpCursor(-1, 0, 0, null, true, false);
  public static final RdpCursor DEFAULT = new RdpCursor(-1, 0, 0, null, false, true);
}

package io.github.comtel2000.javardpclient.api;

/** Listener for RDP lifecycle, desktop geometry, cursor, and telemetry events. */
public interface RdpSessionListener {

  default void onStateChanged(RdpSessionState oldState, RdpSessionState newState) {}

  default void onDesktopResize(int width, int height) {}

  default void onFramebufferDirty(int x, int y, int width, int height) {}

  default void onCursorChanged(RdpCursor cursor) {}

  default void onCursorMoved(int x, int y) {}

  default void onStatsUpdated(RdpStats stats) {}

  default void onError(String message, Throwable cause) {}

  default void onDisconnected(String reason) {}
}

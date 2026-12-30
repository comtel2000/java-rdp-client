package io.github.comtel2000.javardpclient.api;

/** Snapshot of live RDP session telemetry. */
public record RdpStats(
    long bytesReceived,
    long bytesSent,
    long framesDecoded,
    long bitmapUpdates,
    double framesPerSecond,
    String activeCodec) {
  public static final RdpStats EMPTY = new RdpStats(0, 0, 0, 0, 0.0, "None");
}

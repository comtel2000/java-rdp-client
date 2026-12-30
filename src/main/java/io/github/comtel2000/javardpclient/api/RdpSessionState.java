package io.github.comtel2000.javardpclient.api;

/** Lifecycle states of an RDP client session. */
public enum RdpSessionState {
  DISCONNECTED,
  CONNECTING,
  AUTHENTICATING,
  NEGOTIATING,
  CONNECTED,
  DISCONNECTING,
  ERROR
}

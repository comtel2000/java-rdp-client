package io.github.comtel2000.javardpclient.api;

import java.security.cert.X509Certificate;

/** Callback for verifying a Windows RDP server's TLS certificate. */
@FunctionalInterface
public interface TrustVerifier {

  /**
   * Verifies the server certificate presented during TLS or CredSSP setup.
   *
   * @param host the target RDP server hostname or IP
   * @param port the target RDP server port
   * @param chain the server certificate chain
   * @return {@code true} if the certificate should be trusted
   */
  boolean verify(String host, int port, X509Certificate[] chain);

  /** Trust-all verifier suitable for local testing or self-signed Windows RDP hosts. */
  static TrustVerifier trustAll() {
    return (host, port, chain) -> true;
  }
}

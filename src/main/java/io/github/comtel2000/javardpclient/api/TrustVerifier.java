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

  /** Whether standard PKIX trust and hostname verification should be used. */
  default boolean isSystemVerifier() {
    return false;
  }

  /** Whether hostname verification should be enforced in addition to certificate verification. */
  default boolean enforceHostname() {
    return true;
  }

  /** Verifier backed by the platform trust store and HTTPS hostname verification. */
  static TrustVerifier system() {
    return new TrustVerifier() {
      @Override
      public boolean verify(String host, int port, X509Certificate[] chain) {
        return true;
      }

      @Override
      public boolean isSystemVerifier() {
        return true;
      }
    };
  }

  /** Trust-all verifier suitable for local testing or self-signed Windows RDP hosts. */
  static TrustVerifier trustAll() {
    return new TrustVerifier() {
      @Override
      public boolean verify(String host, int port, X509Certificate[] chain) {
        return true;
      }

      @Override
      public boolean enforceHostname() {
        return false;
      }
    };
  }
}

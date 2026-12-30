package io.github.comtel2000.javardpclient.protocol.io;

import io.github.comtel2000.javardpclient.api.TrustVerifier;
import io.github.comtel2000.javardpclient.protocol.crypto.Asn1Der;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.Closeable;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicLong;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/**
 * TCP/TLS transport layer supporting RFC 1006 TPKT framing, CredSSP raw TLS framing, and MS-RDPBCGR
 * Fast-Path output/input framing.
 */
public final class TpktTransport implements Closeable {

  public record TransportPdu(boolean fastPath, int fpHeader, byte[] payload) {}

  /**
   * Reusable PDU view backed by {@link TpktTransport}'s internal read buffer. Contents are valid
   * until the next {@link #readPduView()} or {@link #readPdu()} call.
   */
  public static final class TransportPduView {
    private boolean fastPath;
    private int fpHeader;
    private final byte[] buffer = new byte[65536];
    private int length;

    public boolean fastPath() {
      return fastPath;
    }

    public int fpHeader() {
      return fpHeader;
    }

    public byte[] buffer() {
      return buffer;
    }

    public int length() {
      return length;
    }
  }

  private final String host;
  private final int port;
  private Socket rawSocket;
  private SSLSocket tlsSocket;
  private DataInputStream in;
  private BufferedOutputStream out;
  private volatile boolean closed;
  private final Object lifecycleLock = new Object();
  private final TransportPduView pduView = new TransportPduView();

  private final Object writeLock = new Object();
  private final AtomicLong bytesReceived = new AtomicLong();
  private final AtomicLong bytesSent = new AtomicLong();

  public TpktTransport(String host, int port) {
    this.host = host;
    this.port = port;
  }

  public void connect(int timeoutMs) throws IOException {
    Socket sock;
    synchronized (lifecycleLock) {
      if (closed) {
        throw new IOException("Transport is closed");
      }
      sock = new Socket();
      sock.setTcpNoDelay(true);
      sock.setReceiveBufferSize(256 * 1024);
      sock.setSendBufferSize(64 * 1024);
      this.rawSocket = sock;
    }
    sock.connect(new InetSocketAddress(host, port), timeoutMs);
    synchronized (lifecycleLock) {
      if (closed) {
        sock.close();
        throw new IOException("Transport is closed");
      }
      this.in = new DataInputStream(new BufferedInputStream(sock.getInputStream(), 65536));
      this.out = new BufferedOutputStream(sock.getOutputStream(), 16384);
    }
  }

  /**
   * Upgrades the connected TCP socket to TLS and returns the server certificate's raw {@code
   * subjectPublicKey} BIT STRING bytes for CredSSP binding.
   */
  public byte[] upgradeToTls(TrustVerifier trustVerifier) throws IOException {
    try {
      final X509Certificate[][] capturedChain = new X509Certificate[1][];
      final X509TrustManager[] platformTrustManager = new X509TrustManager[1];
      boolean systemVerifier = trustVerifier == null || trustVerifier.isSystemVerifier();
      if (systemVerifier) {
        TrustManagerFactory tmf =
            TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init((KeyStore) null);
        for (TrustManager tm : tmf.getTrustManagers()) {
          if (tm instanceof X509TrustManager x509TrustManager) {
            platformTrustManager[0] = x509TrustManager;
            break;
          }
        }
        if (platformTrustManager[0] == null) {
          throw new CertificateException("Platform X509 trust manager unavailable");
        }
      }
      TrustManager[] tm =
          new TrustManager[] {
            new X509TrustManager() {
              @Override
              public void checkClientTrusted(X509Certificate[] chain, String authType) {}

              @Override
              public void checkServerTrusted(X509Certificate[] chain, String authType)
                  throws CertificateException {
                capturedChain[0] = chain;
                if (systemVerifier) {
                  platformTrustManager[0].checkServerTrusted(chain, authType);
                } else if (trustVerifier != null && !trustVerifier.verify(host, port, chain)) {
                  throw new CertificateException("Server certificate rejected by TrustVerifier");
                }
              }

              @Override
              public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
              }
            }
          };

      SSLContext ctx = SSLContext.getInstance("TLS");
      ctx.init(null, tm, null);

      SSLSocket ssl = (SSLSocket) ctx.getSocketFactory().createSocket(rawSocket, host, port, true);
      ssl.setUseClientMode(true);
      ssl.setEnabledProtocols(new String[] {"TLSv1.3", "TLSv1.2"});
      if (trustVerifier == null
          || trustVerifier.isSystemVerifier()
          || trustVerifier.enforceHostname()) {
        javax.net.ssl.SSLParameters sslParameters = ssl.getSSLParameters();
        sslParameters.setEndpointIdentificationAlgorithm("HTTPS");
        ssl.setSSLParameters(sslParameters);
      }
      ssl.startHandshake();

      this.tlsSocket = ssl;
      this.in = new DataInputStream(new BufferedInputStream(ssl.getInputStream(), 65536));
      this.out = new BufferedOutputStream(ssl.getOutputStream(), 16384);

      SSLSession session = ssl.getSession();
      Certificate[] certs = session.getPeerCertificates();
      if (certs == null || certs.length == 0) {
        throw new IOException("TLS server provided no peer certificate");
      }
      byte[] spki = certs[0].getPublicKey().getEncoded();
      return Asn1Der.extractSubjectPublicKeyBytes(spki);
    } catch (GeneralSecurityException e) {
      throw new IOException("TLS upgrade failed: " + e.getMessage(), e);
    }
  }

  public InputStream rawInputStream() {
    return in;
  }

  public OutputStream rawOutputStream() {
    return out;
  }

  public void writeTpkt(byte[] payload) throws IOException {
    int totalLen = 4 + payload.length;
    synchronized (writeLock) {
      out.write(0x03);
      out.write(0x00);
      out.write((totalLen >>> 8) & 0xFF);
      out.write(totalLen & 0xFF);
      out.write(payload);
      out.flush();
    }
    bytesSent.addAndGet(totalLen);
  }

  public void writeRawPacket(byte[] packet) throws IOException {
    synchronized (writeLock) {
      out.write(packet);
      out.flush();
    }
    bytesSent.addAndGet(packet.length);
  }

  /** Reads the next TPKT or Fast-Path Output PDU, allocating a fresh payload copy. */
  public TransportPdu readPdu() throws IOException {
    TransportPduView view = readPduView();
    return new TransportPdu(
        view.fastPath(), view.fpHeader(), Arrays.copyOf(view.buffer(), view.length()));
  }

  /**
   * Reads the next TPKT or Fast-Path Output PDU into the transport's reusable 64 KB buffer with
   * zero heap allocations.
   */
  public TransportPduView readPduView() throws IOException {
    int first = in.read();
    if (first < 0) {
      throw new EOFException("RDP connection closed by remote host");
    }
    int action = first & 0x03;
    if (action == 0x03) {
      // Standard TPKT header: version(3), reserved, length(uint16BE)
      int reserved = in.readUnsignedByte();
      int totalLen = in.readUnsignedShort();
      if (totalLen < 4) {
        throw new IOException("Invalid TPKT length: " + totalLen + " (reserved=" + reserved + ")");
      }
      int payloadLen = totalLen - 4;
      in.readFully(pduView.buffer, 0, payloadLen);
      bytesReceived.addAndGet(totalLen);
      pduView.fastPath = false;
      pduView.fpHeader = 0;
      pduView.length = payloadLen;
      return pduView;
    } else if (action == 0x00) {
      // Fast-Path Output PDU
      int len1 = in.readUnsignedByte();
      int headerLen;
      int totalLen;
      if ((len1 & 0x80) != 0) {
        int len2 = in.readUnsignedByte();
        totalLen = ((len1 & 0x7F) << 8) | len2;
        headerLen = 3;
      } else {
        totalLen = len1;
        headerLen = 2;
      }
      if (totalLen < headerLen) {
        throw new IOException("Invalid Fast-Path PDU length: " + totalLen);
      }
      int payloadLen = totalLen - headerLen;
      in.readFully(pduView.buffer, 0, payloadLen);
      bytesReceived.addAndGet(totalLen);
      pduView.fastPath = true;
      pduView.fpHeader = first;
      pduView.length = payloadLen;
      return pduView;
    } else {
      throw new IOException("Unsupported PDU framing byte: 0x" + Integer.toHexString(first));
    }
  }

  public long bytesReceived() {
    return bytesReceived.get();
  }

  public long bytesSent() {
    return bytesSent.get();
  }

  @Override
  public void close() throws IOException {
    synchronized (lifecycleLock) {
      if (closed) {
        return;
      }
      closed = true;
      IOException err = null;
      if (tlsSocket != null) {
        try {
          tlsSocket.close();
        } catch (IOException e) {
          err = e;
        }
      }
      if (rawSocket != null && !rawSocket.isClosed()) {
        try {
          rawSocket.close();
        } catch (IOException e) {
          if (err == null) {
            err = e;
          }
        }
      }
      if (err != null) {
        throw err;
      }
    }
  }
}

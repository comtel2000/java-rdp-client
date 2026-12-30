package io.github.comtel2000.javardpclient.api;

import io.github.comtel2000.javardpclient.protocol.ra.RaInvitation;

/** Immutable connection and performance configuration for an RDP session. */
public final class RdpConnectionConfig {
  private final String host;
  private final int port;
  private final String domain;
  private final String username;
  private final char[] password;
  private final String alternateShell;
  private final String workingDir;
  private final RaInvitation invitation;
  private final int desktopWidth;
  private final int desktopHeight;
  private final int colorDepth;
  private final String clientName;
  private final int keyboardLayout;
  private final boolean enableNla;
  private final boolean enableTls;
  private final boolean enableRfx;
  private final boolean enableNsCodec;
  private final boolean enableRle;
  private final boolean enableWallpaper;
  private final boolean enableFontSmoothing;
  private final int connectTimeoutMs;
  private final TrustVerifier trustVerifier;

  private RdpConnectionConfig(Builder builder) {
    this.host = builder.host;
    this.port = builder.port;
    this.domain = builder.domain;
    this.username = builder.username;
    this.password = builder.password != null ? builder.password.clone() : new char[0];
    this.alternateShell = builder.alternateShell;
    this.workingDir = builder.workingDir;
    this.invitation = builder.invitation;
    this.desktopWidth = builder.desktopWidth;
    this.desktopHeight = builder.desktopHeight;
    this.colorDepth = builder.colorDepth;
    this.clientName = builder.clientName;
    this.keyboardLayout = builder.keyboardLayout;
    this.enableNla = builder.enableNla;
    this.enableTls = builder.enableTls;
    this.enableRfx = builder.enableRfx;
    this.enableNsCodec = builder.enableNsCodec;
    this.enableRle = builder.enableRle;
    this.enableWallpaper = builder.enableWallpaper;
    this.enableFontSmoothing = builder.enableFontSmoothing;
    this.connectTimeoutMs = builder.connectTimeoutMs;
    this.trustVerifier = builder.trustVerifier;
  }

  public String host() {
    return host;
  }

  public int port() {
    return port;
  }

  public String domain() {
    return domain;
  }

  public String username() {
    return username;
  }

  public char[] password() {
    return password.clone();
  }

  public String alternateShell() {
    return alternateShell;
  }

  public String workingDir() {
    return workingDir;
  }

  public RaInvitation invitation() {
    return invitation;
  }

  public boolean isMirrorMode() {
    return invitation != null;
  }

  public int desktopWidth() {
    return desktopWidth;
  }

  public int desktopHeight() {
    return desktopHeight;
  }

  public int colorDepth() {
    return colorDepth;
  }

  public String clientName() {
    return clientName;
  }

  public int keyboardLayout() {
    return keyboardLayout;
  }

  public boolean enableNla() {
    return enableNla;
  }

  public boolean enableTls() {
    return enableTls;
  }

  public boolean enableRfx() {
    return enableRfx;
  }

  public boolean enableNsCodec() {
    return enableNsCodec;
  }

  public boolean enableRle() {
    return enableRle;
  }

  public boolean enableWallpaper() {
    return enableWallpaper;
  }

  public boolean enableFontSmoothing() {
    return enableFontSmoothing;
  }

  public int connectTimeoutMs() {
    return connectTimeoutMs;
  }

  public TrustVerifier trustVerifier() {
    return trustVerifier;
  }

  public static Builder builder(String host) {
    return new Builder(host);
  }

  /**
   * Starts building a desktop-mirroring connection from an {@link RaInvitation} produced by Windows
   * {@code IRDPSRAPISharingSession}.
   */
  public static Builder builder(RaInvitation invitation) {
    if (invitation == null) {
      throw new IllegalArgumentException("invitation must not be null");
    }
    RaInvitation.Endpoint ep = invitation.bestEndpoint();
    return new Builder(ep.host()).port(ep.port()).invitation(invitation);
  }

  public static final class Builder {
    private String host;
    private int port = 3389;
    private String domain = "";
    private String username = "";
    private char[] password = new char[0];
    private String alternateShell = "";
    private String workingDir = "";
    private RaInvitation invitation;
    private int desktopWidth = 1280;
    private int desktopHeight = 800;
    private int colorDepth = 32;
    private String clientName = "JAVARDP";
    private int keyboardLayout = 0x00000409;
    private boolean enableNla = true;
    private boolean enableTls = true;
    private boolean enableRfx = true;
    private boolean enableNsCodec = true;
    private boolean enableRle = true;
    private boolean enableWallpaper = true;
    private boolean enableFontSmoothing = true;
    private int connectTimeoutMs = 10_000;
    private TrustVerifier trustVerifier;

    private Builder(String host) {
      if (host == null || host.isBlank()) {
        throw new IllegalArgumentException("host must not be blank");
      }
      this.host = host.trim();
    }

    public Builder port(int port) {
      if (port < 1 || port > 65535) {
        throw new IllegalArgumentException("Invalid port: " + port);
      }
      this.port = port;
      return this;
    }

    public Builder host(String host) {
      if (host == null || host.isBlank()) {
        throw new IllegalArgumentException("host must not be blank");
      }
      this.host = host.trim();
      return this;
    }

    public Builder invitation(RaInvitation invitation) {
      this.invitation = invitation;
      if (invitation != null) {
        this.enableNla = false;
        if (this.trustVerifier == null) {
          this.trustVerifier = invitation.trustVerifier();
        }
      }
      return this;
    }

    public Builder invitationXml(String invitationXml) {
      return invitation(RaInvitation.parse(invitationXml));
    }

    public Builder alternateShell(String alternateShell) {
      this.alternateShell = alternateShell != null ? alternateShell : "";
      return this;
    }

    public Builder workingDir(String workingDir) {
      this.workingDir = workingDir != null ? workingDir : "";
      return this;
    }

    public Builder domain(String domain) {
      this.domain = domain != null ? domain : "";
      return this;
    }

    public Builder username(String username) {
      this.username = username != null ? username : "";
      return this;
    }

    public Builder password(char[] password) {
      this.password = password != null ? password.clone() : new char[0];
      return this;
    }

    public Builder password(String password) {
      this.password = password != null ? password.toCharArray() : new char[0];
      return this;
    }

    public Builder desktopSize(int width, int height) {
      if (width < 200 || height < 200 || width > 8192 || height > 8192) {
        throw new IllegalArgumentException("Unsupported desktop size: " + width + "x" + height);
      }
      if ((long) width * height > 33_554_432L) {
        throw new IllegalArgumentException("Unsupported desktop size: " + width + "x" + height);
      }
      this.desktopWidth = width & ~1;
      this.desktopHeight = height;
      return this;
    }

    public Builder colorDepth(int colorDepth) {
      if (colorDepth != 16 && colorDepth != 24 && colorDepth != 32) {
        throw new IllegalArgumentException("Supported color depths are 16, 24, 32");
      }
      this.colorDepth = colorDepth;
      return this;
    }

    public Builder clientName(String clientName) {
      if (clientName != null && !clientName.isBlank()) {
        this.clientName = clientName.length() > 15 ? clientName.substring(0, 15) : clientName;
      }
      return this;
    }

    public Builder keyboardLayout(int keyboardLayout) {
      this.keyboardLayout = keyboardLayout;
      return this;
    }

    public Builder enableNla(boolean enableNla) {
      this.enableNla = enableNla;
      return this;
    }

    public Builder enableTls(boolean enableTls) {
      this.enableTls = enableTls;
      return this;
    }

    public Builder enableRfx(boolean enableRfx) {
      this.enableRfx = enableRfx;
      return this;
    }

    public Builder enableNsCodec(boolean enableNsCodec) {
      this.enableNsCodec = enableNsCodec;
      return this;
    }

    public Builder enableRle(boolean enableRle) {
      this.enableRle = enableRle;
      return this;
    }

    public Builder enableWallpaper(boolean enableWallpaper) {
      this.enableWallpaper = enableWallpaper;
      return this;
    }

    public Builder enableFontSmoothing(boolean enableFontSmoothing) {
      this.enableFontSmoothing = enableFontSmoothing;
      return this;
    }

    public Builder connectTimeoutMs(int connectTimeoutMs) {
      this.connectTimeoutMs = Math.max(500, connectTimeoutMs);
      return this;
    }

    public Builder trustVerifier(TrustVerifier trustVerifier) {
      this.trustVerifier = trustVerifier;
      return this;
    }

    public RdpConnectionConfig build() {
      if (trustVerifier == null) {
        trustVerifier = invitation != null ? invitation.trustVerifier() : TrustVerifier.system();
      }
      return new RdpConnectionConfig(this);
    }
  }
}

package io.github.comtel2000.javardpclient.mirror;

import com.sun.net.httpserver.HttpServer;
import io.github.comtel2000.javardpclient.protocol.ra.RaInvitation;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

/**
 * Guest-side Java 21 wrapper that hosts a Windows Desktop Sharing ({@code IRDPSRAPISharingSession})
 * mirror session so a local Windows desktop can be viewed and controlled simultaneously by remote
 * {@link io.github.comtel2000.javardpclient.api.RdpClient} attendees.
 */
public final class RdpMirrorHost implements AutoCloseable {

  public static final int CONTROL_NONE = 1;
  public static final int CONTROL_VIEW = 2;
  public static final int CONTROL_INTERACTIVE = 3;
  public static final int CONTROL_REQ_VIEW = 4;
  public static final int CONTROL_REQ_INTERACTIVE = 5;

  private static final String SCRIPT_RESOURCE =
      "/io/github/comtel2000/javardpclient/mirror/start-rdp-mirror.ps1";
  private static final Path DEV_SCRIPT_PATH = Path.of("scripts", "start-rdp-mirror.ps1");

  private final int port;
  private final String password;
  private final boolean allowEmptyPassword;
  private final String authId;
  private final String groupName;
  private final int attendeeLimit;
  private final int controlLevel;
  private final int colorDepth;
  private final int httpPort;
  private final long startupTimeoutMs;
  private final Consumer<String> eventListener;

  private final AtomicBoolean closed = new AtomicBoolean(false);
  private Process process;
  private Path tempScriptPath;
  private HttpServer httpServer;
  private RaInvitation invitation;
  private String resolvedPassword;

  private RdpMirrorHost(Builder builder) {
    this.port = builder.port;
    this.password =
        builder.password.isEmpty() && !builder.allowEmptyPassword
            ? generateRandomPassword()
            : builder.password;
    this.allowEmptyPassword = builder.allowEmptyPassword;
    this.authId = builder.authId;
    this.groupName = builder.groupName;
    this.attendeeLimit = builder.attendeeLimit;
    this.controlLevel = builder.controlLevel;
    this.colorDepth = builder.colorDepth;
    this.httpPort = builder.httpPort;
    this.startupTimeoutMs = builder.startupTimeoutMs;
    this.eventListener = builder.eventListener;
  }

  public static Builder builder() {
    return new Builder();
  }

  /**
   * Launches the Windows {@code IRDPSRAPISharingSession} COM host and blocks until the invitation
   * XML is published and ready for incoming viewer connections.
   */
  @FunctionalInterface
  interface ProcessLauncher {
    Process launch(List<String> command) throws IOException;
  }

  public synchronized RdpMirrorHost start() throws IOException {
    if (!System.getProperty("os.name", "").toLowerCase().contains("win")) {
      throw new UnsupportedOperationException(
          "RdpMirrorHost requires a Windows guest OS (RdpComApi.RDPSession)");
    }
    return startWithLauncher(cmd -> {
      ProcessBuilder pb = new ProcessBuilder(cmd);
      pb.redirectErrorStream(true);
      return pb.start();
    });
  }

  synchronized RdpMirrorHost startWithLauncher(ProcessLauncher launcher) throws IOException {
    if (process != null && process.isAlive()) {
      return this;
    }
    closed.set(false);
    try {
      Path script = resolveScriptPath();
      List<String> cmd = buildCommand(script);
      Process p = launcher.launch(cmd);
      this.process = p;

      CountDownLatch readyLatch = new CountDownLatch(1);
      AtomicReference<String> xmlRef = new AtomicReference<>();
      AtomicReference<String> passRef = new AtomicReference<>(password);
      StringBuilder startupLogs = new StringBuilder();

      Thread readerThread =
          new Thread(
              () -> {
                try (BufferedReader br =
                    new BufferedReader(
                        new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                  String line;
                  while ((line = br.readLine()) != null) {
                    if (line.startsWith("INVITATION_XML:")) {
                      xmlRef.set(line.substring("INVITATION_XML:".length()).trim());
                    } else if (line.startsWith("PASSWORD:")) {
                      passRef.set(line.substring("PASSWORD:".length()).trim());
                    } else if ("READY".equals(line.trim())) {
                      readyLatch.countDown();
                    } else {
                      if (readyLatch.getCount() > 0) {
                        synchronized (startupLogs) {
                          startupLogs.append(line).append(System.lineSeparator());
                        }
                      }
                      if (eventListener != null) {
                        eventListener.accept(line);
                      }
                    }
                  }
                } catch (IOException e) {
                  if (!closed.get() && eventListener != null) {
                    eventListener.accept("HOST_IO_ERROR:" + e.getMessage());
                  }
                } finally {
                  readyLatch.countDown();
                }
              },
              "rdp-mirror-host-stdout");
      readerThread.setDaemon(true);
      readerThread.start();

      boolean completed;
      try {
        completed = readyLatch.await(startupTimeoutMs, TimeUnit.MILLISECONDS);
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        throw new IOException("Interrupted waiting for mirror host startup", e);
      }

      String xml = xmlRef.get();
      if (!completed || xml == null || xml.isBlank()) {
        String diag;
        synchronized (startupLogs) {
          diag = startupLogs.toString().trim();
        }
        throw new IOException(
            "Mirror host failed to start within "
                + startupTimeoutMs
                + " ms"
                + (diag.isEmpty() ? "" : ": " + diag));
      }

      this.invitation = RaInvitation.parse(xml);
      this.resolvedPassword = passRef.get();

      if (httpPort > 0) {
        startHttpServer(xml);
      }
      return this;
    } catch (Throwable t) {
      close();
      if (t instanceof IOException ioe) {
        throw ioe;
      }
      if (t instanceof RuntimeException re) {
        throw re;
      }
      if (t instanceof Error err) {
        throw err;
      }
      throw new IOException("Mirror host failed to start: " + t.getMessage(), t);
    }
  }

  public RaInvitation invitation() {
    return invitation;
  }

  public String invitationXml() {
    return invitation != null ? invitation.rawXml() : null;
  }

  public String password() {
    return resolvedPassword != null ? resolvedPassword : password;
  }

  public int port() {
    if (invitation != null) {
      return invitation.bestEndpoint().port();
    }
    return port;
  }

  public boolean isRunning() {
    return !closed.get() && process != null && process.isAlive();
  }

  public void await() throws InterruptedException {
    Process p = this.process;
    if (p != null) {
      p.waitFor();
    }
  }

  @Override
  public synchronized void close() {
    if (!closed.compareAndSet(false, true)) {
      return;
    }
    if (httpServer != null) {
      httpServer.stop(0);
      httpServer = null;
    }
    if (process != null) {
      process.destroy();
      try {
        if (!process.waitFor(1500, TimeUnit.MILLISECONDS)) {
          process.destroyForcibly();
        }
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        process.destroyForcibly();
      }
      process = null;
    }
    if (tempScriptPath != null) {
      try {
        Files.deleteIfExists(tempScriptPath);
      } catch (IOException ignored) {
      }
      tempScriptPath = null;
    }
  }

  public List<String> buildCommand(Path scriptPath) {
    List<String> cmd = new ArrayList<>();
    cmd.add("powershell.exe");
    cmd.add("-NoProfile");
    cmd.add("-ExecutionPolicy");
    cmd.add("Bypass");
    cmd.add("-Sta");
    cmd.add("-File");
    cmd.add(scriptPath.toAbsolutePath().toString());
    cmd.add("-Port");
    cmd.add(Integer.toString(port));
    cmd.add("-AuthId");
    cmd.add(authId);
    cmd.add("-GroupName");
    cmd.add(groupName);
    cmd.add("-AttendeeLimit");
    cmd.add(Integer.toString(attendeeLimit));
    cmd.add("-ControlLevel");
    cmd.add(Integer.toString(controlLevel));
    cmd.add("-ColorDepth");
    cmd.add(Integer.toString(colorDepth));
    if (!password.isEmpty()) {
      cmd.add("-Password");
      cmd.add(password);
    }
    if (allowEmptyPassword) {
      cmd.add("-AllowEmptyPassword");
    }
    return List.copyOf(cmd);
  }

  private Path resolveScriptPath() throws IOException {
    try (InputStream in = RdpMirrorHost.class.getResourceAsStream(SCRIPT_RESOURCE)) {
      if (in != null) {
        Path tmp = Files.createTempFile("java-rdp-client-mirror-", ".ps1");
        this.tempScriptPath = tmp;
        tmp.toFile().deleteOnExit();
        Files.write(tmp, in.readAllBytes());
        return tmp;
      }
    }
    if (Files.isRegularFile(DEV_SCRIPT_PATH)) {
      return DEV_SCRIPT_PATH;
    }
    throw new IOException(
        "Could not locate mirror host PowerShell script on classpath or at " + DEV_SCRIPT_PATH);
  }

  private void startHttpServer(String xml) throws IOException {
    byte[] body = xml.getBytes(StandardCharsets.UTF_8);
    HttpServer server = HttpServer.create(new InetSocketAddress(httpPort), 0);
    try {
      server.createContext(
          "/invitation",
          exchange -> {
            exchange.getResponseHeaders().set("Content-Type", "application/xml; charset=utf-8");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
              os.write(body);
            }
          });
      server.createContext(
          "/health",
          exchange -> {
            byte[] ok = "OK\n".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "text/plain; charset=utf-8");
            exchange.sendResponseHeaders(200, ok.length);
            try (OutputStream os = exchange.getResponseBody()) {
              os.write(ok);
            }
          });
      server.start();
      this.httpServer = server;
    } catch (Throwable t) {
      server.stop(0);
      throw t;
    }
  }

  private static String generateRandomPassword() {
    byte[] buf = new byte[12];
    new SecureRandom().nextBytes(buf);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(buf);
  }

  public static void main(String[] args) throws Exception {
    Builder builder = RdpMirrorHost.builder();
    for (int i = 0; i < args.length; i++) {
      switch (args[i]) {
        case "--port" -> builder.port(Integer.parseInt(requireArg(args, ++i, "--port")));
        case "--password" -> builder.password(requireArg(args, ++i, "--password"));
        case "--allow-empty-password" -> builder.allowEmptyPassword(true);
        case "--auth-id" -> builder.authId(requireArg(args, ++i, "--auth-id"));
        case "--group" -> builder.groupName(requireArg(args, ++i, "--group"));
        case "--limit" -> builder.attendeeLimit(Integer.parseInt(requireArg(args, ++i, "--limit")));
        case "--control" ->
            builder.controlLevel(Integer.parseInt(requireArg(args, ++i, "--control")));
        case "--color-depth" ->
            builder.colorDepth(Integer.parseInt(requireArg(args, ++i, "--color-depth")));
        case "--http-port" ->
            builder.httpPort(Integer.parseInt(requireArg(args, ++i, "--http-port")));
        case "--help", "-h" -> {
          printUsage();
          return;
        }
        default -> throw new IllegalArgumentException("Unknown argument: " + args[i]);
      }
    }
    builder.eventListener(System.out::println);

    try (RdpMirrorHost host = builder.build().start()) {
      Runtime.getRuntime().addShutdownHook(new Thread(host::close, "rdp-mirror-shutdown"));
      System.out.println("=== java-rdp-client Guest Desktop Mirror Started ===");
      System.out.println("Port          : " + host.port());
      System.out.println("Password      : " + host.password());
      System.out.println(
          "Best Endpoint : "
              + host.invitation().bestEndpoint().host()
              + ":"
              + host.invitation().bestEndpoint().port());
      if (host.httpServer != null) {
        System.out.println(
            "HTTP XML URL  : http://localhost:"
                + host.httpServer.getAddress().getPort()
                + "/invitation");
      }
      System.out.println("Invitation XML:");
      System.out.println(host.invitationXml());
      System.out.println("Press Ctrl+C to stop sharing.");
      host.await();
    }
  }

  private static String requireArg(String[] args, int index, String flag) {
    if (index >= args.length) {
      throw new IllegalArgumentException("Missing value for " + flag);
    }
    return args[index];
  }

  private static void printUsage() {
    System.out.println("Usage: RdpMirrorHost [options]");
    System.out.println(
        "  --port <0-65535>           Listening TCP port (default: 3391, 0 = dynamic)");
    System.out.println(
        "  --password <secret>        Invitation password (auto-generated if omitted)");
    System.out.println("  --allow-empty-password     Permit blank invitation password");
    System.out.println(
        "  --auth-id <id>             Invitation auth ID (default: java-rdp-client)");
    System.out.println(
        "  --group <name>             Invitation group name (default: java-rdp-client-mirror)");
    System.out.println("  --limit <1-32>             Max concurrent viewers (default: 4)");
    System.out.println("  --control <1-5>            1=None, 2=View, 3=Interactive (default: 3)");
    System.out.println("  --color-depth <16|24|32>   Color depth (default: 32)");
    System.out.println("  --http-port <port>         Optional HTTP server serving /invitation");
  }

  public static final class Builder {
    private int port = 3391;
    private String password = "";
    private boolean allowEmptyPassword;
    private String authId = "java-rdp-client";
    private String groupName = "java-rdp-client-mirror";
    private int attendeeLimit = 4;
    private int controlLevel = CONTROL_INTERACTIVE;
    private int colorDepth = 32;
    private int httpPort = 0;
    private long startupTimeoutMs = 15_000;
    private Consumer<String> eventListener;

    private Builder() {}

    public Builder port(int port) {
      if (port < 0 || port > 65535) {
        throw new IllegalArgumentException("Invalid port: " + port);
      }
      this.port = port;
      return this;
    }

    public Builder password(String password) {
      this.password = password != null ? password : "";
      return this;
    }

    public Builder allowEmptyPassword(boolean allowEmptyPassword) {
      this.allowEmptyPassword = allowEmptyPassword;
      return this;
    }

    public Builder authId(String authId) {
      this.authId = Objects.requireNonNullElse(authId, "java-rdp-client");
      return this;
    }

    public Builder groupName(String groupName) {
      this.groupName = Objects.requireNonNullElse(groupName, "java-rdp-client-mirror");
      return this;
    }

    public Builder attendeeLimit(int attendeeLimit) {
      if (attendeeLimit < 1 || attendeeLimit > 32) {
        throw new IllegalArgumentException("attendeeLimit must be between 1 and 32");
      }
      this.attendeeLimit = attendeeLimit;
      return this;
    }

    public Builder controlLevel(int controlLevel) {
      if (controlLevel < CONTROL_NONE || controlLevel > CONTROL_REQ_INTERACTIVE) {
        throw new IllegalArgumentException(
            "controlLevel must be 1 (None), 2 (View), 3 (Interactive), 4 (ReqView), or 5"
                + " (ReqInteractive)");
      }
      this.controlLevel = controlLevel;
      return this;
    }

    public Builder colorDepth(int colorDepth) {
      if (colorDepth != 16 && colorDepth != 24 && colorDepth != 32) {
        throw new IllegalArgumentException("colorDepth must be 16, 24, or 32");
      }
      this.colorDepth = colorDepth;
      return this;
    }

    public Builder httpPort(int httpPort) {
      if (httpPort < 0 || httpPort > 65535) {
        throw new IllegalArgumentException("Invalid httpPort: " + httpPort);
      }
      this.httpPort = httpPort;
      return this;
    }

    public Builder startupTimeoutMs(long startupTimeoutMs) {
      this.startupTimeoutMs = Math.max(1000, startupTimeoutMs);
      return this;
    }

    public Builder eventListener(Consumer<String> eventListener) {
      this.eventListener = eventListener;
      return this;
    }

    public RdpMirrorHost build() {
      return new RdpMirrorHost(this);
    }
  }
}

package io.github.comtel2000.javardpclient.mirror;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;

class RdpMirrorHostTest {

  @Test
  void startupFailureOnHttpBindCleansUpChildProcess() throws Exception {
    String sampleXml =
        "<E><A KH=\"abc=\" ID=\"java-rdp\"/><C><T ID=\"1\" SID=\"0\">"
            + "<L P=\"3391\" N=\"192.168.178.47\"/></T></C></E>";
    byte[] stdoutBytes =
        ("INVITATION_XML:" + sampleXml + "\nREADY\n").getBytes(StandardCharsets.UTF_8);

    AtomicBoolean destroyed = new AtomicBoolean(false);
    Process fakeProcess =
        new Process() {
          private final InputStream stdout = new ByteArrayInputStream(stdoutBytes);
          private final OutputStream stdin = new ByteArrayOutputStream();
          private final InputStream stderr = InputStream.nullInputStream();

          @Override
          public OutputStream getOutputStream() {
            return stdin;
          }

          @Override
          public InputStream getInputStream() {
            return stdout;
          }

          @Override
          public InputStream getErrorStream() {
            return stderr;
          }

          @Override
          public int waitFor() {
            return 0;
          }

          @Override
          public int exitValue() {
            if (!destroyed.get()) {
              throw new IllegalThreadStateException("still running");
            }
            return 1;
          }

          @Override
          public boolean isAlive() {
            return !destroyed.get();
          }

          @Override
          public void destroy() {
            destroyed.set(true);
          }

          @Override
          public Process destroyForcibly() {
            destroyed.set(true);
            return this;
          }
        };

    try (ServerSocket occupied = new ServerSocket(0)) {
      RdpMirrorHost host =
          RdpMirrorHost.builder()
              .port(3391)
              .password("secret")
              .httpPort(occupied.getLocalPort())
              .build();
      assertThrows(IOException.class, () -> host.startWithLauncher(cmd -> fakeProcess));
      assertTrue(destroyed.get(), "Child process must be destroyed when HTTP server bind fails");
      assertFalse(host.isRunning());
    }
  }
}

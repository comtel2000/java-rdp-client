package io.github.comtel2000.javardpclient.swing;

import io.github.comtel2000.javardpclient.api.RdpConnectionConfig;
import io.github.comtel2000.javardpclient.api.RdpSessionListener;
import io.github.comtel2000.javardpclient.api.RdpSessionState;
import io.github.comtel2000.javardpclient.api.RdpStats;
import io.github.comtel2000.javardpclient.api.TrustVerifier;
import io.github.comtel2000.javardpclient.protocol.ra.RaInvitation;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;

/** Standalone Swing RDP Desktop Client demonstrating embedding {@link RdpPanel}. */
public final class RdpDesktopApp {

  private RdpDesktopApp() {}

  public record LaunchDefaults(
      String host,
      int port,
      String domain,
      String username,
      String password,
      int width,
      int height,
      boolean enableNla,
      boolean enableRfx,
      boolean autoConnect) {}

  public static LaunchDefaults loadDefaults(Path envLocalPath, Map<String, String> env) {
    Map<String, String> merged = new HashMap<>();
    if (envLocalPath != null && Files.isRegularFile(envLocalPath)) {
      try {
        List<String> lines = Files.readAllLines(envLocalPath, StandardCharsets.UTF_8);
        for (String rawLine : lines) {
          String line = rawLine.trim();
          if (line.isEmpty() || line.startsWith("#")) {
            continue;
          }
          int eq = line.indexOf('=');
          if (eq <= 0) {
            continue;
          }
          String key = line.substring(0, eq).trim();
          String val = line.substring(eq + 1).trim();
          if (val.length() >= 2
              && ((val.startsWith("\"") && val.endsWith("\""))
                  || (val.startsWith("'") && val.endsWith("'")))) {
            val = val.substring(1, val.length() - 1);
          }
          merged.put(key, val);
        }
      } catch (IOException ignored) {
      }
    }
    if (env != null) {
      for (String k :
          List.of(
              "RDP_HOST",
              "RDP_PORT",
              "RDP_DOMAIN",
              "RDP_USER",
              "RDP_PASSWORD",
              "RDP_WIDTH",
              "RDP_HEIGHT",
              "RDP_NLA",
              "RDP_RFX",
              "RDP_AUTOCONNECT")) {
        String v = env.get(k);
        if (v != null) {
          merged.put(k, v);
        }
      }
    }
    String host = nonBlank(merged.get("RDP_HOST"), "127.0.0.1");
    int port = parseIntOrDefault(merged.get("RDP_PORT"), 3389);
    String domain = merged.getOrDefault("RDP_DOMAIN", "");
    String user = merged.getOrDefault("RDP_USER", "");
    String pass = merged.getOrDefault("RDP_PASSWORD", "");
    int width = parseIntOrDefault(merged.get("RDP_WIDTH"), 1280);
    int height = parseIntOrDefault(merged.get("RDP_HEIGHT"), 800);
    boolean nla = parseBoolOrDefault(merged.get("RDP_NLA"), true);
    boolean rfx = parseBoolOrDefault(merged.get("RDP_RFX"), true);
    boolean auto = parseBoolOrDefault(merged.get("RDP_AUTOCONNECT"), false);
    return new LaunchDefaults(host, port, domain, user, pass, width, height, nla, rfx, auto);
  }

  private static String nonBlank(String s, String fallback) {
    return (s != null && !s.isBlank()) ? s.trim() : fallback;
  }

  private static int parseIntOrDefault(String s, int fallback) {
    if (s == null || s.isBlank()) {
      return fallback;
    }
    try {
      return Integer.parseInt(s.trim());
    } catch (NumberFormatException e) {
      return fallback;
    }
  }

  private static boolean parseBoolOrDefault(String s, boolean fallback) {
    if (s == null || s.isBlank()) {
      return fallback;
    }
    return Boolean.parseBoolean(s.trim());
  }

  public static void main(String[] args) {
    LaunchDefaults defaults = loadDefaults(Path.of(".env.local"), System.getenv());
    SwingUtilities.invokeLater(() -> {
      try {
        UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
      } catch (Exception ignored) {
      }

      JFrame frame = new JFrame("java-rdp-client — High-Performance Windows RDP Client");
      frame.setDefaultCloseOperation(JFrame.DISPOSE_ON_CLOSE);
      frame.setLayout(new BorderLayout());

      JTextField hostField = new JTextField(defaults.host(), 14);
      JTextField portField = new JTextField(String.valueOf(defaults.port()), 5);
      JTextField domainField = new JTextField(defaults.domain(), 8);
      JTextField userField = new JTextField(defaults.username(), 10);
      JPasswordField passField = new JPasswordField(defaults.password(), 10);
      JComboBox<String> resBox =
          new JComboBox<>(new String[] {"1280x800", "1600x900", "1920x1080", "2560x1440"});
      String preferredRes = defaults.width() + "x" + defaults.height();
      resBox.setEditable(true);
      resBox.setSelectedItem(preferredRes);
      JCheckBox nlaCheck = new JCheckBox("NLA", defaults.enableNla());
      JCheckBox rfxCheck = new JCheckBox("RFX", defaults.enableRfx());
      JCheckBox trustAllCheck = new JCheckBox("Trust Cert", false);
      JComboBox<String> zoomBox =
          new JComboBox<>(new String[] {"Fit", "50%", "75%", "100%", "125%", "150%", "200%"});
      zoomBox.setEditable(true);
      JButton zoomOutBtn = new JButton("-");
      JButton zoomInBtn = new JButton("+");
      JCheckBox hideLocalCursorCheck = new JCheckBox("Hide Local Cursor", true);
      JButton connectBtn = new JButton("Connect");
      JButton mirrorBtn = new JButton("Mirror...");
      JButton cadBtn = new JButton("Ctrl+Alt+Del");
      cadBtn.setEnabled(false);

      JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
      toolbar.add(new JLabel("Host:"));
      toolbar.add(hostField);
      toolbar.add(new JLabel("Port:"));
      toolbar.add(portField);
      toolbar.add(new JLabel("Domain:"));
      toolbar.add(domainField);
      toolbar.add(new JLabel("User:"));
      toolbar.add(userField);
      toolbar.add(new JLabel("Pass:"));
      toolbar.add(passField);
      toolbar.add(resBox);
      toolbar.add(nlaCheck);
      toolbar.add(rfxCheck);
      toolbar.add(trustAllCheck);
      toolbar.add(new JLabel("Zoom:"));
      toolbar.add(zoomOutBtn);
      toolbar.add(zoomBox);
      toolbar.add(zoomInBtn);
      toolbar.add(hideLocalCursorCheck);
      toolbar.add(connectBtn);
      toolbar.add(mirrorBtn);
      toolbar.add(cadBtn);

      RdpPanel rdpPanel = new RdpPanel();
      JScrollPane scrollPane = new JScrollPane(rdpPanel);
      scrollPane.setBorder(BorderFactory.createEmptyBorder());

      JLabel statusLabel = new JLabel("Ready");
      JLabel statsLabel = new JLabel("0.0 FPS | Codec: -");
      JPanel statusBar = new JPanel(new BorderLayout(8, 0));
      statusBar.setBorder(BorderFactory.createEmptyBorder(3, 8, 3, 8));
      statusBar.add(statusLabel, BorderLayout.WEST);
      statusBar.add(statsLabel, BorderLayout.EAST);

      zoomBox.addActionListener(e -> {
        Object sel = zoomBox.getSelectedItem();
        if (sel == null) {
          return;
        }
        String text = sel.toString().trim();
        if ("Fit".equalsIgnoreCase(text)) {
          rdpPanel.setScaleToFit(true);
        } else {
          String num = text.endsWith("%") ? text.substring(0, text.length() - 1).trim() : text;
          try {
            double pct = Double.parseDouble(num);
            rdpPanel.setZoomFactor(pct / 100.0);
            String formatted = Math.round(rdpPanel.getZoomFactor() * 100.0) + "%";
            if (!formatted.equals(text)) {
              zoomBox.setSelectedItem(formatted);
            }
          } catch (NumberFormatException ignored) {
          }
        }
      });
      zoomOutBtn.addActionListener(e -> {
        rdpPanel.zoomOut();
        zoomBox.setSelectedItem(Math.round(rdpPanel.getZoomFactor() * 100.0) + "%");
      });
      zoomInBtn.addActionListener(e -> {
        rdpPanel.zoomIn();
        zoomBox.setSelectedItem(Math.round(rdpPanel.getZoomFactor() * 100.0) + "%");
      });
      hideLocalCursorCheck.addActionListener(
          e -> rdpPanel.setHideLocalCursor(hideLocalCursorCheck.isSelected()));
      cadBtn.addActionListener(e -> rdpPanel.sendCtrlAltDelete());

      rdpPanel.addSessionListener(
          new RdpSessionListener() {
            @Override
            public void onStateChanged(RdpSessionState oldState, RdpSessionState newState) {
              SwingUtilities.invokeLater(() -> {
                statusLabel.setText("State: " + newState);
                boolean active =
                    newState == RdpSessionState.CONNECTED
                        || newState == RdpSessionState.CONNECTING
                        || newState == RdpSessionState.AUTHENTICATING
                        || newState == RdpSessionState.NEGOTIATING;
                connectBtn.setText(active ? "Disconnect" : "Connect");
                cadBtn.setEnabled(newState == RdpSessionState.CONNECTED);
              });
            }

            @Override
            public void onStatsUpdated(RdpStats stats) {
              SwingUtilities.invokeLater(() ->
                  statsLabel.setText(
                      String.format(
                          "%.1f FPS | Codec: %s | RX: %.1f KB",
                          stats.framesPerSecond(),
                          stats.activeCodec(),
                          stats.bytesReceived() / 1024.0)));
            }

            @Override
            public void onError(String message, Throwable cause) {
              SwingUtilities.invokeLater(() -> statusLabel.setText("Error: " + message));
            }
          });

      connectBtn.addActionListener(e -> {
        RdpSessionState st = rdpPanel.getSessionState();
        if (st != RdpSessionState.DISCONNECTED && st != RdpSessionState.ERROR) {
          rdpPanel.disconnect();
          return;
        }
        String[] dims = ((String) resBox.getSelectedItem()).split("x");
        int w = Integer.parseInt(dims[0]);
        int h = Integer.parseInt(dims[1]);
        int port = Integer.parseInt(portField.getText().trim());

        RdpConnectionConfig.Builder builder =
            RdpConnectionConfig.builder(hostField.getText().trim())
                .port(port)
                .domain(domainField.getText().trim())
                .username(userField.getText().trim())
                .password(passField.getPassword())
                .desktopSize(w, h)
                .enableNla(nlaCheck.isSelected())
                .enableRfx(rfxCheck.isSelected());
        if (trustAllCheck.isSelected()) {
          builder.trustVerifier(TrustVerifier.trustAll());
        }
        RdpConnectionConfig cfg = builder.build();
        rdpPanel.connect(cfg);
        rdpPanel.requestFocusInWindow();
      });

      mirrorBtn.addActionListener(e ->
          showMirrorDialog(
              frame, rdpPanel, hostField, portField, userField, passField, nlaCheck, rfxCheck));

      frame.addWindowListener(
          new WindowAdapter() {
            @Override
            public void windowClosed(WindowEvent e) {
              rdpPanel.disconnect();
            }
          });

      frame.add(toolbar, BorderLayout.NORTH);
      frame.add(scrollPane, BorderLayout.CENTER);
      frame.add(statusBar, BorderLayout.SOUTH);
      frame.setSize(1340, 880);
      frame.setLocationRelativeTo(null);
      frame.setVisible(true);

      if (defaults.autoConnect() && !defaults.username().isBlank()) {
        connectBtn.doClick();
      }
    });
  }

  private static void showMirrorDialog(
      JFrame frame,
      RdpPanel rdpPanel,
      JTextField hostField,
      JTextField portField,
      JTextField userField,
      JPasswordField passField,
      JCheckBox nlaCheck,
      JCheckBox rfxCheck) {
    JTextArea xmlArea = new JTextArea(5, 48);
    xmlArea.setLineWrap(true);
    JPasswordField invPassField = new JPasswordField(new String(passField.getPassword()), 24);
    JTextField viewerNameField =
        new JTextField(userField.getText().isBlank() ? "Viewer" : userField.getText().trim(), 24);
    JTextField hostOverrideField = new JTextField("", 24);
    JTextField portOverrideField = new JTextField("", 10);

    JPanel form = new JPanel(new GridBagLayout());
    GridBagConstraints c = new GridBagConstraints();
    c.insets = new Insets(4, 4, 4, 4);
    c.anchor = GridBagConstraints.WEST;

    c.gridx = 0;
    c.gridy = 0;
    c.gridwidth = 2;
    form.add(new JLabel("Paste Desktop Mirror Invitation XML (<E><A .../></E>):"), c);
    c.gridy = 1;
    c.fill = GridBagConstraints.BOTH;
    c.weightx = 1.0;
    c.weighty = 1.0;
    form.add(new JScrollPane(xmlArea), c);

    c.fill = GridBagConstraints.HORIZONTAL;
    c.weighty = 0;
    c.gridwidth = 1;
    c.gridx = 0;
    c.gridy = 2;
    c.weightx = 0;
    form.add(new JLabel("Invitation Password:"), c);
    c.gridx = 1;
    c.weightx = 1.0;
    form.add(invPassField, c);

    c.gridx = 0;
    c.gridy = 3;
    c.weightx = 0;
    form.add(new JLabel("Viewer Name:"), c);
    c.gridx = 1;
    c.weightx = 1.0;
    form.add(viewerNameField, c);

    c.gridx = 0;
    c.gridy = 4;
    c.weightx = 0;
    form.add(new JLabel("Host Override (optional):"), c);
    c.gridx = 1;
    c.weightx = 1.0;
    form.add(hostOverrideField, c);

    c.gridx = 0;
    c.gridy = 5;
    c.weightx = 0;
    form.add(new JLabel("Port Override (optional):"), c);
    c.gridx = 1;
    c.weightx = 1.0;
    form.add(portOverrideField, c);

    int res =
        JOptionPane.showConfirmDialog(
            frame,
            form,
            "Connect to Desktop Mirror (IRDPSRAPISharingSession)",
            JOptionPane.OK_CANCEL_OPTION,
            JOptionPane.PLAIN_MESSAGE);
    if (res != JOptionPane.OK_OPTION) {
      return;
    }
    try {
      RaInvitation inv = RaInvitation.parse(xmlArea.getText());
      RdpConnectionConfig.Builder builder =
          RdpConnectionConfig.builder(inv)
              .username(viewerNameField.getText().trim())
              .password(invPassField.getPassword())
              .enableRfx(rfxCheck.isSelected());

      String hostOverride = hostOverrideField.getText().trim();
      if (!hostOverride.isEmpty()) {
        builder.host(hostOverride);
      }
      String portOverride = portOverrideField.getText().trim();
      if (!portOverride.isEmpty()) {
        builder.port(Integer.parseInt(portOverride));
      }
      RdpConnectionConfig cfg = builder.build();
      hostField.setText(cfg.host());
      portField.setText(Integer.toString(cfg.port()));
      nlaCheck.setSelected(false);

      RdpSessionState st = rdpPanel.getSessionState();
      if (st != RdpSessionState.DISCONNECTED && st != RdpSessionState.ERROR) {
        rdpPanel.disconnect();
      }
      rdpPanel.connect(cfg);
      rdpPanel.requestFocusInWindow();
    } catch (Exception ex) {
      JOptionPane.showMessageDialog(
          frame,
          "Invalid mirror invitation: " + ex.getMessage(),
          "Mirror Error",
          JOptionPane.ERROR_MESSAGE);
    }
  }
}

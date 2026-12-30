package io.github.comtel2000.javardpclient.swing;

import static org.junit.jupiter.api.Assertions.*;

import java.awt.Point;
import java.awt.Rectangle;
import java.awt.event.KeyEvent;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SwingPanelTest {

  @Test
  void keyMapperMapsStandardAndExtendedKeys() {
    RdpPanel dummy = new RdpPanel();
    KeyEvent enter =
        new KeyEvent(
            dummy,
            KeyEvent.KEY_PRESSED,
            0,
            0,
            KeyEvent.VK_ENTER,
            '\n',
            KeyEvent.KEY_LOCATION_STANDARD);
    SwingKeyMapper.Scancode scEnter = SwingKeyMapper.map(enter);
    assertNotNull(scEnter);
    assertEquals(0x1C, scEnter.code());
    assertFalse(scEnter.extended());

    KeyEvent numEnter =
        new KeyEvent(
            dummy,
            KeyEvent.KEY_PRESSED,
            0,
            0,
            KeyEvent.VK_ENTER,
            '\n',
            KeyEvent.KEY_LOCATION_NUMPAD);
    SwingKeyMapper.Scancode scNumEnter = SwingKeyMapper.map(numEnter);
    assertNotNull(scNumEnter);
    assertEquals(0x1C, scNumEnter.code());
    assertTrue(scNumEnter.extended());

    KeyEvent rightCtrl =
        new KeyEvent(
            dummy,
            KeyEvent.KEY_PRESSED,
            0,
            0,
            KeyEvent.VK_CONTROL,
            KeyEvent.CHAR_UNDEFINED,
            KeyEvent.KEY_LOCATION_RIGHT);
    SwingKeyMapper.Scancode scRightCtrl = SwingKeyMapper.map(rightCtrl);
    assertNotNull(scRightCtrl);
    assertEquals(0x1D, scRightCtrl.code());
    assertTrue(scRightCtrl.extended());
  }

  @Test
  void panelTargetRectAndCoordinateMapping() {
    // 16:9 desktop (1600x900) inside square 800x800 panel -> height=450, y offset=175
    Rectangle r = RdpPanel.computeTargetRect(800, 800, 1600, 900, true);
    assertEquals(new Rectangle(0, 175, 800, 450), r);

    RdpPanel panel = new RdpPanel();
    panel.setSize(1280, 800);
    Point center = panel.panelToRemote(640, 400);
    assertNotNull(center);
    assertEquals(640, center.x);
    assertEquals(400, center.y);
    assertTrue(panel.isHideLocalCursor());
    assertTrue(panel.isDrawRemoteCursor());
    panel.setHideLocalCursor(false);
    assertFalse(panel.isHideLocalCursor());

    // Explicit zoom factor mode (50% and 150%)
    Rectangle half = RdpPanel.computeTargetRect(1000, 1000, 1280, 800, false, 0.5);
    assertEquals(new Rectangle(180, 300, 640, 400), half);

    panel.setZoomFactor(1.5);
    assertFalse(panel.isScaleToFit());
    assertEquals(1.5, panel.getZoomFactor(), 0.001);
    assertEquals(new java.awt.Dimension(1920, 1200), panel.getPreferredSize());
    panel.setSize(1920, 1200);
    Point zoomedCenter = panel.panelToRemote(960, 600);
    assertNotNull(zoomedCenter);
    assertEquals(640, zoomedCenter.x);
    assertEquals(400, zoomedCenter.y);
  }

  @Test
  void desktopAppLoadsEnvLocalAndEnvOverrides(@TempDir Path tempDir) throws Exception {
    Path envFile = tempDir.resolve(".env.local");
    Files.writeString(
        envFile,
        """
        # comment
        RDP_HOST=127.0.0.1
        RDP_PORT=3390
        RDP_USER="alice"
        RDP_PASSWORD='secret'
        RDP_NLA=false
        """);

    RdpDesktopApp.LaunchDefaults d =
        RdpDesktopApp.loadDefaults(envFile, Map.of("RDP_RFX", "false", "RDP_PORT", "3395"));
    assertEquals("127.0.0.1", d.host());
    assertEquals(3395, d.port());
    assertEquals("alice", d.username());
    assertEquals("secret", d.password());
    assertFalse(d.enableNla());
    assertFalse(d.enableRfx());
  }
}

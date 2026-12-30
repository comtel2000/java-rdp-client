package io.github.comtel2000.javardpclient.swing;

import io.github.comtel2000.javardpclient.api.RdpClient;
import io.github.comtel2000.javardpclient.api.RdpConnectionConfig;
import io.github.comtel2000.javardpclient.api.RdpCursor;
import io.github.comtel2000.javardpclient.api.RdpSessionListener;
import io.github.comtel2000.javardpclient.api.RdpSessionState;
import io.github.comtel2000.javardpclient.api.RdpStats;
import io.github.comtel2000.javardpclient.graphics.Framebuffer;
import io.github.comtel2000.javardpclient.protocol.rdp.RdpInputEncoder;
import java.awt.Color;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GraphicsConfiguration;
import java.awt.Point;
import java.awt.Rectangle;
import java.awt.RenderingHints;
import java.awt.Toolkit;
import java.awt.event.FocusAdapter;
import java.awt.event.FocusEvent;
import java.awt.event.KeyAdapter;
import java.awt.event.KeyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.event.MouseWheelEvent;
import java.awt.image.BufferedImage;
import java.awt.image.VolatileImage;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.swing.JPanel;
import javax.swing.Scrollable;
import javax.swing.SwingUtilities;

/**
 * High-performance embeddable Java Swing RDP viewport component.
 *
 * <p>Uses a hardware-accelerated {@link VolatileImage} backing cache updated only on dirty
 * framebuffer rectangles, coalesced EDT repaints, and Fast-Path mouse/keyboard input.
 */
public class RdpPanel extends JPanel implements Scrollable {

  private static final long serialVersionUID = 1L;

  private final transient List<RdpSessionListener> externalListeners = new CopyOnWriteArrayList<>();
  private final AtomicBoolean repaintScheduled = new AtomicBoolean(false);

  private transient volatile RdpClient client;
  private volatile RdpSessionState sessionState = RdpSessionState.DISCONNECTED;
  private volatile String statusMessage = "Disconnected";
  private volatile boolean scaleToFit = true;
  private volatile double zoomFactor = 1.0;

  private transient VolatileImage vramCache;
  private int vramWidth;
  private int vramHeight;
  private boolean fullCacheRefreshNeeded = true;
  private boolean volatileDisabled;

  private int remoteWidth = 1280;
  private int remoteHeight = 800;

  private Cursor invisibleCursor;
  private final transient Map<Integer, Cursor> awtCursorCache = new HashMap<>();
  private boolean lastKeyUnmapped;
  private volatile boolean hideLocalCursor = true;
  private volatile boolean drawRemoteCursor = true;
  private transient volatile RdpCursor currentRemoteCursor;
  private volatile int mouseRemoteX = -1;
  private volatile int mouseRemoteY = -1;
  private volatile boolean mouseInsidePanel;

  @SuppressWarnings("this-escape")
  public RdpPanel() {
    setBackground(new Color(0x101820));
    setFocusable(true);
    setFocusTraversalKeysEnabled(false);
    setOpaque(true);
    installInputHandlers();
  }

  @SuppressWarnings("this-escape")
  public RdpPanel(RdpConnectionConfig config) {
    this();
    connect(config);
  }

  public void connect(RdpConnectionConfig config) {
    disconnect();
    this.remoteWidth = config.desktopWidth();
    this.remoteHeight = config.desktopHeight();
    this.fullCacheRefreshNeeded = true;
    revalidate();

    RdpClient newClient = new RdpClient(config);
    newClient.addListener(new InternalListener());
    for (RdpSessionListener l : externalListeners) {
      newClient.addListener(l);
    }
    this.client = newClient;
    newClient.connectAsync();
  }

  public void disconnect() {
    RdpClient existing = this.client;
    this.client = null;
    if (existing != null) {
      existing.disconnect();
    }
    releaseRenderResources();
  }

  @Override
  public void removeNotify() {
    super.removeNotify();
    releaseRenderResources();
  }

  private void releaseRenderResources() {
    currentRemoteCursor = null;
    awtCursorCache.clear();
    Runnable flushTask =
        () -> {
          if (vramCache != null) {
            vramCache.flush();
            vramCache = null;
            vramWidth = 0;
            vramHeight = 0;
          }
          fullCacheRefreshNeeded = true;
        };
    if (SwingUtilities.isEventDispatchThread()) {
      flushTask.run();
    } else {
      SwingUtilities.invokeLater(flushTask);
    }
  }

  public void sendCtrlAltDelete() {
    RdpClient c = this.client;
    if (c != null) {
      c.sendCtrlAltDelete();
    }
  }

  public void requestFullRefresh() {
    RdpClient c = this.client;
    if (c != null) {
      c.requestFullRefresh();
    }
  }

  public boolean isScaleToFit() {
    return scaleToFit;
  }

  public void setScaleToFit(boolean scaleToFit) {
    this.scaleToFit = scaleToFit;
    revalidate();
    repaint();
  }

  public double getZoomFactor() {
    return zoomFactor;
  }

  /**
   * Sets an explicit zoom factor (clamped to {@code 0.25..4.0}) and disables Fit-to-Window mode.
   */
  public void setZoomFactor(double zoomFactor) {
    double clamped = Math.max(0.25, Math.min(4.0, zoomFactor));
    this.zoomFactor = clamped;
    this.scaleToFit = false;
    revalidate();
    repaint();
  }

  public void zoomIn() {
    setZoomFactor(getEffectiveScale() * 1.25);
  }

  public void zoomOut() {
    setZoomFactor(getEffectiveScale() / 1.25);
  }

  public void resetZoom() {
    setZoomFactor(1.0);
  }

  public double getEffectiveScale() {
    if (!scaleToFit) {
      return zoomFactor;
    }
    if (getWidth() <= 0 || getHeight() <= 0 || remoteWidth <= 0 || remoteHeight <= 0) {
      return 1.0;
    }
    return Math.min((double) getWidth() / remoteWidth, (double) getHeight() / remoteHeight);
  }

  public boolean isHideLocalCursor() {
    return hideLocalCursor;
  }

  public void setHideLocalCursor(boolean hideLocalCursor) {
    this.hideLocalCursor = hideLocalCursor;
    SwingUtilities.invokeLater(() -> {
      updateLocalCursorVisibility();
      repaint();
    });
  }

  public boolean isDrawRemoteCursor() {
    return drawRemoteCursor;
  }

  public void setDrawRemoteCursor(boolean drawRemoteCursor) {
    this.drawRemoteCursor = drawRemoteCursor;
    SwingUtilities.invokeLater(this::repaint);
  }

  public void addSessionListener(RdpSessionListener listener) {
    if (listener != null) {
      externalListeners.add(listener);
      RdpClient c = this.client;
      if (c != null) {
        c.addListener(listener);
      }
    }
  }

  public void removeSessionListener(RdpSessionListener listener) {
    externalListeners.remove(listener);
    RdpClient c = this.client;
    if (c != null) {
      c.removeListener(listener);
    }
  }

  public RdpSessionState getSessionState() {
    return sessionState;
  }

  @Override
  public Dimension getPreferredSize() {
    if (scaleToFit) {
      return new Dimension(remoteWidth, remoteHeight);
    }
    int w = Math.max(1, (int) Math.round(remoteWidth * zoomFactor));
    int h = Math.max(1, (int) Math.round(remoteHeight * zoomFactor));
    return new Dimension(w, h);
  }

  @Override
  public Dimension getPreferredScrollableViewportSize() {
    return getPreferredSize();
  }

  @Override
  public int getScrollableUnitIncrement(Rectangle visibleRect, int orientation, int direction) {
    return 16;
  }

  @Override
  public int getScrollableBlockIncrement(Rectangle visibleRect, int orientation, int direction) {
    return 64;
  }

  @Override
  public boolean getScrollableTracksViewportWidth() {
    if (scaleToFit) {
      return true;
    }
    return getParent() != null && getParent().getWidth() > getPreferredSize().width;
  }

  @Override
  public boolean getScrollableTracksViewportHeight() {
    if (scaleToFit) {
      return true;
    }
    return getParent() != null && getParent().getHeight() > getPreferredSize().height;
  }

  /**
   * Maps a panel coordinate to remote desktop coordinates, returning {@code null} if outside the
   * rendered desktop area (e.g., letterbox bars).
   */
  public Point panelToRemote(int px, int py) {
    Rectangle target =
        computeTargetRect(
            getWidth(), getHeight(), remoteWidth, remoteHeight, scaleToFit, zoomFactor);
    if (target.width <= 0 || target.height <= 0) {
      return null;
    }
    if (px < target.x
        || py < target.y
        || px >= target.x + target.width
        || py >= target.y + target.height) {
      return null;
    }
    int rx = (int) (((long) (px - target.x) * remoteWidth) / target.width);
    int ry = (int) (((long) (py - target.y) * remoteHeight) / target.height);
    rx = Math.max(0, Math.min(remoteWidth - 1, rx));
    ry = Math.max(0, Math.min(remoteHeight - 1, ry));
    return new Point(rx, ry);
  }

  public static Rectangle computeTargetRect(
      int panelW, int panelH, int srcW, int srcH, boolean scaleToFit) {
    return computeTargetRect(panelW, panelH, srcW, srcH, scaleToFit, 1.0);
  }

  public static Rectangle computeTargetRect(
      int panelW, int panelH, int srcW, int srcH, boolean scaleToFit, double zoomFactor) {
    if (panelW <= 0 || panelH <= 0 || srcW <= 0 || srcH <= 0) {
      return new Rectangle(0, 0, 0, 0);
    }
    if (!scaleToFit) {
      double clampedZoom = Math.max(0.25, Math.min(4.0, zoomFactor));
      int drawW = Math.max(1, (int) Math.round(srcW * clampedZoom));
      int drawH = Math.max(1, (int) Math.round(srcH * clampedZoom));
      int x = Math.max(0, (panelW - drawW) / 2);
      int y = Math.max(0, (panelH - drawH) / 2);
      return new Rectangle(x, y, drawW, drawH);
    }
    double scale = Math.min((double) panelW / srcW, (double) panelH / srcH);
    int drawW = Math.max(1, (int) Math.round(srcW * scale));
    int drawH = Math.max(1, (int) Math.round(srcH * scale));
    int x = (panelW - drawW) / 2;
    int y = (panelH - drawH) / 2;
    return new Rectangle(x, y, drawW, drawH);
  }

  @Override
  protected void paintComponent(Graphics g) {
    super.paintComponent(g);
    Graphics2D g2 = (Graphics2D) g;
    RdpClient activeClient = this.client;

    if (activeClient == null || sessionState != RdpSessionState.CONNECTED) {
      drawStatusOverlay(g2);
      return;
    }

    Framebuffer fb = activeClient.framebuffer();
    BufferedImage backing;
    Rectangle dirty;
    int fbW;
    int fbH;
    synchronized (fb) {
      backing = fb.image();
      fbW = fb.width();
      fbH = fb.height();
      dirty = fb.consumeDirtyRegion();
    }

    if (!volatileDisabled) {
      ensureVolatileCache(fbW, fbH);
    }
    if (vramCache != null) {
      GraphicsConfiguration gc = getGraphicsConfiguration();
      int validation = gc != null ? vramCache.validate(gc) : VolatileImage.IMAGE_OK;
      if (validation == VolatileImage.IMAGE_INCOMPATIBLE) {
        vramCache.flush();
        vramCache = null;
        ensureVolatileCache(fbW, fbH);
        fullCacheRefreshNeeded = true;
      } else if (validation == VolatileImage.IMAGE_RESTORED) {
        fullCacheRefreshNeeded = true;
      }

      if (vramCache != null) {
        if (fullCacheRefreshNeeded) {
          dirty = new Rectangle(0, 0, fbW, fbH);
          fullCacheRefreshNeeded = false;
        }
        if (dirty != null && dirty.width > 0 && dirty.height > 0) {
          Graphics2D vg = vramCache.createGraphics();
          try {
            int x2 = Math.min(fbW, dirty.x + dirty.width);
            int y2 = Math.min(fbH, dirty.y + dirty.height);
            vg.drawImage(backing, dirty.x, dirty.y, x2, y2, dirty.x, dirty.y, x2, y2, null);
          } finally {
            vg.dispose();
          }
        }
        drawImageToPanel(g2, vramCache, fbW, fbH);
        if (!vramCache.contentsLost()) {
          return;
        }
      }
    }

    // Software fallback if VolatileImage is unavailable
    drawImageToPanel(g2, backing, fbW, fbH);
  }

  private void drawImageToPanel(Graphics2D g2, java.awt.Image img, int fbW, int fbH) {
    Rectangle dst = computeTargetRect(getWidth(), getHeight(), fbW, fbH, scaleToFit, zoomFactor);
    if (dst.width != fbW || dst.height != fbH) {
      g2.setRenderingHint(
          RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BILINEAR);
    }
    g2.drawImage(img, dst.x, dst.y, dst.x + dst.width, dst.y + dst.height, 0, 0, fbW, fbH, null);
    drawRemoteCursorOverlay(g2, dst, fbW, fbH);
  }

  private void drawRemoteCursorOverlay(Graphics2D g2, Rectangle dst, int fbW, int fbH) {
    if (!hideLocalCursor || !drawRemoteCursor || !mouseInsidePanel) {
      return;
    }
    RdpCursor cursor = this.currentRemoteCursor;
    int rx = this.mouseRemoteX;
    int ry = this.mouseRemoteY;
    if (cursor == null || cursor.hidden() || cursor.image() == null || rx < 0 || ry < 0) {
      return;
    }
    BufferedImage cImg = cursor.image();
    double sx = (double) dst.width / fbW;
    double sy = (double) dst.height / fbH;
    int cx = dst.x + (int) Math.round((rx - cursor.hotSpotX()) * sx);
    int cy = dst.y + (int) Math.round((ry - cursor.hotSpotY()) * sy);
    int cw = Math.max(1, (int) Math.round(cImg.getWidth() * sx));
    int ch = Math.max(1, (int) Math.round(cImg.getHeight() * sy));
    g2.drawImage(cImg, cx, cy, cw, ch, null);
  }

  private void ensureVolatileCache(int w, int h) {
    GraphicsConfiguration gc = getGraphicsConfiguration();
    if (gc == null || w <= 0 || h <= 0) {
      return;
    }
    if (vramCache == null || vramWidth != w || vramHeight != h) {
      if (vramCache != null) {
        vramCache.flush();
      }
      VolatileImage candidate = gc.createCompatibleVolatileImage(w, h);
      if (!candidate.getCapabilities().isAccelerated()) {
        // Avoid retaining a redundant 8+ MB software backup BufferedImage when unaccelerated
        candidate.flush();
        vramCache = null;
        vramWidth = 0;
        vramHeight = 0;
        volatileDisabled = true;
        return;
      }
      vramCache = candidate;
      vramWidth = w;
      vramHeight = h;
      fullCacheRefreshNeeded = true;
    }
  }

  private void drawStatusOverlay(Graphics2D g2) {
    g2.setRenderingHint(
        RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
    g2.setColor(new Color(0xCBD5E1));
    g2.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, 15));
    FontMetrics fm = g2.getFontMetrics();
    String msg = statusMessage != null ? statusMessage : sessionState.name();
    int x = Math.max(12, (getWidth() - fm.stringWidth(msg)) / 2);
    int y = Math.max(24, getHeight() / 2);
    g2.drawString(msg, x, y);
  }

  private void scheduleRepaint() {
    if (repaintScheduled.compareAndSet(false, true)) {
      SwingUtilities.invokeLater(() -> {
        repaintScheduled.set(false);
        repaint();
      });
    }
  }

  private void installInputHandlers() {
    MouseAdapter mouseAdapter =
        new MouseAdapter() {
          @Override
          public void mouseEntered(MouseEvent e) {
            mouseInsidePanel = true;
            updateLocalCursorVisibility();
          }

          @Override
          public void mouseExited(MouseEvent e) {
            mouseInsidePanel = false;
            if (hideLocalCursor && drawRemoteCursor) {
              repaint();
            }
          }

          @Override
          public void mousePressed(MouseEvent e) {
            requestFocusInWindow();
            mouseInsidePanel = true;
            updateLocalCursorVisibility();
            forwardMouse(e, true, false);
          }

          @Override
          public void mouseReleased(MouseEvent e) {
            forwardMouse(e, false, true);
          }

          @Override
          public void mouseMoved(MouseEvent e) {
            forwardMouseMove(e);
          }

          @Override
          public void mouseDragged(MouseEvent e) {
            forwardMouseMove(e);
          }

          @Override
          public void mouseWheelMoved(MouseWheelEvent e) {
            RdpClient c = client;
            Point pt = panelToRemote(e.getX(), e.getY());
            if (c == null || pt == null) {
              return;
            }
            int rot = e.getWheelRotation();
            if (rot == 0) {
              return;
            }
            int delta = Math.min(255, Math.abs(rot) * 120);
            int flags =
                e.isShiftDown() ? RdpInputEncoder.PTRFLAGS_HWHEEL : RdpInputEncoder.PTRFLAGS_WHEEL;
            if (rot > 0) {
              flags |= ((-delta) & 0x01FF);
            } else {
              flags |= (delta & 0x00FF);
            }
            c.sendMouseEvent(flags, pt.x, pt.y);
          }
        };
    addMouseListener(mouseAdapter);
    addMouseMotionListener(mouseAdapter);
    addMouseWheelListener(mouseAdapter);

    addFocusListener(
        new FocusAdapter() {
          @Override
          public void focusLost(FocusEvent e) {
            // Release common modifier keys so none remain stuck if focus leaves the panel
            RdpClient c = client;
            if (c != null) {
              c.sendScancode(0x2A, false, true); // LShift
              c.sendScancode(0x36, false, true); // RShift
              c.sendScancode(0x1D, false, true); // LCtrl
              c.sendScancode(0x38, false, true); // LAlt
            }
          }
        });

    addKeyListener(
        new KeyAdapter() {
          @Override
          public void keyPressed(KeyEvent e) {
            handleKey(e, false);
          }

          @Override
          public void keyReleased(KeyEvent e) {
            handleKey(e, true);
          }

          @Override
          public void keyTyped(KeyEvent e) {
            char ch = e.getKeyChar();
            if (ch == KeyEvent.CHAR_UNDEFINED || Character.isISOControl(ch)) {
              return;
            }
            boolean sendUnicode =
                lastKeyUnmapped
                    || (ch > 0x7F && !e.isControlDown() && (!e.isAltDown() || e.isAltGraphDown()));
            if (sendUnicode) {
              RdpClient c = client;
              if (c != null) {
                c.sendUnicodeKey(ch, false);
                c.sendUnicodeKey(ch, true);
              }
            }
          }
        });
  }

  private void forwardMouseMove(MouseEvent e) {
    RdpClient c = client;
    Point pt = panelToRemote(e.getX(), e.getY());
    if (pt != null) {
      mouseRemoteX = pt.x;
      mouseRemoteY = pt.y;
      if (c != null) {
        c.sendMouseEvent(RdpInputEncoder.PTRFLAGS_MOVE, pt.x, pt.y);
      }
      if (hideLocalCursor && drawRemoteCursor && sessionState == RdpSessionState.CONNECTED) {
        scheduleRepaint();
      }
    }
  }

  private void forwardMouse(MouseEvent e, boolean down, boolean up) {
    RdpClient c = client;
    Point pt = panelToRemote(e.getX(), e.getY());
    if (c == null || pt == null) {
      return;
    }
    int btn = e.getButton();
    if (btn == MouseEvent.BUTTON1 || btn == MouseEvent.BUTTON2 || btn == MouseEvent.BUTTON3) {
      int flag =
          switch (btn) {
            case MouseEvent.BUTTON1 -> RdpInputEncoder.PTRFLAGS_BUTTON1;
            case MouseEvent.BUTTON3 -> RdpInputEncoder.PTRFLAGS_BUTTON2; // RDP Button2 = Right
            case MouseEvent.BUTTON2 -> RdpInputEncoder.PTRFLAGS_BUTTON3; // RDP Button3 = Middle
            default -> 0;
          };
      if (down) {
        flag |= RdpInputEncoder.PTRFLAGS_DOWN;
      }
      c.sendMouseEvent(flag, pt.x, pt.y);
    } else if (btn == 4 || btn == 5) {
      int flag = (btn == 4) ? RdpInputEncoder.PTRXFLAGS_BUTTON1 : RdpInputEncoder.PTRXFLAGS_BUTTON2;
      if (down) {
        flag |= RdpInputEncoder.PTRXFLAGS_DOWN;
      }
      c.sendMouseXEvent(flag, pt.x, pt.y);
    }
  }

  private void handleKey(KeyEvent e, boolean release) {
    RdpClient c = client;
    if (c == null) {
      return;
    }
    SwingKeyMapper.Scancode sc = SwingKeyMapper.map(e);
    if (sc != null) {
      if (!release) {
        lastKeyUnmapped = false;
      }
      c.sendScancode(sc.code(), sc.extended(), release);
      e.consume();
    } else if (!release) {
      lastKeyUnmapped = true;
    }
  }

  private Cursor getInvisibleCursor() {
    if (invisibleCursor == null) {
      BufferedImage blank = new BufferedImage(16, 16, BufferedImage.TYPE_INT_ARGB);
      invisibleCursor =
          Toolkit.getDefaultToolkit().createCustomCursor(blank, new Point(0, 0), "rdp-hidden");
    }
    return invisibleCursor;
  }

  private void updateLocalCursorVisibility() {
    if (sessionState == RdpSessionState.CONNECTED && hideLocalCursor) {
      setCursor(getInvisibleCursor());
    } else if (sessionState != RdpSessionState.CONNECTED) {
      setCursor(Cursor.getDefaultCursor());
    } else {
      applyCursor(currentRemoteCursor != null ? currentRemoteCursor : RdpCursor.DEFAULT);
    }
  }

  private void applyCursor(RdpCursor cursor) {
    this.currentRemoteCursor = cursor;
    if (sessionState == RdpSessionState.CONNECTED && hideLocalCursor) {
      setCursor(getInvisibleCursor());
      if (drawRemoteCursor) {
        scheduleRepaint();
      }
      return;
    }
    if (cursor == null || cursor.systemDefault() || (!cursor.hidden() && cursor.image() == null)) {
      setCursor(Cursor.getDefaultCursor());
    } else if (cursor.hidden()) {
      setCursor(getInvisibleCursor());
    } else {
      Cursor custom = awtCursorCache.get(cursor.cacheIndex());
      if (custom == null) {
        custom =
            Toolkit.getDefaultToolkit()
                .createCustomCursor(
                    cursor.image(),
                    new Point(cursor.hotSpotX(), cursor.hotSpotY()),
                    "rdp-cursor-" + cursor.cacheIndex());
        if (awtCursorCache.size() < 64 && cursor.cacheIndex() >= 0) {
          awtCursorCache.put(cursor.cacheIndex(), custom);
        }
      }
      setCursor(custom);
    }
  }

  private final class InternalListener implements RdpSessionListener {
    @Override
    public void onStateChanged(RdpSessionState oldState, RdpSessionState newState) {
      sessionState = newState;
      statusMessage =
          switch (newState) {
            case CONNECTING -> "Connecting to RDP host...";
            case AUTHENTICATING -> "Authenticating (TLS / CredSSP NLA)...";
            case NEGOTIATING -> "Negotiating session capabilities...";
            case CONNECTED -> "Connected";
            case DISCONNECTING -> "Disconnecting...";
            case DISCONNECTED -> "Disconnected";
            case ERROR -> statusMessage;
          };
      SwingUtilities.invokeLater(() -> {
        if (newState == RdpSessionState.DISCONNECTED || newState == RdpSessionState.ERROR) {
          releaseRenderResources();
        } else {
          updateLocalCursorVisibility();
        }
        repaint();
      });
    }

    @Override
    public void onDesktopResize(int width, int height) {
      remoteWidth = width;
      remoteHeight = height;
      fullCacheRefreshNeeded = true;
      SwingUtilities.invokeLater(() -> {
        revalidate();
        repaint();
      });
    }

    @Override
    public void onFramebufferDirty(int x, int y, int width, int height) {
      scheduleRepaint();
    }

    @Override
    public void onCursorChanged(RdpCursor cursor) {
      SwingUtilities.invokeLater(() -> applyCursor(cursor));
    }

    @Override
    public void onCursorMoved(int x, int y) {
      mouseRemoteX = x;
      mouseRemoteY = y;
      if (hideLocalCursor && drawRemoteCursor && sessionState == RdpSessionState.CONNECTED) {
        scheduleRepaint();
      }
    }

    @Override
    public void onError(String message, Throwable cause) {
      statusMessage = "Connection error: " + message;
      SwingUtilities.invokeLater(() -> {
        releaseRenderResources();
        repaint();
      });
    }

    @Override
    public void onStatsUpdated(RdpStats stats) {
      // Forwarded to externalListeners directly by RdpClient
    }
  }
}

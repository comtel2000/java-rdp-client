package io.github.comtel2000.javardpclient.swing;

import java.awt.event.KeyEvent;
import java.util.HashMap;
import java.util.Map;

/**
 * Maps Java AWT {@link KeyEvent} virtual key codes and key locations to Windows PS/2 Set-1
 * scancodes (and extended {@code 0xE0} flags).
 */
public final class SwingKeyMapper {

  public record Scancode(int code, boolean extended) {}

  private static final Map<Integer, Scancode> KEY_MAP = new HashMap<>();

  static {
    // Function keys
    KEY_MAP.put(KeyEvent.VK_ESCAPE, new Scancode(0x01, false));
    KEY_MAP.put(KeyEvent.VK_F1, new Scancode(0x3B, false));
    KEY_MAP.put(KeyEvent.VK_F2, new Scancode(0x3C, false));
    KEY_MAP.put(KeyEvent.VK_F3, new Scancode(0x3D, false));
    KEY_MAP.put(KeyEvent.VK_F4, new Scancode(0x3E, false));
    KEY_MAP.put(KeyEvent.VK_F5, new Scancode(0x3F, false));
    KEY_MAP.put(KeyEvent.VK_F6, new Scancode(0x40, false));
    KEY_MAP.put(KeyEvent.VK_F7, new Scancode(0x41, false));
    KEY_MAP.put(KeyEvent.VK_F8, new Scancode(0x42, false));
    KEY_MAP.put(KeyEvent.VK_F9, new Scancode(0x43, false));
    KEY_MAP.put(KeyEvent.VK_F10, new Scancode(0x44, false));
    KEY_MAP.put(KeyEvent.VK_F11, new Scancode(0x57, false));
    KEY_MAP.put(KeyEvent.VK_F12, new Scancode(0x58, false));

    // Number row
    KEY_MAP.put(KeyEvent.VK_BACK_QUOTE, new Scancode(0x29, false));
    KEY_MAP.put(KeyEvent.VK_1, new Scancode(0x02, false));
    KEY_MAP.put(KeyEvent.VK_2, new Scancode(0x03, false));
    KEY_MAP.put(KeyEvent.VK_3, new Scancode(0x04, false));
    KEY_MAP.put(KeyEvent.VK_4, new Scancode(0x05, false));
    KEY_MAP.put(KeyEvent.VK_5, new Scancode(0x06, false));
    KEY_MAP.put(KeyEvent.VK_6, new Scancode(0x07, false));
    KEY_MAP.put(KeyEvent.VK_7, new Scancode(0x08, false));
    KEY_MAP.put(KeyEvent.VK_8, new Scancode(0x09, false));
    KEY_MAP.put(KeyEvent.VK_9, new Scancode(0x0A, false));
    KEY_MAP.put(KeyEvent.VK_0, new Scancode(0x0B, false));
    KEY_MAP.put(KeyEvent.VK_MINUS, new Scancode(0x0C, false));
    KEY_MAP.put(KeyEvent.VK_EQUALS, new Scancode(0x0D, false));
    KEY_MAP.put(KeyEvent.VK_BACK_SPACE, new Scancode(0x0E, false));

    // Letters (QWERTY physical scancodes)
    KEY_MAP.put(KeyEvent.VK_TAB, new Scancode(0x0F, false));
    KEY_MAP.put(KeyEvent.VK_Q, new Scancode(0x10, false));
    KEY_MAP.put(KeyEvent.VK_W, new Scancode(0x11, false));
    KEY_MAP.put(KeyEvent.VK_E, new Scancode(0x12, false));
    KEY_MAP.put(KeyEvent.VK_R, new Scancode(0x13, false));
    KEY_MAP.put(KeyEvent.VK_T, new Scancode(0x14, false));
    KEY_MAP.put(KeyEvent.VK_Y, new Scancode(0x15, false));
    KEY_MAP.put(KeyEvent.VK_U, new Scancode(0x16, false));
    KEY_MAP.put(KeyEvent.VK_I, new Scancode(0x17, false));
    KEY_MAP.put(KeyEvent.VK_O, new Scancode(0x18, false));
    KEY_MAP.put(KeyEvent.VK_P, new Scancode(0x19, false));
    KEY_MAP.put(KeyEvent.VK_OPEN_BRACKET, new Scancode(0x1A, false));
    KEY_MAP.put(KeyEvent.VK_CLOSE_BRACKET, new Scancode(0x1B, false));
    KEY_MAP.put(KeyEvent.VK_ENTER, new Scancode(0x1C, false));

    KEY_MAP.put(KeyEvent.VK_CAPS_LOCK, new Scancode(0x3A, false));
    KEY_MAP.put(KeyEvent.VK_A, new Scancode(0x1E, false));
    KEY_MAP.put(KeyEvent.VK_S, new Scancode(0x1F, false));
    KEY_MAP.put(KeyEvent.VK_D, new Scancode(0x20, false));
    KEY_MAP.put(KeyEvent.VK_F, new Scancode(0x21, false));
    KEY_MAP.put(KeyEvent.VK_G, new Scancode(0x22, false));
    KEY_MAP.put(KeyEvent.VK_H, new Scancode(0x23, false));
    KEY_MAP.put(KeyEvent.VK_J, new Scancode(0x24, false));
    KEY_MAP.put(KeyEvent.VK_K, new Scancode(0x25, false));
    KEY_MAP.put(KeyEvent.VK_L, new Scancode(0x26, false));
    KEY_MAP.put(KeyEvent.VK_SEMICOLON, new Scancode(0x27, false));
    KEY_MAP.put(KeyEvent.VK_QUOTE, new Scancode(0x28, false));
    KEY_MAP.put(KeyEvent.VK_BACK_SLASH, new Scancode(0x2B, false));

    KEY_MAP.put(KeyEvent.VK_Z, new Scancode(0x2C, false));
    KEY_MAP.put(KeyEvent.VK_X, new Scancode(0x2D, false));
    KEY_MAP.put(KeyEvent.VK_C, new Scancode(0x2E, false));
    KEY_MAP.put(KeyEvent.VK_V, new Scancode(0x2F, false));
    KEY_MAP.put(KeyEvent.VK_B, new Scancode(0x30, false));
    KEY_MAP.put(KeyEvent.VK_N, new Scancode(0x31, false));
    KEY_MAP.put(KeyEvent.VK_M, new Scancode(0x32, false));
    KEY_MAP.put(KeyEvent.VK_COMMA, new Scancode(0x33, false));
    KEY_MAP.put(KeyEvent.VK_PERIOD, new Scancode(0x34, false));
    KEY_MAP.put(KeyEvent.VK_SLASH, new Scancode(0x35, false));
    KEY_MAP.put(KeyEvent.VK_SPACE, new Scancode(0x39, false));

    // Navigation & extended keys
    KEY_MAP.put(KeyEvent.VK_PRINTSCREEN, new Scancode(0x37, true));
    KEY_MAP.put(KeyEvent.VK_SCROLL_LOCK, new Scancode(0x46, false));
    KEY_MAP.put(KeyEvent.VK_INSERT, new Scancode(0x52, true));
    KEY_MAP.put(KeyEvent.VK_DELETE, new Scancode(0x53, true));
    KEY_MAP.put(KeyEvent.VK_HOME, new Scancode(0x47, true));
    KEY_MAP.put(KeyEvent.VK_END, new Scancode(0x4F, true));
    KEY_MAP.put(KeyEvent.VK_PAGE_UP, new Scancode(0x49, true));
    KEY_MAP.put(KeyEvent.VK_PAGE_DOWN, new Scancode(0x51, true));
    KEY_MAP.put(KeyEvent.VK_UP, new Scancode(0x48, true));
    KEY_MAP.put(KeyEvent.VK_DOWN, new Scancode(0x50, true));
    KEY_MAP.put(KeyEvent.VK_LEFT, new Scancode(0x4B, true));
    KEY_MAP.put(KeyEvent.VK_RIGHT, new Scancode(0x4D, true));
    KEY_MAP.put(KeyEvent.VK_CONTEXT_MENU, new Scancode(0x5D, true));

    // Numpad
    KEY_MAP.put(KeyEvent.VK_NUM_LOCK, new Scancode(0x45, false));
    KEY_MAP.put(KeyEvent.VK_DIVIDE, new Scancode(0x35, true));
    KEY_MAP.put(KeyEvent.VK_MULTIPLY, new Scancode(0x37, false));
    KEY_MAP.put(KeyEvent.VK_SUBTRACT, new Scancode(0x4A, false));
    KEY_MAP.put(KeyEvent.VK_ADD, new Scancode(0x4E, false));
    KEY_MAP.put(KeyEvent.VK_DECIMAL, new Scancode(0x53, false));
    KEY_MAP.put(KeyEvent.VK_NUMPAD0, new Scancode(0x52, false));
    KEY_MAP.put(KeyEvent.VK_NUMPAD1, new Scancode(0x4F, false));
    KEY_MAP.put(KeyEvent.VK_NUMPAD2, new Scancode(0x50, false));
    KEY_MAP.put(KeyEvent.VK_NUMPAD3, new Scancode(0x51, false));
    KEY_MAP.put(KeyEvent.VK_NUMPAD4, new Scancode(0x4B, false));
    KEY_MAP.put(KeyEvent.VK_NUMPAD5, new Scancode(0x4C, false));
    KEY_MAP.put(KeyEvent.VK_NUMPAD6, new Scancode(0x4D, false));
    KEY_MAP.put(KeyEvent.VK_NUMPAD7, new Scancode(0x47, false));
    KEY_MAP.put(KeyEvent.VK_NUMPAD8, new Scancode(0x48, false));
    KEY_MAP.put(KeyEvent.VK_NUMPAD9, new Scancode(0x49, false));
  }

  private SwingKeyMapper() {}

  public static Scancode map(KeyEvent e) {
    int code = e.getKeyCode();
    int loc = e.getKeyLocation();
    return switch (code) {
      case KeyEvent.VK_SHIFT ->
          new Scancode(loc == KeyEvent.KEY_LOCATION_RIGHT ? 0x36 : 0x2A, false);
      case KeyEvent.VK_CONTROL -> new Scancode(0x1D, loc == KeyEvent.KEY_LOCATION_RIGHT);
      case KeyEvent.VK_ALT -> new Scancode(0x38, loc == KeyEvent.KEY_LOCATION_RIGHT);
      case KeyEvent.VK_ALT_GRAPH -> new Scancode(0x38, true);
      case KeyEvent.VK_WINDOWS ->
          new Scancode(loc == KeyEvent.KEY_LOCATION_RIGHT ? 0x5C : 0x5B, true);
      case KeyEvent.VK_ENTER -> new Scancode(0x1C, loc == KeyEvent.KEY_LOCATION_NUMPAD);
      default -> KEY_MAP.get(code);
    };
  }
}

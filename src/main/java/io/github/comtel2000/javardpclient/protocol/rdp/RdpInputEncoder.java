package io.github.comtel2000.javardpclient.protocol.rdp;

import io.github.comtel2000.javardpclient.protocol.io.ByteWriter;

/** Encodes MS-RDPBCGR Fast-Path Input PDUs for low-latency keyboard and mouse forwarding. */
public final class RdpInputEncoder {

  public static final int FASTPATH_INPUT_EVENT_SCANCODE = 0;
  public static final int FASTPATH_INPUT_EVENT_MOUSE = 1;
  public static final int FASTPATH_INPUT_EVENT_MOUSEX = 2;
  public static final int FASTPATH_INPUT_EVENT_SYNC = 3;
  public static final int FASTPATH_INPUT_EVENT_UNICODE = 4;

  public static final int KBD_RELEASE = 0x01;
  public static final int KBD_EXTENDED = 0x02;
  public static final int KBD_EXTENDED1 = 0x04;

  public static final int PTRFLAGS_HWHEEL = 0x0400;
  public static final int PTRFLAGS_WHEEL = 0x0200;
  public static final int PTRFLAGS_WHEEL_NEGATIVE = 0x0100;
  public static final int PTRFLAGS_MOVE = 0x0800;
  public static final int PTRFLAGS_DOWN = 0x8000;
  public static final int PTRFLAGS_BUTTON1 = 0x1000; // Left
  public static final int PTRFLAGS_BUTTON2 = 0x2000; // Right
  public static final int PTRFLAGS_BUTTON3 = 0x4000; // Middle

  public static final int PTRXFLAGS_DOWN = 0x8000;
  public static final int PTRXFLAGS_BUTTON1 = 0x0001; // XButton1 (Back)
  public static final int PTRXFLAGS_BUTTON2 = 0x0002; // XButton2 (Forward)

  private RdpInputEncoder() {}

  public static byte[] encodeMouse(int pointerFlags, int x, int y) {
    // Total length: 1 (fpInputHeader) + 1 (length1) + 1 (eventHeader) + 6 (pointerFlags, x, y) = 9
    // bytes
    ByteWriter w = new ByteWriter(9);
    w.writeU8((1 << 2)); // action=0 (FASTPATH), numEvents=1, flags=0
    w.writeU8(9); // length1 (< 128)
    w.writeU8(FASTPATH_INPUT_EVENT_MOUSE << 5);
    w.writeU16LE(pointerFlags);
    w.writeU16LE(Math.max(0, x));
    w.writeU16LE(Math.max(0, y));
    return w.toByteArray();
  }

  public static byte[] encodeMouseX(int pointerFlags, int x, int y) {
    ByteWriter w = new ByteWriter(9);
    w.writeU8((1 << 2));
    w.writeU8(9);
    w.writeU8(FASTPATH_INPUT_EVENT_MOUSEX << 5);
    w.writeU16LE(pointerFlags);
    w.writeU16LE(Math.max(0, x));
    w.writeU16LE(Math.max(0, y));
    return w.toByteArray();
  }

  public static byte[] encodeScancode(int scancode, boolean extended, boolean release) {
    int eventFlags = (release ? KBD_RELEASE : 0) | (extended ? KBD_EXTENDED : 0);
    // Total length: 1 (fpHeader) + 1 (length1) + 1 (eventHeader) + 1 (keyCode) = 4 bytes
    return new byte[] {
      (byte) (1 << 2),
      4,
      (byte) ((FASTPATH_INPUT_EVENT_SCANCODE << 5) | (eventFlags & 0x1F)),
      (byte) (scancode & 0xFF)
    };
  }

  public static byte[] encodeUnicode(char ch, boolean release) {
    int eventFlags = release ? KBD_RELEASE : 0;
    ByteWriter w = new ByteWriter(5);
    w.writeU8(1 << 2);
    w.writeU8(5);
    w.writeU8((FASTPATH_INPUT_EVENT_UNICODE << 5) | (eventFlags & 0x1F));
    w.writeU16LE(ch);
    return w.toByteArray();
  }

  public static byte[] encodeSync(boolean scrollLock, boolean numLock, boolean capsLock) {
    int flags = (scrollLock ? 0x01 : 0) | (numLock ? 0x02 : 0) | (capsLock ? 0x04 : 0);
    return new byte[] {
      (byte) (1 << 2), 3, (byte) ((FASTPATH_INPUT_EVENT_SYNC << 5) | (flags & 0x1F))
    };
  }

  /** Encodes Ctrl+Alt+Delete sequence as a single batched Fast-Path Input PDU. */
  public static byte[] encodeCtrlAltDelete() {
    // 6 events: Ctrl down, Alt down, Del down, Del up, Alt up, Ctrl up
    ByteWriter w = new ByteWriter(16);
    w.writeU8(6 << 2);
    w.writeU8(14); // 2 + 6*2
    writeScancodeEvent(w, 0x1D, false, false); // LCtrl down
    writeScancodeEvent(w, 0x38, false, false); // LAlt down
    writeScancodeEvent(w, 0x53, true, false); // Delete down
    writeScancodeEvent(w, 0x53, true, true); // Delete up
    writeScancodeEvent(w, 0x38, false, true); // LAlt up
    writeScancodeEvent(w, 0x1D, false, true); // LCtrl up
    return w.toByteArray();
  }

  private static void writeScancodeEvent(
      ByteWriter w, int scancode, boolean extended, boolean release) {
    int flags = (release ? KBD_RELEASE : 0) | (extended ? KBD_EXTENDED : 0);
    w.writeU8((FASTPATH_INPUT_EVENT_SCANCODE << 5) | (flags & 0x1F));
    w.writeU8(scancode);
  }
}

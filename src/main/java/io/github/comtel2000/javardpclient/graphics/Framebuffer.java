package io.github.comtel2000.javardpclient.graphics;

import java.awt.Rectangle;
import java.awt.image.BufferedImage;
import java.awt.image.DataBufferInt;
import java.util.Arrays;

/**
 * High-performance ARGB/RGB integer framebuffer with coalesced dirty-region tracking. Backed
 * directly by a {@link BufferedImage} {@link DataBufferInt} so Swing can upload only changed
 * regions to a hardware-accelerated {@code VolatileImage}.
 */
public final class Framebuffer {

  public static final int MAX_WIDTH = 8192;
  public static final int MAX_HEIGHT = 8192;
  public static final int MAX_PIXELS = 33_554_432;

  private int width;
  private int height;
  private BufferedImage image;
  private int[] pixels;

  private final Object dirtyLock = new Object();
  private boolean dirty;
  private int dirtyMinX;
  private int dirtyMinY;
  private int dirtyMaxX;
  private int dirtyMaxY;

  public Framebuffer(int width, int height) {
    resize(width, height);
  }

  public synchronized void resize(int newWidth, int newHeight) {
    validateDimensions(newWidth, newHeight);
    if (this.width == newWidth && this.height == newHeight && this.image != null) {
      return;
    }
    this.width = newWidth;
    this.height = newHeight;
    this.image = new BufferedImage(newWidth, newHeight, BufferedImage.TYPE_INT_RGB);
    this.pixels = ((DataBufferInt) image.getRaster().getDataBuffer()).getData();
    Arrays.fill(this.pixels, 0xFF101820);
    markDirty(0, 0, newWidth, newHeight);
  }

  public static void validateDimensions(int width, int height) {
    if (width <= 0 || height <= 0) {
      throw new IllegalArgumentException("Invalid framebuffer dimensions: " + width + "x" + height);
    }
    long pixelCount = (long) width * height;
    if (width > MAX_WIDTH || height > MAX_HEIGHT || pixelCount > MAX_PIXELS) {
      throw new IllegalArgumentException(
          "Framebuffer dimensions exceed limits: " + width + "x" + height);
    }
  }

  public synchronized int width() {
    return width;
  }

  public synchronized int height() {
    return height;
  }

  /**
   * Returns the backing {@link BufferedImage}. Access during painting should be coordinated with
   * {@link #consumeDirtyRegion()} or synchronized on this instance if resizing may occur
   * concurrently.
   */
  public synchronized BufferedImage image() {
    return image;
  }

  public synchronized int[] pixels() {
    return pixels;
  }

  /** Copies a rectangular RGB pixel block into the framebuffer. */
  public synchronized void blit(
      int dstX, int dstY, int w, int h, int[] src, int srcOffset, int srcStride) {
    if (w <= 0 || h <= 0) {
      return;
    }
    int x0 = Math.max(0, dstX);
    int y0 = Math.max(0, dstY);
    int x1 = Math.min(width, dstX + w);
    int y1 = Math.min(height, dstY + h);
    if (x0 >= x1 || y0 >= y1) {
      return;
    }
    int copyW = x1 - x0;
    int skipLeft = x0 - dstX;
    int skipTop = y0 - dstY;
    int srcPos = srcOffset + skipTop * srcStride + skipLeft;
    int dstPos = y0 * width + x0;
    for (int row = y0; row < y1; row++) {
      System.arraycopy(src, srcPos, pixels, dstPos, copyW);
      srcPos += srcStride;
      dstPos += width;
    }
    markDirty(x0, y0, copyW, y1 - y0);
  }

  /** Fills a rectangle with a solid 24-bit RGB color (0x00RRGGBB or 0xFFRRGGBB). */
  public synchronized void fillRect(int dstX, int dstY, int w, int h, int rgb) {
    int x0 = Math.max(0, dstX);
    int y0 = Math.max(0, dstY);
    int x1 = Math.min(width, dstX + w);
    int y1 = Math.min(height, dstY + h);
    if (x0 >= x1 || y0 >= y1) {
      return;
    }
    int color = rgb | 0xFF000000;
    for (int row = y0; row < y1; row++) {
      int rowStart = row * width;
      Arrays.fill(pixels, rowStart + x0, rowStart + x1, color);
    }
    markDirty(x0, y0, x1 - x0, y1 - y0);
  }

  /** Screen-to-screen rectangle copy (handles overlapping regions safely). */
  public synchronized void copyRect(int srcX, int srcY, int dstX, int dstY, int w, int h) {
    if (w <= 0 || h <= 0) {
      return;
    }
    // Clip against both source and destination bounds
    int clipLeft = Math.max(0, Math.max(-srcX, -dstX));
    int clipTop = Math.max(0, Math.max(-srcY, -dstY));
    int clipRight = Math.min(w, Math.min(width - srcX, width - dstX));
    int clipBottom = Math.min(h, Math.min(height - srcY, height - dstY));
    int copyW = clipRight - clipLeft;
    int copyH = clipBottom - clipTop;
    if (copyW <= 0 || copyH <= 0) {
      return;
    }
    int sx = srcX + clipLeft;
    int sy = srcY + clipTop;
    int dx = dstX + clipLeft;
    int dy = dstY + clipTop;

    if (dy < sy) {
      for (int row = 0; row < copyH; row++) {
        System.arraycopy(pixels, (sy + row) * width + sx, pixels, (dy + row) * width + dx, copyW);
      }
    } else if (dy > sy) {
      for (int row = copyH - 1; row >= 0; row--) {
        System.arraycopy(pixels, (sy + row) * width + sx, pixels, (dy + row) * width + dx, copyW);
      }
    } else {
      // Same scanline: System.arraycopy handles overlapping regions in the same array safely
      for (int row = 0; row < copyH; row++) {
        System.arraycopy(pixels, (sy + row) * width + sx, pixels, (dy + row) * width + dx, copyW);
      }
    }
    markDirty(dx, dy, copyW, copyH);
  }

  /** Marks a region dirty without acquiring the outer pixel lock. */
  public void markDirty(int x, int y, int w, int h) {
    if (w <= 0 || h <= 0) {
      return;
    }
    int x0 = Math.max(0, x);
    int y0 = Math.max(0, y);
    int x1 = Math.min(width, x + w);
    int y1 = Math.min(height, y + h);
    if (x0 >= x1 || y0 >= y1) {
      return;
    }
    synchronized (dirtyLock) {
      if (!dirty) {
        dirty = true;
        dirtyMinX = x0;
        dirtyMinY = y0;
        dirtyMaxX = x1;
        dirtyMaxY = y1;
      } else {
        dirtyMinX = Math.min(dirtyMinX, x0);
        dirtyMinY = Math.min(dirtyMinY, y0);
        dirtyMaxX = Math.max(dirtyMaxX, x1);
        dirtyMaxY = Math.max(dirtyMaxY, y1);
      }
    }
  }

  /**
   * Atomically consumes and returns the coalesced dirty bounding rectangle, or {@code null} if
   * clean.
   */
  public Rectangle consumeDirtyRegion() {
    synchronized (dirtyLock) {
      if (!dirty) {
        return null;
      }
      Rectangle rect =
          new Rectangle(dirtyMinX, dirtyMinY, dirtyMaxX - dirtyMinX, dirtyMaxY - dirtyMinY);
      dirty = false;
      return rect;
    }
  }
}

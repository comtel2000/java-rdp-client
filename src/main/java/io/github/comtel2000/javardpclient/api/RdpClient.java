package io.github.comtel2000.javardpclient.api;

import io.github.comtel2000.javardpclient.codec.NsCodecDecoder;
import io.github.comtel2000.javardpclient.codec.PointerDecoder;
import io.github.comtel2000.javardpclient.codec.RemoteFxDecoder;
import io.github.comtel2000.javardpclient.codec.RleBitmapDecoder;
import io.github.comtel2000.javardpclient.graphics.Framebuffer;
import io.github.comtel2000.javardpclient.protocol.crypto.CredSspClient;
import io.github.comtel2000.javardpclient.protocol.io.ByteReader;
import io.github.comtel2000.javardpclient.protocol.io.ByteWriter;
import io.github.comtel2000.javardpclient.protocol.io.TpktTransport;
import io.github.comtel2000.javardpclient.protocol.mcs.GccConference;
import io.github.comtel2000.javardpclient.protocol.mcs.McsCodec;
import io.github.comtel2000.javardpclient.protocol.ra.EncomspCodec;
import io.github.comtel2000.javardpclient.protocol.rdp.RdpCapabilities;
import io.github.comtel2000.javardpclient.protocol.rdp.RdpConstants;
import io.github.comtel2000.javardpclient.protocol.rdp.RdpInputEncoder;
import io.github.comtel2000.javardpclient.protocol.rdp.RdpPdus;
import io.github.comtel2000.javardpclient.protocol.x224.X224Codec;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.security.SecureRandom;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Pure Java 21 Windows RDP client session engine. Manages connection setup, TLS/CredSSP (NLA)
 * authentication, MCS/GCC negotiation, Fast-Path output decoding (Raw, RLE, Planar, NSCodec,
 * RemoteFX), and Fast-Path input.
 */
public final class RdpClient implements AutoCloseable {

  private final RdpConnectionConfig config;
  private final Framebuffer framebuffer;
  private final List<RdpSessionListener> listeners = new CopyOnWriteArrayList<>();

  private final RleBitmapDecoder rleDecoder = new RleBitmapDecoder();
  private final NsCodecDecoder nsDecoder = new NsCodecDecoder();
  private final RemoteFxDecoder rfxDecoder = new RemoteFxDecoder();
  private final Map<Integer, RdpCursor> cursorCache =
      new LinkedHashMap<>(32, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<Integer, RdpCursor> eldest) {
          return size() > RdpCapabilities.POINTER_CACHE_SIZE;
        }
      };

  private volatile RdpSessionState state = RdpSessionState.DISCONNECTED;
  private int encomspChannelId = -1;
  private volatile TpktTransport transport;
  private volatile int userChannelId;
  private volatile int ioChannelId = 1003;
  private volatile long shareId;
  private volatile boolean demandActiveReceived;
  private volatile boolean frameAckEnabled;

  private final AtomicBoolean running = new AtomicBoolean(false);
  private final AtomicLong sessionGeneration = new AtomicLong();
  private final Object sessionLifecycleLock = new Object();
  private Thread ioThread;

  // Fast-path fragmentation reassembly
  private final ByteWriter fragmentBuffer = new ByteWriter(65536);
  private int fragmentUpdateCode = -1;
  private static final int UPDATE_DIMENSION_MARGIN = 64;

  // Telemetry
  private final AtomicLong framesDecoded = new AtomicLong();
  private final AtomicLong bitmapUpdates = new AtomicLong();
  private volatile String activeCodec = "Negotiating";
  private long lastStatsTimeNs = System.nanoTime();
  private long lastStatsFrames = 0;

  public RdpClient(RdpConnectionConfig config) {
    this.config = config;
    Framebuffer.validateDimensions(config.desktopWidth(), config.desktopHeight());
    this.framebuffer = new Framebuffer(config.desktopWidth(), config.desktopHeight());
  }

  public RdpConnectionConfig config() {
    return config;
  }

  public Framebuffer framebuffer() {
    return framebuffer;
  }

  public RdpSessionState state() {
    return state;
  }

  public void addListener(RdpSessionListener listener) {
    if (listener != null) {
      listeners.add(listener);
    }
  }

  public void removeListener(RdpSessionListener listener) {
    listeners.remove(listener);
  }

  /** Connects asynchronously on a dedicated high-priority reader/decoder thread. */
  public void connectAsync() {
    synchronized (sessionLifecycleLock) {
      if (!running.compareAndSet(false, true)) {
        return;
      }
      long generation = sessionGeneration.incrementAndGet();
      fragmentBuffer.reset();
      fragmentUpdateCode = -1;
      Thread t = new Thread(() -> runSession(generation), "java-rdp-io-" + config.host());
      t.setDaemon(true);
      t.setPriority(Thread.NORM_PRIORITY + 1);
      this.ioThread = t;
      t.start();
    }
  }

  /** Disconnects the active RDP session cleanly. */
  public void disconnect() {
    TpktTransport tr;
    boolean wasRunning;
    long disconnectGen;
    RdpSessionState disconnectingFrom = null;
    synchronized (sessionLifecycleLock) {
      disconnectGen = sessionGeneration.incrementAndGet();
      wasRunning = running.getAndSet(false);
      tr = this.transport;
      this.transport = null;
      synchronized (cursorCache) {
        cursorCache.clear();
      }
      fragmentBuffer.reset();
      fragmentUpdateCode = -1;
      if ((wasRunning || tr != null) && this.state != RdpSessionState.DISCONNECTING) {
        disconnectingFrom = this.state;
        this.state = RdpSessionState.DISCONNECTING;
      }
    }
    if (disconnectingFrom != null) {
      notifyStateChanged(disconnectingFrom, RdpSessionState.DISCONNECTING);
    }
    if (tr != null) {
      try {
        tr.close();
      } catch (IOException ignored) {
      }
    }
    RdpSessionState disconnectedFrom = transitionState(disconnectGen, RdpSessionState.DISCONNECTED);
    if (disconnectedFrom != null) {
      notifyStateChanged(disconnectedFrom, RdpSessionState.DISCONNECTED);
      for (RdpSessionListener l : listeners) {
        l.onDisconnected("Disconnected by client");
      }
    }
  }

  public void sendMouseEvent(int pointerFlags, int x, int y) {
    if (state != RdpSessionState.CONNECTED || transport == null) {
      return;
    }
    sendFastPathInput(RdpInputEncoder.encodeMouse(pointerFlags, x, y));
  }

  public void sendMouseXEvent(int pointerFlags, int x, int y) {
    if (state != RdpSessionState.CONNECTED || transport == null) {
      return;
    }
    sendFastPathInput(RdpInputEncoder.encodeMouseX(pointerFlags, x, y));
  }

  public void sendScancode(int scancode, boolean extended, boolean release) {
    if (state != RdpSessionState.CONNECTED || transport == null) {
      return;
    }
    sendFastPathInput(RdpInputEncoder.encodeScancode(scancode, extended, release));
  }

  public void sendUnicodeKey(char ch, boolean release) {
    if (state != RdpSessionState.CONNECTED || transport == null) {
      return;
    }
    sendFastPathInput(RdpInputEncoder.encodeUnicode(ch, release));
  }

  public void sendCtrlAltDelete() {
    if (state != RdpSessionState.CONNECTED || transport == null) {
      return;
    }
    sendFastPathInput(RdpInputEncoder.encodeCtrlAltDelete());
  }

  public void requestFullRefresh() {
    TpktTransport tr = this.transport;
    if (state != RdpSessionState.CONNECTED || tr == null) {
      return;
    }
    try {
      byte[] pdu =
          RdpPdus.buildRefreshRectPdu(
              userChannelId, shareId, framebuffer.width(), framebuffer.height());
      sendMcsData(tr, ioChannelId, pdu);
    } catch (IOException ignored) {
    }
  }

  private void sendFastPathInput(byte[] packet) {
    TpktTransport tr;
    long gen;
    synchronized (sessionLifecycleLock) {
      tr = this.transport;
      gen = sessionGeneration.get();
      if (state != RdpSessionState.CONNECTED || tr == null || !running.get()) {
        return;
      }
    }
    try {
      tr.writeRawPacket(packet);
    } catch (IOException e) {
      boolean reportError;
      synchronized (sessionLifecycleLock) {
        reportError = this.transport == tr && isCurrentSession(gen);
      }
      if (reportError) {
        handleFatalError(gen, "Input send failed: " + e.getMessage(), e);
      }
    }
  }

  private boolean isCurrentSession(long generation) {
    return running.get() && sessionGeneration.get() == generation;
  }

  long currentGeneration() {
    return sessionGeneration.get();
  }

  private void runSession(long generation) {
    TpktTransport tr = null;
    try {
      if (!isCurrentSession(generation)) {
        return;
      }
      setState(generation, RdpSessionState.CONNECTING);
      tr = new TpktTransport(config.host(), config.port());
      boolean registered;
      synchronized (sessionLifecycleLock) {
        registered = isCurrentSession(generation);
        if (registered) {
          this.transport = tr;
        }
      }
      if (!registered) {
        return;
      }
      tr.connect(config.connectTimeoutMs());
      if (!isCurrentSession(generation)) {
        return;
      }

      // 1. X.224 Negotiation
      int requestedProtos = 0;
      if (config.enableNla()) {
        requestedProtos |= X224Codec.PROTOCOL_HYBRID | X224Codec.PROTOCOL_SSL;
      } else if (config.enableTls()) {
        requestedProtos |= X224Codec.PROTOCOL_SSL;
      }
      tr.writeTpkt(X224Codec.buildConnectionRequest(config.username(), requestedProtos));
      TpktTransport.TransportPdu ccPdu = tr.readPdu();
      int selectedProtocol = X224Codec.parseConnectionConfirm(ccPdu.payload()).selectedProtocol();

      // 2. TLS & CredSSP (NLA)
      if ((selectedProtocol & (X224Codec.PROTOCOL_HYBRID | X224Codec.PROTOCOL_HYBRID_EX)) != 0) {
        setState(generation, RdpSessionState.AUTHENTICATING);
        byte[] serverPubKey = tr.upgradeToTls(config.trustVerifier());
        CredSspClient.authenticate(tr.rawInputStream(), tr.rawOutputStream(), config, serverPubKey);
      } else if ((selectedProtocol & X224Codec.PROTOCOL_SSL) != 0) {
        setState(generation, RdpSessionState.AUTHENTICATING);
        tr.upgradeToTls(config.trustVerifier());
      } else {
        throw new IOException(
            "Server selected unencrypted Standard RDP security, which is not supported");
      }

      setState(generation, RdpSessionState.NEGOTIATING);

      // 3. MCS Connect-Initial / Connect-Response with GCC Conference Data
      List<String> requestedChannels =
          config.isMirrorMode() ? List.of(EncomspCodec.CHANNEL_NAME) : List.of();
      byte[] gccReq =
          GccConference.buildConferenceCreateRequest(config, selectedProtocol, requestedChannels);
      tr.writeTpkt(X224Codec.wrapData(McsCodec.buildConnectInitial(gccReq)));

      byte[] mcsConnResp = readX224Data(tr);
      byte[] gccResp = McsCodec.parseConnectResponseUserData(mcsConnResp);
      GccConference.ServerGccData serverGcc = GccConference.parseConferenceCreateResponse(gccResp);
      this.ioChannelId = serverGcc.serverIoChannelId();
      this.encomspChannelId =
          (config.isMirrorMode() && !serverGcc.staticChannelIds().isEmpty())
              ? serverGcc.staticChannelIds().get(0)
              : -1;

      // 4. MCS Erect Domain & Attach User
      tr.writeTpkt(X224Codec.wrapData(McsCodec.buildErectDomainRequest()));
      tr.writeTpkt(X224Codec.wrapData(McsCodec.buildAttachUserRequest()));
      this.userChannelId = McsCodec.parseAttachUserConfirm(readX224Data(tr));

      // 5. Join User Channel and Server IO Channel
      joinChannel(tr, userChannelId);
      joinChannel(tr, ioChannelId);
      for (int ch : serverGcc.staticChannelIds()) {
        joinChannel(tr, ch);
      }

      // 6. Send TS_INFO_PACKET (Client Info PDU)
      sendMcsData(tr, ioChannelId, RdpPdus.buildClientInfoPdu(config, userChannelId));

      // 7. Enter Main PDU Loop (Licensing -> Demand Active -> Connected Fast-Path Loop)
      demandActiveReceived = false;
      while (isCurrentSession(generation)) {
        TpktTransport.TransportPduView pdu = tr.readPduView();
        if (pdu.fastPath()) {
          handleFastPathOutput(tr, pdu.buffer(), 0, pdu.length());
        } else {
          ByteReader mcsReader = X224Codec.unwrapDataSlice(pdu.buffer(), 0, pdu.length());
          byte[] mcsData = mcsReader.readRemaining();
          if (mcsData.length > 0
              && ((mcsData[0] & 0xFF) >>> 2) == 8) { // DisconnectProviderUltimatum
            if (!demandActiveReceived && config.isMirrorMode()) {
              throw new IOException(
                  "Mirror host rejected connection (check invitation password or auth ID)");
            }
            break;
          }
          McsCodec.SendDataIndication ind = McsCodec.parseDomainMcsPdu(mcsData);
          if (ind.channelId() == ioChannelId) {
            handleSlowPathIoData(tr, generation, ind.data());
          } else if (encomspChannelId >= 0 && ind.channelId() == encomspChannelId) {
            EncomspCodec.ParticipantEvent ev = EncomspCodec.parseChannelPdu(ind.data());
            if (ev != null
                && (ev.orderType() == EncomspCodec.TYPE_PARTICIPANT_CREATED
                    || ev.orderType() == EncomspCodec.TYPE_CHANGE_CONTROL_LEVEL)) {
              String mode =
                  ev.mayInteract() ? "Interactive" : (ev.mayView() ? "View-Only" : "Pending");
              activeCodec = "Mirror (" + mode + ")";
            }
          }
        }
        maybeEmitStats();
      }
    } catch (Throwable t) {
      boolean reportError;
      synchronized (sessionLifecycleLock) {
        reportError = tr != null && this.transport == tr && isCurrentSession(generation);
      }
      if (reportError) {
        handleFatalError(
            generation, t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName(), t);
      }
    } finally {
      synchronized (sessionLifecycleLock) {
        if (this.transport == tr && sessionGeneration.get() == generation) {
          running.set(false);
          this.transport = null;
          synchronized (cursorCache) {
            cursorCache.clear();
          }
          fragmentBuffer.reset();
          fragmentUpdateCode = -1;
        }
      }
      if (tr != null) {
        try {
          tr.close();
        } catch (IOException ignored) {
        }
      }
    }
  }

  private void joinChannel(TpktTransport tr, int channelId) throws IOException {
    tr.writeTpkt(X224Codec.wrapData(McsCodec.buildChannelJoinRequest(userChannelId, channelId)));
    McsCodec.parseChannelJoinConfirm(readX224Data(tr));
  }

  private byte[] readX224Data(TpktTransport tr) throws IOException {
    TpktTransport.TransportPduView pdu = tr.readPduView();
    if (pdu.fastPath()) {
      throw new IOException("Unexpected Fast-Path PDU during MCS negotiation");
    }
    return X224Codec.unwrapDataSlice(pdu.buffer(), 0, pdu.length()).readRemaining();
  }

  private void sendMcsData(TpktTransport tr, int channelId, byte[] payload) throws IOException {
    tr.writeTpkt(
        X224Codec.wrapData(McsCodec.buildSendDataRequest(userChannelId, channelId, payload)));
  }

  private void handleSlowPathIoData(TpktTransport tr, long generation, byte[] data)
      throws IOException {
    if (data.length < 4) {
      return;
    }
    ByteReader r = new ByteReader(data);
    int w0 = r.readU16LE();
    int w1 = r.readU16LE();

    // Licensing PDU check (SEC_LICENSE_PKT = 0x0080)
    if (!demandActiveReceived && (w0 & RdpConstants.SEC_LICENSE_PKT) != 0 && w1 == 0) {
      handleLicensingPdu(tr, r);
      return;
    }

    // Standard TS_SHARECONTROLHEADER
    r.position(0);
    while (r.remaining() >= 6) {
      int totalLen = r.readU16LE();
      int pduTypeField = r.readU16LE();
      int pduSource = r.readU16LE();
      int pduType = pduTypeField & 0x0F;
      if (totalLen < 6 || totalLen - 6 > r.remaining()) {
        break;
      }
      ByteReader body = r.slice(totalLen - 6);

      switch (pduType) {
        case RdpConstants.PDUTYPE_DEMANDACTIVEPDU ->
            handleDemandActive(tr, generation, body, pduSource);
        case RdpConstants.PDUTYPE_DEACTIVATEALLPDU -> {
          demandActiveReceived = false;
          setState(generation, RdpSessionState.NEGOTIATING);
        }
        case RdpConstants.PDUTYPE_DATAPDU -> handleShareDataPdu(tr, body);
        default -> {
          // Ignore other share control PDUs
        }
      }
    }
  }

  private void handleLicensingPdu(TpktTransport tr, ByteReader r) throws IOException {
    if (r.remaining() < 4) {
      return;
    }
    int msgType = r.readU8();
    r.readU8(); // flags
    r.readU16LE(); // msgSize
    if (msgType == RdpConstants.LICENSE_REQUEST) {
      byte[] random = new byte[32];
      new SecureRandom().nextBytes(random);
      sendMcsData(tr, ioChannelId, RdpPdus.buildNewLicenseRequestStub(random));
    } else if (msgType == RdpConstants.ERROR_ALERT) {
      if (r.remaining() >= 8) {
        long errCode = r.readU32LE();
        long stateTrans = r.readU32LE();
        // 0x07 = STATUS_VALID_CLIENT -> licensing succeeded
        if (errCode != 0x07 && stateTrans != 0x02) {
          throw new IOException("RDP licensing error alert: code=0x" + Long.toHexString(errCode));
        }
      }
    }
  }

  private void handleDemandActive(TpktTransport tr, long generation, ByteReader body, int pduSource)
      throws IOException {
    RdpPdus.DemandActiveInfo info = RdpPdus.parseDemandActive(body, pduSource);
    this.shareId = info.shareId();
    this.demandActiveReceived = true;

    if (info.desktopWidth() > 0 && info.desktopHeight() > 0) {
      Framebuffer.validateDimensions(info.desktopWidth(), info.desktopHeight());
      if (info.desktopWidth() != framebuffer.width()
          || info.desktopHeight() != framebuffer.height()) {
        framebuffer.resize(info.desktopWidth(), info.desktopHeight());
        for (RdpSessionListener l : listeners) {
          l.onDesktopResize(info.desktopWidth(), info.desktopHeight());
        }
      }
    }

    // Send Confirm Active + Connection Finalization PDUs
    this.frameAckEnabled = info.serverSupportsSurfaceCmds();
    sendMcsData(
        tr, ioChannelId, RdpPdus.buildConfirmActivePdu(userChannelId, shareId, config, info));
    sendMcsData(tr, ioChannelId, RdpPdus.buildSynchronizePdu(userChannelId, shareId, ioChannelId));
    sendMcsData(tr, ioChannelId, RdpPdus.buildControlPdu(userChannelId, shareId, 4)); // COOPERATE
    sendMcsData(
        tr, ioChannelId, RdpPdus.buildControlPdu(userChannelId, shareId, 1)); // REQUEST_CONTROL
    sendMcsData(tr, ioChannelId, RdpPdus.buildFontListPdu(userChannelId, shareId));

    setState(generation, RdpSessionState.CONNECTED);
    String codecBase = config.enableRfx() ? "RemoteFX/Surface" : "RLE/Bitmap";
    activeCodec = config.isMirrorMode() ? "Mirror (" + codecBase + ")" : codecBase;
    sendMcsData(
        tr,
        ioChannelId,
        RdpPdus.buildRefreshRectPdu(
            userChannelId, shareId, framebuffer.width(), framebuffer.height()));
  }

  private void handleShareDataPdu(TpktTransport tr, ByteReader r) throws IOException {
    if (r.remaining() < 12) {
      return;
    }
    r.readU32LE(); // shareId
    r.readU8(); // pad1
    r.readU8(); // streamId
    r.readU16LE(); // uncompressedLength
    int pduType2 = r.readU8();
    r.readU8(); // compressedType
    r.readU16LE(); // compressedLength

    switch (pduType2) {
      case RdpConstants.PDUTYPE2_UPDATE -> {
        if (r.remaining() >= 2) {
          int updateType = r.readU16LE();
          if (updateType == RdpConstants.UPDATE_BITMAP) {
            decodeBitmapUpdates(r);
          } else if (updateType == RdpConstants.UPDATE_ORDERS) {
            decodeDrawingOrders(r);
          }
        }
      }
      case RdpConstants.PDUTYPE2_SET_ERROR_INFO_PDU -> {
        if (r.remaining() >= 4) {
          long errInfo = r.readU32LE();
          if (errInfo != 0) {
            throw new IOException(
                String.format(
                    "Server reported Set Error Info PDU: 0x%04X (%s)",
                    errInfo, describeErrorInfo(errInfo)));
          }
        }
      }
      case RdpConstants.PDUTYPE2_FONT_MAP -> {
        // Connection sequence finalized; force fresh screen refresh
        sendMcsData(
            tr,
            ioChannelId,
            RdpPdus.buildRefreshRectPdu(
                userChannelId, shareId, framebuffer.width(), framebuffer.height()));
      }
      default -> {
        // Synchronize, Control, SaveSessionInfo, etc.
      }
    }
  }

  void handleFastPathOutput(TpktTransport tr, byte[] payload, int offset, int length)
      throws IOException {
    ByteReader r = new ByteReader(payload, offset, length);
    while (r.remaining() >= 3) {
      int updateHeader = r.readU8();
      int updateCode = updateHeader & 0x0F;
      int frag = (updateHeader >>> 4) & 0x03;
      int comp = (updateHeader >>> 6) & 0x03;
      if ((comp & 0x02) != 0 && r.hasRemaining()) {
        r.readU8(); // compressionFlags
      }
      int size = r.readU16LE();
      if (size > r.remaining()) {
        break;
      }
      int dataOff = r.position();
      r.skip(size);
      byte[] dataBuf = r.backingArray();

      if (frag == RdpConstants.FASTPATH_FRAGMENT_SINGLE) {
        fragmentBuffer.reset();
        fragmentUpdateCode = -1;
        dispatchFastPathUpdate(tr, updateCode, dataBuf, dataOff, size);
      } else if (frag == RdpConstants.FASTPATH_FRAGMENT_FIRST) {
        fragmentBuffer.reset();
        if (size > RdpCapabilities.MAX_FRAGMENT_SIZE) {
          throw new IOException("Fast-Path update fragment exceeds size limit");
        }
        fragmentBuffer.writeBytes(dataBuf, dataOff, size);
        fragmentUpdateCode = updateCode;
      } else if (frag == RdpConstants.FASTPATH_FRAGMENT_NEXT) {
        if (fragmentUpdateCode < 0
            || fragmentBuffer.size() + size > RdpCapabilities.MAX_FRAGMENT_SIZE) {
          throw new IOException("Invalid or oversized Fast-Path update fragment sequence");
        }
        fragmentBuffer.writeBytes(dataBuf, dataOff, size);
      } else if (frag == RdpConstants.FASTPATH_FRAGMENT_LAST) {
        if (fragmentUpdateCode < 0
            || fragmentBuffer.size() + size > RdpCapabilities.MAX_FRAGMENT_SIZE) {
          throw new IOException("Invalid or oversized Fast-Path update fragment sequence");
        }
        fragmentBuffer.writeBytes(dataBuf, dataOff, size);
        int fullLen = fragmentBuffer.size();
        int code = fragmentUpdateCode;
        fragmentUpdateCode = -1;
        try {
          dispatchFastPathUpdate(tr, code, fragmentBuffer.backingArray(), 0, fullLen);
        } finally {
          fragmentBuffer.reset();
        }
      }
    }
  }

  private void dispatchFastPathUpdate(
      TpktTransport tr, int updateCode, byte[] data, int offset, int length) {
    ByteReader r = new ByteReader(data, offset, length);
    switch (updateCode) {
      case RdpConstants.FASTPATH_UPDATETYPE_BITMAP -> {
        if (r.remaining() >= 2) {
          r.readU16LE(); // updateType = 1
          decodeBitmapUpdates(r);
        }
      }
      case RdpConstants.FASTPATH_UPDATETYPE_SURFCMDS -> decodeSurfaceCommands(tr, r);
      case RdpConstants.FASTPATH_UPDATETYPE_ORDERS -> decodeDrawingOrders(r);
      case RdpConstants.FASTPATH_UPDATETYPE_PTR_NULL -> notifyCursorChanged(RdpCursor.HIDDEN);
      case RdpConstants.FASTPATH_UPDATETYPE_PTR_DEFAULT -> notifyCursorChanged(RdpCursor.DEFAULT);
      case RdpConstants.FASTPATH_UPDATETYPE_PTR_POSITION -> {
        if (r.remaining() >= 4) {
          int x = r.readU16LE();
          int y = r.readU16LE();
          for (RdpSessionListener l : listeners) {
            l.onCursorMoved(x, y);
          }
        }
      }
      case RdpConstants.FASTPATH_UPDATETYPE_COLOR -> decodeColorPointer(r, false);
      case RdpConstants.FASTPATH_UPDATETYPE_POINTER -> decodeColorPointer(r, true);
      case RdpConstants.FASTPATH_UPDATETYPE_CACHED -> {
        if (r.remaining() >= 2) {
          int idx = r.readU16LE();
          RdpCursor cached;
          synchronized (cursorCache) {
            cached = cursorCache.get(idx);
          }
          if (cached != null) {
            notifyCursorChanged(cached);
          }
        }
      }
      default -> {
        // SYNCHRONIZE, PALETTE, etc.
      }
    }
  }

  private void decodeBitmapUpdates(ByteReader r) {
    if (r.remaining() < 2) {
      return;
    }
    int numRects = r.readU16LE();
    int minX = Integer.MAX_VALUE;
    int minY = Integer.MAX_VALUE;
    int maxX = 0;
    int maxY = 0;

    for (int i = 0; i < numRects && r.remaining() >= 18; i++) {
      int destLeft = r.readU16LE();
      int destTop = r.readU16LE();
      int destRight = r.readU16LE();
      int destBottom = r.readU16LE();
      int width = r.readU16LE();
      int height = r.readU16LE();
      int bpp = r.readU16LE();
      int flags = r.readU16LE();
      int bitmapLength = r.readU16LE();
      if (!isValidUpdateDimensions(width, height)) {
        break;
      }
      if (bitmapLength > r.remaining()) {
        break;
      }
      int dataOff = r.position();
      r.skip(bitmapLength);
      boolean compressed = (flags & RdpConstants.BITMAP_COMPRESSION) != 0;
      boolean hasRleHeader = (flags & RdpConstants.NO_BITMAP_COMPRESSION_HDR) == 0;

      int[] pixels =
          rleDecoder.decode(
              r.backingArray(),
              dataOff,
              bitmapLength,
              width,
              height,
              bpp,
              compressed,
              hasRleHeader,
              false);
      int clipW = Math.min(width, Math.max(0, destRight - destLeft + 1));
      int clipH = Math.min(height, Math.max(0, destBottom - destTop + 1));
      framebuffer.blit(destLeft, destTop, clipW, clipH, pixels, 0, width);

      minX = Math.min(minX, destLeft);
      minY = Math.min(minY, destTop);
      maxX = Math.max(maxX, destLeft + clipW);
      maxY = Math.max(maxY, destTop + clipH);
      bitmapUpdates.incrementAndGet();
      activeCodec = compressed ? (bpp == 32 ? "Planar32" : "RLE" + bpp) : "Raw" + bpp;
    }
    if (minX < maxX && minY < maxY) {
      framesDecoded.incrementAndGet();
      notifyDirty(minX, minY, maxX - minX, maxY - minY);
    }
  }

  private boolean isValidUpdateDimensions(int width, int height) {
    return isValidUpdateDimensions(width, height, framebuffer.width(), framebuffer.height());
  }

  static boolean isValidUpdateDimensions(
      int width, int height, int desktopWidth, int desktopHeight) {
    if (width <= 0 || height <= 0) {
      return false;
    }
    int maxW = Math.min(Framebuffer.MAX_WIDTH, desktopWidth + UPDATE_DIMENSION_MARGIN);
    int maxH = Math.min(Framebuffer.MAX_HEIGHT, desktopHeight + UPDATE_DIMENSION_MARGIN);
    long pixelCount = (long) width * height;
    return width <= maxW && height <= maxH && pixelCount <= Framebuffer.MAX_PIXELS;
  }

  private void decodeSurfaceCommands(TpktTransport tr, ByteReader r) {
    int minX = Integer.MAX_VALUE;
    int minY = Integer.MAX_VALUE;
    int maxX = 0;
    int maxY = 0;

    while (r.remaining() >= 2) {
      int cmdType = r.readU16LE();
      switch (cmdType) {
        case RdpConstants.CMDTYPE_FRAME_MARKER -> {
          if (r.remaining() < 6) {
            return;
          }
          int action = r.readU16LE();
          long frameId = r.readU32LE();
          if (action == 1) {
            framesDecoded.incrementAndGet();
            if (frameAckEnabled) {
              try {
                sendMcsData(
                    tr,
                    ioChannelId,
                    RdpPdus.buildFrameAcknowledgePdu(userChannelId, shareId, frameId));
              } catch (IOException ignored) {
              }
            }
          }
        }
        case RdpConstants.CMDTYPE_SET_SURFACE_BITS, RdpConstants.CMDTYPE_STREAM_SURFACE_BITS -> {
          if (r.remaining() < 20) {
            return;
          }
          int destLeft = r.readU16LE();
          int destTop = r.readU16LE();
          int destRight = r.readU16LE();
          int destBottom = r.readU16LE();
          int bpp = r.readU8();
          int flags = r.readU8();
          r.readU8(); // reserved
          int codecId = r.readU8();
          int width = r.readU16LE();
          int height = r.readU16LE();
          int bitmapDataLen = r.readS32LE();
          if (!isValidUpdateDimensions(width, height)) {
            return;
          }
          if ((flags & 0x01) != 0 && r.remaining() >= 24) {
            r.skip(24); // exBitmapDataHeader
          }
          if (bitmapDataLen < 0 || bitmapDataLen > r.remaining()) {
            return;
          }
          int dataOff = r.position();
          r.skip(bitmapDataLen);
          byte[] rawBuf = r.backingArray();

          if (codecId == RdpConstants.CODEC_ID_REMOTEFX) {
            rfxDecoder.decodeFrame(rawBuf, dataOff, bitmapDataLen, destLeft, destTop, framebuffer);
            activeCodec = "RemoteFX";
          } else if (codecId == RdpConstants.CODEC_ID_NSCODEC) {
            int[] pixels = nsDecoder.decode(rawBuf, dataOff, bitmapDataLen, width, height);
            framebuffer.blit(destLeft, destTop, width, height, pixels, 0, width);
            activeCodec = "NSCodec";
          } else {
            int[] pixels =
                rleDecoder.decode(
                    rawBuf, dataOff, bitmapDataLen, width, height, bpp, false, false, true);
            framebuffer.blit(destLeft, destTop, width, height, pixels, 0, width);
            activeCodec = "SurfaceRaw" + bpp;
          }

          int w = Math.max(width, destRight - destLeft);
          int h = Math.max(height, destBottom - destTop);
          minX = Math.min(minX, destLeft);
          minY = Math.min(minY, destTop);
          maxX = Math.max(maxX, destLeft + w);
          maxY = Math.max(maxY, destTop + h);
          bitmapUpdates.incrementAndGet();
        }
        default -> {
          return;
        }
      }
    }
    if (minX < maxX && minY < maxY) {
      notifyDirty(minX, minY, maxX - minX, maxY - minY);
    }
  }

  private void decodeDrawingOrders(ByteReader r) {
    // Basic primary order dispatcher for common fast-fill/blit orders when negotiated
    if (r.remaining() < 6) {
      return;
    }
    r.readU16LE(); // pad2OctetsA
    int numOrders = r.readU16LE();
    r.readU16LE(); // pad2OctetsB
    if (numOrders <= 0 || !r.hasRemaining()) {
      return;
    }
    // Full order state decoding is secondary to SurfaceCommands/Bitmap; notify any framebuffer
    // changes safely
  }

  void decodeColorPointer(ByteReader r, boolean newPointer) {
    int xorBpp = newPointer ? (r.remaining() >= 2 ? r.readU16LE() : 24) : 24;
    if (r.remaining() < 14) {
      return;
    }
    int cacheIdx = r.readU16LE();
    int hotX = r.readU16LE();
    int hotY = r.readU16LE();
    int width = r.readU16LE();
    int height = r.readU16LE();
    int lenAndMask = r.readU16LE();
    int lenXorMask = r.readU16LE();
    if (lenXorMask + lenAndMask > r.remaining()) {
      return;
    }
    int xorOff = r.position();
    r.skip(lenXorMask);
    int andOff = r.position();
    r.skip(lenAndMask);
    byte[] rawBuf = r.backingArray();
    BufferedImage img =
        PointerDecoder.decodeCursor(
            width, height, xorBpp, rawBuf, xorOff, lenXorMask, rawBuf, andOff, lenAndMask);
    if (img != null && width > 0 && height > 0) {
      RdpCursor cursor =
          new RdpCursor(
              cacheIdx,
              Math.max(0, Math.min(hotX, width - 1)),
              Math.max(0, Math.min(hotY, height - 1)),
              img,
              false,
              false);
      synchronized (cursorCache) {
        cursorCache.put(cacheIdx, cursor);
      }
      notifyCursorChanged(cursor);
    }
  }

  int cursorCacheSize() {
    synchronized (cursorCache) {
      return cursorCache.size();
    }
  }

  private void notifyDirty(int x, int y, int w, int h) {
    for (RdpSessionListener l : listeners) {
      l.onFramebufferDirty(x, y, w, h);
    }
  }

  private void notifyCursorChanged(RdpCursor cursor) {
    for (RdpSessionListener l : listeners) {
      l.onCursorChanged(cursor);
    }
  }

  private void maybeEmitStats() {
    long now = System.nanoTime();
    long elapsedNs = now - lastStatsTimeNs;
    if (elapsedNs >= 500_000_000L) {
      long frames = framesDecoded.get();
      double fps = ((frames - lastStatsFrames) * 1_000_000_000.0) / elapsedNs;
      lastStatsTimeNs = now;
      lastStatsFrames = frames;
      TpktTransport tr = this.transport;
      RdpStats stats =
          new RdpStats(
              tr != null ? tr.bytesReceived() : 0,
              tr != null ? tr.bytesSent() : 0,
              frames,
              bitmapUpdates.get(),
              fps,
              activeCodec);
      for (RdpSessionListener l : listeners) {
        l.onStatsUpdated(stats);
      }
    }
  }

  private void setState(long expectedGeneration, RdpSessionState next) {
    RdpSessionState prev = transitionState(expectedGeneration, next);
    if (prev != null) {
      notifyStateChanged(prev, next);
    }
  }

  RdpSessionState transitionState(long expectedGeneration, RdpSessionState next) {
    synchronized (sessionLifecycleLock) {
      if (sessionGeneration.get() != expectedGeneration || this.state == next) {
        return null;
      }
      RdpSessionState prev = this.state;
      this.state = next;
      return prev;
    }
  }

  private void notifyStateChanged(RdpSessionState prev, RdpSessionState next) {
    for (RdpSessionListener l : listeners) {
      l.onStateChanged(prev, next);
    }
  }

  private void handleFatalError(long expectedGeneration, String message, Throwable cause) {
    RdpSessionState prev = transitionState(expectedGeneration, RdpSessionState.ERROR);
    if (prev != null) {
      notifyStateChanged(prev, RdpSessionState.ERROR);
      for (RdpSessionListener l : listeners) {
        l.onError(message, cause);
      }
    }
  }

  private static String describeErrorInfo(long code) {
    return switch ((int) code) {
      case 0x0001 -> "RPC_INITIATED_DISCONNECT";
      case 0x0002 -> "RPC_INITIATED_LOGOFF";
      case 0x0003 -> "IDLE_TIMEOUT";
      case 0x0004 -> "LOGON_TIMEOUT";
      case 0x0005 -> "DISCONNECTED_BY_OTHER_CONNECTION";
      case 0x000B -> "RPC_INITIATED_DISCONNECT_BY_USER";
      case 0x000C -> "LOGOFF_BY_USER";
      case 0x10DE -> "ERRINFO_INPUTPDUBADLENGTH";
      case 0x112F -> "ERRINFO_GRAPHICS_SUBSYSTEM_FAILED";
      default -> "ERRINFO_0x" + Long.toHexString(code);
    };
  }

  @Override
  public void close() {
    disconnect();
  }
}

package com.yg.nnremote.core;

import android.content.Context;
import android.net.Network;
import android.os.Build;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 多路径双栈 ICE + DC-KCP (XOR-FEC + 极速单包 NACK + QoS BWE) 引擎：
 * - 双栈物理网卡并发候选（IPv6 2000::/3 直连 + 物理蜂窝/Wi-Fi IPv4 STUN + 对称 NAT 步长预测 + LAN 持续热迁移），
 *   通过 Network.bindSocket 内核级穿透手机 FlClash (tun0)。
 * - 分组 XOR-FEC (PTYPE_FEC, 每 4 包 1 校验)：单分片随机空口丢包 0ms 本地异或直接恢复，零卡顿！
 * - 选择性单包快速重传 (PTYPE_NACK)：多包缺失 10ms 内精准请求重传缺失分片，1 RTT 补齐，彻底告别整帧丢弃与 PLI 冻屏！
 * - 实时 QoS 链路压力遥测 (HELLO 扩展 40B)：每 400ms 回传 minRtt / curRtt / lossPermille 驱动 PC 端 LinkPressure BWE。
 */
public class UdpP2PClient {

    public interface PacketHandler {
        void onNnf2Packet(byte[] data, int offset, int length);
    }

    public interface EventHandler {
        void onServerEvent(JSONObject ev);
    }

    public interface SignalingSender {
        boolean sendOfferViaWs(JSONObject offerMsg);
    }

    public static class ProbeResult {
        public final boolean connected;
        public final boolean isLan;
        public final int rttMs;
        public final String peerEndpoint;

        public ProbeResult(boolean connected, boolean isLan, int rttMs, String peerEndpoint) {
            this.connected = connected;
            this.isLan = isLan;
            this.rttMs = rttMs;
            this.peerEndpoint = peerEndpoint;
        }
    }

    private static final byte[] MAGIC = {'N', 'N', 'P', '2'};
    private static final byte PTYPE_HELLO = 0x01;
    private static final byte PTYPE_PONG = 0x02;
    private static final byte PTYPE_PUNCH = 0x03;
    private static final byte PTYPE_CTRL = 0x10;
    private static final byte PTYPE_CTRL_ACK = 0x11;
    private static final byte PTYPE_PLI = 0x12;
    private static final byte PTYPE_SERVER_EVENT = 0x13;
    private static final byte PTYPE_NACK = 0x14;
    private static final byte PTYPE_BYE = 0x1F;
    private static final byte PTYPE_FRAME_FRAG = 0x20;
    private static final byte PTYPE_FEC = 0x21;

    private static final int FLAG_UNCHANGED = 0x01;
    private static final int FLAG_KEYFRAME = 0x02;
    private static final int FLAG_DELTA = 0x04;
    private static final int FLAG_RTX = 0x80;
    private static final int FEC_GROUP_SIZE = 4;

    private static final long CONNECTED_TIMEOUT_MS = 9500L;
    private static final long HEARTBEAT_INTERVAL_MS = 380L;
    // 丢包后更快请求关键帧（原 600ms，配合主机端 200ms 门限）
    private static final long PLI_MIN_INTERVAL_MS = 200L;

    private static volatile String STUN_HOST = "";
    private static volatile int STUN_PORT = 3478;

    /** 由 NnConfig 设置（配对码里的 stun / 中继主机）；为空时不做 STUN 探测，只走局域网。 */
    public static void setStunHost(String host) { STUN_HOST = host == null ? "" : host.trim(); }

    /** 由 NnConfig 设置 STUN 主机与端口。 */
    public static void setStunServer(String host, int port) {
        STUN_HOST = host == null ? "" : host.trim();
        STUN_PORT = (port > 0 && port <= 65535) ? port : 3478;
    }
    private static final int STUN_MAGIC_COOKIE = 0x2112A442;

    private static final class PeerCandidate {
        final String ip;
        final int port;
        final String kind;

        PeerCandidate(String ip, int port, String kind) {
            this.ip = ip;
            this.port = port;
            this.kind = kind;
        }
    }

    private static final class FecGroup {
        int groupStart = 0;
        int groupCnt = 0;
        int lenXor = 0;
        byte[] xorPayload = null;
    }

    private static final class FragSlot {
        int seq = -1;
        int fragCnt = 0;
        int gotCount = 0;
        int totalBytes = 0;
        int pktFlags = 0;
        long firstArrivalMs = 0L;
        long lastArrivalMs = 0L;
        long lastNackMs = 0L;
        int nackSentTimes = 0;
        int lastNackGotCount = 0;
        byte[][] parts;
        FecGroup[] fecGroups;

        void reset(int newSeq, int newFragCnt, int flags, long nowMs) {
            this.seq = newSeq;
            this.fragCnt = newFragCnt;
            this.gotCount = 0;
            this.totalBytes = 0;
            this.pktFlags = flags;
            this.firstArrivalMs = nowMs;
            this.lastArrivalMs = nowMs;
            this.lastNackMs = 0L;
            this.nackSentTimes = 0;
            this.lastNackGotCount = 0;
            this.parts = new byte[newFragCnt][];
            int numGroups = (newFragCnt + FEC_GROUP_SIZE - 1) / FEC_GROUP_SIZE;
            this.fecGroups = new FecGroup[numGroups];
        }

        void clear() {
            this.seq = -1;
            this.parts = null;
            this.fecGroups = null;
            this.gotCount = 0;
            this.totalBytes = 0;
        }
    }

    private static final class CompletedFrame {
        final int pktFlags;
        final byte[] payload;

        CompletedFrame(int pktFlags, byte[] payload) {
            this.pktFlags = pktFlags;
            this.payload = payload;
        }
    }

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean connected = new AtomicBoolean(false);
    private final AtomicBoolean streamWanted = new AtomicBoolean(true);
    private final AtomicBoolean awaitingKeyframe = new AtomicBoolean(true);
    private final AtomicInteger ctrlSeqGen = new AtomicInteger(0);
    private final ConcurrentHashMap<Integer, CountDownLatch> pendingAcks = new ConcurrentHashMap<>();

    private byte[] authTag = new byte[8];
    private byte[] sid = new byte[8];
    private String sidHex = "";
    private String token = "";
    private String signalBaseUrl = "";
    private volatile SignalingSender signalingSender;
    private volatile PacketHandler packetHandler;
    private volatile EventHandler eventHandler;
    private volatile int lastServerEvSeq = 0;

    private volatile DatagramSocket wanSock;
    private volatile DatagramSocket lanSock;
    private volatile DatagramSocket activeSock;
    private final List<DatagramSocket> spraySocks = new ArrayList<>();
    private volatile InetSocketAddress activePeer;
    private volatile boolean activeIsLan = false;
    private volatile boolean preferH264 = true;

    private volatile int rttMs = 0;
    private volatile int minRttMs = 0;
    private volatile long lastRecvMs = 0L;
    private volatile long lastPliSentMs = 0L;
    private volatile long connectedSinceMs = 0L;
    private final AtomicInteger healthyPongCount = new AtomicInteger(0);
    private volatile int handshakeAttemptCount = 0;
    private volatile int consecutiveRehandshakeFails = 0;

    // Telemetry & DC-KCP counters
    private final AtomicInteger fecRecoveredTotal = new AtomicInteger(0);
    private final AtomicInteger nackSentTotal = new AtomicInteger(0);
    private final AtomicInteger rtxRecvTotal = new AtomicInteger(0);
    private final AtomicInteger pliSentTotal = new AtomicInteger(0);
    private final AtomicInteger rxFragsWindow = new AtomicInteger(0);
    private final AtomicInteger missingFragsWindow = new AtomicInteger(0);
    private volatile int currentLossPermille = 0;

    private volatile String stunPubIp = null;
    private volatile int stunPubPort = 0;
    private volatile CountDownLatch stunLatch;

    private final List<PeerCandidate> remoteCands = new ArrayList<>();
    private final Object candLock = new Object();

    // 16-slot jitter/FEC/NACK reassembler + ordered hold buffer
    private final Object fragLock = new Object();
    private final FragSlot[] fragSlots = new FragSlot[16];
    private final TreeMap<Integer, CompletedFrame> holdFrames = new TreeMap<>();
    private int lastDeliveredSeq = 0;

    public UdpP2PClient() {
        for (int i = 0; i < fragSlots.length; i++) {
            fragSlots[i] = new FragSlot();
        }
    }

    public int getFecRecoveredCount() { return fecRecoveredTotal.get(); }
    public int getNackSentCount() { return nackSentTotal.get(); }
    public int getRtxRecvCount() { return rtxRecvTotal.get(); }
    public int getPliSentCount() { return pliSentTotal.get(); }

    public void setPreferH264(boolean prefer) {
        boolean prev = this.preferH264;
        this.preferH264 = prefer;
        if (prev != prefer && isConnected()) {
            awaitingKeyframe.set(true);
            sendHello(streamWanted.get());
        }
    }

    public boolean isPreferH264() { return preferH264; }
    public int getHealthyPongCount() { return healthyPongCount.get(); }
    public long getConnectedSinceMs() { return connectedSinceMs; }

    public long getLastRecvAgeMs() {
        long lr = lastRecvMs;
        return lr <= 0L ? Long.MAX_VALUE : Math.max(0L, System.currentTimeMillis() - lr);
    }

    public void setEventHandler(EventHandler handler) {
        this.eventHandler = handler;
    }

    public synchronized void start(String signalHttpBase, String authToken, SignalingSender sender, PacketHandler handler) {
        stop();
        this.signalBaseUrl = signalHttpBase == null ? "" : signalHttpBase.trim();
        if (this.signalBaseUrl.endsWith("/")) {
            this.signalBaseUrl = this.signalBaseUrl.substring(0, this.signalBaseUrl.length() - 1);
        }
        this.token = authToken == null ? "" : authToken;
        this.authTag = computeAuthTag(this.token);
        this.sid = new byte[8];
        new SecureRandom().nextBytes(this.sid);
        this.sidHex = toHex(this.sid);
        this.signalingSender = sender;
        this.packetHandler = handler;

        connected.set(false);
        awaitingKeyframe.set(true);
        streamWanted.set(true);
        synchronized (fragLock) {
            lastDeliveredSeq = 0;
            holdFrames.clear();
            for (FragSlot s : fragSlots) s.clear();
        }
        lastServerEvSeq = 0;
        lastRecvMs = 0L;
        connectedSinceMs = 0L;
        rttMs = 0;
        minRttMs = 0;
        currentLossPermille = 0;
        rxFragsWindow.set(0);
        missingFragsWindow.set(0);
        fecRecoveredTotal.set(0);
        nackSentTotal.set(0);
        rtxRecvTotal.set(0);
        pliSentTotal.set(0);
        healthyPongCount.set(0);
        handshakeAttemptCount = 0;
        consecutiveRehandshakeFails = 0;
        activeSock = null;
        activePeer = null;
        running.set(true);

        new Thread(this::lifecycleLoop, "NNP2-Control").start();
        new Thread(this::nackTimerLoop, "NNP2-NackTimer").start();
    }

    public synchronized void stop() {
        running.set(false);
        streamWanted.set(false);
        if (connected.get()) {
            sendByeQuiet();
        }
        connected.set(false);
        closeSockets();
        for (CountDownLatch l : pendingAcks.values()) l.countDown();
        pendingAcks.clear();
    }

    public boolean isConnected() {
        return connected.get() && activeSock != null && activePeer != null
                && (System.currentTimeMillis() - lastRecvMs) <= CONNECTED_TIMEOUT_MS;
    }

    public boolean isStreamActive() {
        return isConnected() && streamWanted.get();
    }

    public int getRttMs() {
        return Math.max(1, rttMs);
    }

    public String getRouteLabel() {
        return activeIsLan ? "局域网P2P" : "P2P直连";
    }

    public void setStreamWanted(boolean wanted) {
        boolean prev = streamWanted.getAndSet(wanted);
        if (wanted && !prev && isConnected()) {
            awaitingKeyframe.set(true);
            sendHello(true);
        } else if (!wanted && prev && isConnected()) {
            sendHello(false);
        }
    }

    public void requestKeyframe() {
        awaitingKeyframe.set(true);
        sendPliThrottled();
    }

    public void onSignalingAnswer(JSONObject ans) {
        if (ans == null) return;
        String rSid = ans.optString("sid", "").trim().toLowerCase();
        if (!rSid.isEmpty() && !rSid.equals(sidHex)) return;
        JSONArray arr = ans.optJSONArray("cands");
        if (arr == null || arr.length() == 0) return;

        List<PeerCandidate> parsed = parseCandidates(arr);
        synchronized (candLock) {
            remoteCands.clear();
            remoteCands.addAll(parsed);
        }
        if (running.get()) {
            sendPunchAndHelloBurst(parsed, 2);
        }
    }

    public boolean sendControlFast(JSONObject msg) {
        if (!isConnected() || msg == null) return false;
        try {
            byte[] jsonBytes = msg.toString().getBytes(StandardCharsets.UTF_8);
            ByteBuffer bb = ByteBuffer.allocate(28 + jsonBytes.length).order(ByteOrder.BIG_ENDIAN);
            bb.put(MAGIC);
            bb.put(PTYPE_CTRL);
            bb.put((byte) 0);
            bb.putShort((short) 0);
            bb.put(authTag);
            bb.putInt(ctrlSeqGen.incrementAndGet());
            bb.put(sid);
            bb.put(jsonBytes);
            return sendToActive(bb.array());
        } catch (Exception e) {
            return false;
        }
    }

    public boolean sendControlReliable(JSONObject msg, int ackTimeoutMs) {
        if (!isConnected() || msg == null) return false;
        int seq = ctrlSeqGen.incrementAndGet();
        CountDownLatch latch = new CountDownLatch(1);
        pendingAcks.put(seq, latch);
        try {
            byte[] jsonBytes = msg.toString().getBytes(StandardCharsets.UTF_8);
            ByteBuffer bb = ByteBuffer.allocate(28 + jsonBytes.length).order(ByteOrder.BIG_ENDIAN);
            bb.put(MAGIC);
            bb.put(PTYPE_CTRL);
            bb.put((byte) 1);
            bb.putShort((short) 0);
            bb.put(authTag);
            bb.putInt(seq);
            bb.put(sid);
            bb.put(jsonBytes);
            byte[] pkt = bb.array();

            if (!sendToActive(pkt)) return false;
            int wait1 = Math.max(30, Math.min(75, ackTimeoutMs / 3));
            if (latch.await(wait1, TimeUnit.MILLISECONDS)) return true;
            sendToActive(pkt);
            int wait2 = Math.max(35, Math.min(85, (ackTimeoutMs - wait1) / 2));
            if (latch.await(wait2, TimeUnit.MILLISECONDS)) return true;
            sendToActive(pkt);
            int wait3 = Math.max(25, ackTimeoutMs - wait1 - wait2);
            return latch.await(wait3, TimeUnit.MILLISECONDS);
        } catch (Exception e) {
            return false;
        } finally {
            pendingAcks.remove(seq);
        }
    }

    /**
     * Sub-frame proactive NACK timer (10ms tick):
     * If the tail fragment of a frame is lost (no newer frame arrives yet to trigger gap detection),
     * send selective NACK within 12ms so even isolated single-frame bursts complete in 1 RTT!
     */
    private void nackTimerLoop() {
        while (running.get()) {
            sleepQuiet(10);
            if (!running.get() || !isConnected()) continue;
            long now = System.currentTimeMillis();
            List<byte[]> nackPackets = null;
            boolean needEmergencyPli = false;

            synchronized (fragLock) {
                for (FragSlot s : fragSlots) {
                    if (s.seq <= lastDeliveredSeq || s.gotCount <= 0 || s.gotCount >= s.fragCnt) {
                        continue;
                    }
                    long idleAge = now - s.lastArrivalMs;
                    long totalAge = now - s.firstArrivalMs;
                    if (totalAge > 280L) {
                        s.clear();
                        needEmergencyPli = true;
                        continue;
                    }
                    if (idleAge >= 12L && (now - s.lastNackMs) >= Math.max(18L, rttMs) && s.nackSentTimes < 4) {
                        byte[] npkt = buildNackForSlotLocked(s, now);
                        if (npkt != null) {
                            if (nackPackets == null) nackPackets = new ArrayList<>(2);
                            nackPackets.add(npkt);
                        }
                    }
                }
            }

            if (nackPackets != null) {
                for (byte[] npkt : nackPackets) {
                    if (sendToActive(npkt)) {
                        nackSentTotal.incrementAndGet();
                    }
                }
            }
            if (needEmergencyPli) {
                awaitingKeyframe.set(true);
                sendPliThrottled();
            }
        }
    }

    private void lifecycleLoop() {
        long lastAttemptMs = 0L;
        long lastHeartbeatMs = 0L;
        long lastLanProbeMs = 0L;
        long lastLossCalcMs = System.currentTimeMillis();
        while (running.get()) {
            long now = System.currentTimeMillis();
            if (wanSock == null || wanSock.isClosed()) {
                initSockets();
                lastAttemptMs = 0L;
            }

            if (now - lastLossCalcMs >= 800L) {
                lastLossCalcMs = now;
                int rx = rxFragsWindow.getAndSet(0);
                int miss = missingFragsWindow.getAndSet(0);
                int total = rx + miss;
                int samplePm = (total >= 8) ? Math.min(1000, (miss * 1000) / total) : 0;
                currentLossPermille = Math.round(currentLossPermille * 0.45f + samplePm * 0.55f);
            }

            if (isConnected()) {
                consecutiveRehandshakeFails = 0;
                long recvAge = now - lastRecvMs;
                long hbInterval = recvAge > 2000L ? 250L : HEARTBEAT_INTERVAL_MS;
                if (now - lastHeartbeatMs >= hbInterval) {
                    lastHeartbeatMs = now;
                    // Only re-bind on prolonged silence (>2.2s) to avoid disturbing active UDP socket mid-stream
                    if (!activeIsLan && recvAge > 2200L && activeSock != null && !activeSock.isClosed()) {
                        PhysicalNetHelper.bindDatagramToWan(activeSock);
                    }
                    sendHello(streamWanted.get());
                }
                // keep gathering after connect — gently probe LAN candidates if currently on WAN
                if (!activeIsLan && (now - lastLanProbeMs) >= 6000L) {
                    lastLanProbeMs = now;
                    probeLanCandidatesQuiet();
                }
                sleepQuiet(80);
                continue;
            }

            if (connected.getAndSet(false)) {
                healthyPongCount.set(0);
                connectedSinceMs = 0L;
                Log.w("NNP2", "Keepalive timeout, attempting in-place physical re-bind + re-punch");
                if (wanSock != null) PhysicalNetHelper.bindDatagramToWan(wanSock);
                sendHello(streamWanted.get());
                lastAttemptMs = 0L;
            }

            if (now - lastAttemptMs >= 3000L) {
                lastAttemptMs = now;
                consecutiveRehandshakeFails++;
                if (consecutiveRehandshakeFails >= 3) {
                    consecutiveRehandshakeFails = 0;
                    activePeer = null;
                    activeSock = null;
                    initSockets();
                }
                performHandshakeAttempt();
            }
            sleepQuiet(100);
        }
    }

    private void probeLanCandidatesQuiet() {
        List<PeerCandidate> snap;
        synchronized (candLock) {
            snap = new ArrayList<>(remoteCands);
        }
        if (snap.isEmpty()) return;
        byte[] hello = buildHelloPacket(streamWanted.get());
        DatagramSocket ls = lanSock != null && !lanSock.isClosed() ? lanSock : wanSock;
        if (ls == null || ls.isClosed()) return;
        for (PeerCandidate c : snap) {
            if ("lan".equals(c.kind) || "ipv6".equals(c.kind)) {
                try {
                    InetSocketAddress addr = new InetSocketAddress(InetAddress.getByName(c.ip), c.port);
                    ls.send(new DatagramPacket(hello, hello.length, addr));
                } catch (Exception ignored) {}
            }
        }
    }

    private void initSockets() {
        closeSockets();
        try {
            DatagramSocket ws = new DatagramSocket();
            ws.setReceiveBufferSize(4 * 1024 * 1024);
            ws.setSendBufferSize(2 * 1024 * 1024);
            ws.setSoTimeout(250);
            PhysicalNetHelper.bindDatagramToWan(ws);
            wanSock = ws;
            startRecvThread(ws, false);

            Network wanNet = PhysicalNetHelper.getWanNetwork();
            Network lanNet = PhysicalNetHelper.getLanNetwork();
            if (lanNet != null && !lanNet.equals(wanNet)) {
                DatagramSocket ls = new DatagramSocket();
                ls.setReceiveBufferSize(4 * 1024 * 1024);
                ls.setSendBufferSize(2 * 1024 * 1024);
                ls.setSoTimeout(250);
                PhysicalNetHelper.bindDatagramToLan(ls);
                lanSock = ls;
                startRecvThread(ls, true);
            }
        } catch (Exception ignored) {}
    }

    private void closeSockets() {
        DatagramSocket ws = wanSock;
        DatagramSocket ls = lanSock;
        wanSock = null;
        lanSock = null;
        activeSock = null;
        if (ws != null) { try { ws.close(); } catch (Exception ignored) {} }
        if (ls != null) { try { ls.close(); } catch (Exception ignored) {} }
        closeSpraySocketsExcept(null);
    }

    private void closeSpraySocketsExcept(DatagramSocket keep) {
        synchronized (spraySocks) {
            for (DatagramSocket s : spraySocks) {
                if (s != null && s != keep && !s.isClosed()) {
                    try { s.close(); } catch (Exception ignored) {}
                }
            }
            spraySocks.clear();
            if (keep != null && !keep.isClosed()) {
                spraySocks.add(keep);
            }
        }
    }

    private void startRecvThread(DatagramSocket sock, boolean isLanSock) {
        Thread t = new Thread(() -> recvLoop(sock, isLanSock), isLanSock ? "NNP2-RecvLan" : "NNP2-RecvWan");
        t.setPriority(Thread.MAX_PRIORITY - 1);
        t.start();
    }

    private void recvLoop(DatagramSocket sock, boolean isLanSock) {
        byte[] buf = new byte[4096];
        DatagramPacket dp = new DatagramPacket(buf, buf.length);
        while (running.get() && !sock.isClosed()) {
            try {
                dp.setData(buf, 0, buf.length);
                sock.receive(dp);
                int len = dp.getLength();
                if (len < 8) continue;

                if (len >= 20 && buf[0] == 0x01 && buf[1] == 0x01) {
                    int[] outPort = new int[1];
                    String ip = parseStunResponse(buf, len, outPort);
                    if (ip != null) {
                        stunPubIp = ip;
                        stunPubPort = outPort[0];
                        CountDownLatch l = stunLatch;
                        if (l != null) l.countDown();
                    }
                    continue;
                }

                if (buf[0] != MAGIC[0] || buf[1] != MAGIC[1] || buf[2] != MAGIC[2] || buf[3] != MAGIC[3]) {
                    continue;
                }

                byte ptype = buf[4];
                if (ptype == PTYPE_FRAME_FRAG && len >= 16) {
                    lastRecvMs = System.currentTimeMillis();
                    handleFragment(buf, len);
                } else if (ptype == PTYPE_FEC && len >= 20) {
                    lastRecvMs = System.currentTimeMillis();
                    handleFecPacket(buf, len);
                } else if (ptype == PTYPE_PONG && len >= 24) {
                    handlePong(sock, isLanSock, (InetSocketAddress) dp.getSocketAddress(), buf, len);
                } else if (ptype == PTYPE_CTRL_ACK && len >= 20) {
                    lastRecvMs = System.currentTimeMillis();
                    handleCtrlAck(buf, len);
                } else if (ptype == PTYPE_SERVER_EVENT && len >= 20) {
                    lastRecvMs = System.currentTimeMillis();
                    handleServerEvent(buf, len);
                }
            } catch (java.net.SocketTimeoutException ignored) {
            } catch (Exception e) {
                if (!running.get() || sock.isClosed()) break;
            }
        }
    }

    private final Object routeLock = new Object();

    private void handlePong(DatagramSocket sock, boolean isLanSock, InetSocketAddress from, byte[] buf, int len) {
        if (len < 24 || from == null || sock == null || sock.isClosed()) return;
        for (int i = 0; i < 8; i++) {
            if (buf[16 + i] != sid[i]) return;
        }
        ByteBuffer bb = ByteBuffer.wrap(buf, 8, 8).order(ByteOrder.BIG_ENDIAN);
        long sentNs = bb.getLong();
        long nowNs = System.nanoTime();
        if (sentNs > 0L && nowNs >= sentNs) {
            int sample = (int) Math.max(1L, Math.min(999L, (nowNs - sentNs) / 1_000_000L));
            rttMs = rttMs == 0 ? sample : Math.round(rttMs * 0.65f + sample * 0.35f);
            if (minRttMs == 0 || sample < minRttMs) {
                minRttMs = sample;
            } else if (sample > minRttMs + 10) {
                minRttMs = Math.min(sample, minRttMs + 1);
            }
        }
        lastRecvMs = System.currentTimeMillis();

        boolean peerPriv = (buf[5] & 0x01) != 0 || PhysicalNetHelper.isPrivateLanHost(from.getAddress().getHostAddress());
        boolean wasConn;
        boolean promote;
        synchronized (routeLock) {
            // Critical: if another spray socket thread just won the race and closed this socket, abort!
            if (sock.isClosed()) return;
            DatagramSocket curActive = activeSock;
            promote = (activePeer == null || curActive == null || curActive.isClosed()
                    || (!activeIsLan && (isLanSock || peerPriv)));
            if (promote) {
                activeSock = sock;
                activePeer = from;
                activeIsLan = isLanSock || peerPriv;
                minRttMs = Math.max(1, rttMs);
            }
            wasConn = connected.getAndSet(true);
            healthyPongCount.incrementAndGet();
            if (!wasConn) {
                connectedSinceMs = System.currentTimeMillis();
            }
            if (!wasConn || promote) {
                DatagramSocket keepSpray = (activeSock == wanSock || activeSock == lanSock) ? null : activeSock;
                closeSpraySocketsExcept(keepSpray);
            }
        }
        if (!wasConn || promote) {
            Log.i("NNP2", "PONG hit peer=" + from.getAddress().getHostAddress() + ":" + from.getPort()
                    + " rtt=" + rttMs + "ms minRtt=" + minRttMs + "ms isLan=" + activeIsLan);
        }
        if (!wasConn) {
            awaitingKeyframe.set(true);
            sendHello(streamWanted.get());
        }
    }

    private void handleCtrlAck(byte[] buf, int len) {
        if (len < 20) return;
        for (int i = 0; i < 8; i++) {
            if (buf[12 + i] != sid[i]) return;
        }
        int seq = ByteBuffer.wrap(buf, 8, 4).order(ByteOrder.BIG_ENDIAN).getInt();
        CountDownLatch latch = pendingAcks.remove(seq);
        if (latch != null) latch.countDown();
    }

    private void handleServerEvent(byte[] buf, int len) {
        if (len <= 20) return;
        for (int i = 0; i < 8; i++) {
            if (buf[12 + i] != sid[i]) return;
        }
        int evSeq = ByteBuffer.wrap(buf, 8, 4).order(ByteOrder.BIG_ENDIAN).getInt();
        if (evSeq <= lastServerEvSeq && (lastServerEvSeq - evSeq) < 100000) return;
        lastServerEvSeq = evSeq;
        EventHandler eh = eventHandler;
        if (eh == null) return;
        try {
            String jsonStr = new String(buf, 20, len - 20, StandardCharsets.UTF_8);
            eh.onServerEvent(new JSONObject(jsonStr));
        } catch (Exception ignored) {}
    }

    private void handleFragment(byte[] buf, int len) {
        int rawFlags = buf[5] & 0xFF;
        boolean isRtx = (rawFlags & FLAG_RTX) != 0;
        int pktFlags = rawFlags & 0x07;

        ByteBuffer hdr = ByteBuffer.wrap(buf, 8, 8).order(ByteOrder.BIG_ENDIAN);
        int seq = hdr.getInt();
        int fragIdx = hdr.getShort() & 0xFFFF;
        int fragCnt = hdr.getShort() & 0xFFFF;
        int chunkLen = len - 16;
        if (fragCnt <= 0 || fragCnt > 2048 || fragIdx >= fragCnt || chunkLen < 0) return;

        if (isRtx) rtxRecvTotal.incrementAndGet();
        rxFragsWindow.incrementAndGet();

        PacketHandler cb = packetHandler;
        if (cb == null) return;

        if (pktFlags == FLAG_UNCHANGED && fragCnt == 1) {
            byte[] copy = new byte[chunkLen];
            System.arraycopy(buf, 16, copy, 0, chunkLen);
            onFrameAssembled(seq, pktFlags, copy, cb);
            return;
        }

        if (fragCnt == 1) {
            long now1 = System.currentTimeMillis();
            List<byte[]> earlyNacks = null;
            boolean askEarlyPli = false;
            synchronized (fragLock) {
                for (FragSlot s : fragSlots) {
                    if (s.seq > lastDeliveredSeq && s.seq < seq && s.gotCount > 0 && s.gotCount < s.fragCnt) {
                        if ((seq - s.seq) >= 12) {
                            s.clear();
                            askEarlyPli = true;
                        } else if ((now1 - s.lastNackMs) >= Math.max(16L, rttMs) && s.nackSentTimes < 6) {
                            byte[] npkt = buildNackForSlotLocked(s, now1);
                            if (npkt != null) {
                                if (earlyNacks == null) earlyNacks = new ArrayList<>(2);
                                earlyNacks.add(npkt);
                            }
                        }
                    }
                }
            }
            if (earlyNacks != null) {
                for (byte[] npkt : earlyNacks) {
                    if (sendToActive(npkt)) nackSentTotal.incrementAndGet();
                }
            }
            if (askEarlyPli) {
                awaitingKeyframe.set(true);
                sendPliThrottled();
            }
            byte[] copy = new byte[chunkLen];
            System.arraycopy(buf, 16, copy, 0, chunkLen);
            onFrameAssembled(seq, pktFlags, copy, cb);
            return;
        }

        long now = System.currentTimeMillis();
        byte[] assembled = null;
        List<byte[]> nackToSend = null;
        boolean needPli = false;

        synchronized (fragLock) {
            if (seq <= lastDeliveredSeq && pktFlags != FLAG_KEYFRAME) {
                return;
            }
            FragSlot target = findOrAllocateSlotLocked(seq, fragCnt, pktFlags, now);
            if (target == null) return;
            target.lastArrivalMs = now;

            if (target.parts[fragIdx] == null) {
                byte[] copy = new byte[chunkLen];
                System.arraycopy(buf, 16, copy, 0, chunkLen);
                target.parts[fragIdx] = copy;
                target.gotCount++;
                target.totalBytes += chunkLen;

                // Check if XOR-FEC can now immediately recover a remaining single missing packet in this group!
                int gIdx = fragIdx / FEC_GROUP_SIZE;
                if (target.fecGroups != null && gIdx < target.fecGroups.length && target.fecGroups[gIdx] != null) {
                    tryRecoverGroupWithFecLocked(target, target.fecGroups[gIdx]);
                }
            }

            // Detect gaps in older incomplete frames when a newer frame arrives -> trigger immediate NACK!
            for (FragSlot s : fragSlots) {
                if (s != target && s.seq > lastDeliveredSeq && s.seq < seq && s.gotCount > 0 && s.gotCount < s.fragCnt) {
                    if ((seq - s.seq) >= 9) {
                        // Too far behind (>150ms), abandon and ask for clean IDR
                        s.clear();
                        needPli = true;
                    } else if ((now - s.lastNackMs) >= Math.max(16L, rttMs) && s.nackSentTimes < 4) {
                        byte[] npkt = buildNackForSlotLocked(s, now);
                        if (npkt != null) {
                            if (nackToSend == null) nackToSend = new ArrayList<>(2);
                            nackToSend.add(npkt);
                        }
                    }
                }
            }

            if (target.gotCount == target.fragCnt) {
                assembled = extractCompleteSlotLocked(target);
            }
        }

        if (nackToSend != null) {
            for (byte[] npkt : nackToSend) {
                if (sendToActive(npkt)) nackSentTotal.incrementAndGet();
            }
        }
        if (needPli) {
            awaitingKeyframe.set(true);
            sendPliThrottled();
        }
        if (assembled != null) {
            onFrameAssembled(seq, pktFlags, assembled, cb);
        }
    }

    private void handleFecPacket(byte[] buf, int len) {
        if (len < 20) return;
        int pktFlags = buf[5] & 0x07;
        ByteBuffer hdr = ByteBuffer.wrap(buf, 6, 14).order(ByteOrder.BIG_ENDIAN);
        int groupCnt = hdr.getShort() & 0xFFFF;
        int seq = hdr.getInt();
        int groupStart = hdr.getShort() & 0xFFFF;
        int fragCnt = hdr.getShort() & 0xFFFF;
        int lenXor = hdr.getShort() & 0xFFFF;
        int maxChunkLen = hdr.getShort() & 0xFFFF;
        int payloadLen = len - 20;

        if (groupCnt < 2 || groupCnt > FEC_GROUP_SIZE || fragCnt <= 1 || fragCnt > 2048
                || groupStart + groupCnt > fragCnt || maxChunkLen <= 0 || payloadLen < maxChunkLen) {
            return;
        }

        PacketHandler cb = packetHandler;
        if (cb == null) return;

        long now = System.currentTimeMillis();
        byte[] assembled = null;
        synchronized (fragLock) {
            if (seq <= lastDeliveredSeq && pktFlags != FLAG_KEYFRAME) return;
            FragSlot target = findOrAllocateSlotLocked(seq, fragCnt, pktFlags, now);
            if (target == null || target.fecGroups == null) return;
            target.lastArrivalMs = now;

            int gIdx = groupStart / FEC_GROUP_SIZE;
            if (gIdx < target.fecGroups.length) {
                FecGroup fg = new FecGroup();
                fg.groupStart = groupStart;
                fg.groupCnt = groupCnt;
                fg.lenXor = lenXor;
                fg.xorPayload = new byte[maxChunkLen];
                System.arraycopy(buf, 20, fg.xorPayload, 0, maxChunkLen);
                target.fecGroups[gIdx] = fg;

                tryRecoverGroupWithFecLocked(target, fg);
                if (target.gotCount == target.fragCnt) {
                    assembled = extractCompleteSlotLocked(target);
                }
            }
        }

        if (assembled != null) {
            onFrameAssembled(seq, pktFlags, assembled, cb);
        }
    }

    private FragSlot findOrAllocateSlotLocked(int seq, int fragCnt, int pktFlags, long nowMs) {
        for (FragSlot s : fragSlots) {
            if (s.seq == seq && s.fragCnt == fragCnt) {
                return s;
            }
        }
        // Prefer an empty slot first
        for (FragSlot s : fragSlots) {
            if (s.seq < 0) {
                s.reset(seq, fragCnt, pktFlags, nowMs);
                return s;
            }
        }
        // Otherwise evict oldest slot
        FragSlot oldest = fragSlots[0];
        for (int i = 1; i < fragSlots.length; i++) {
            if (fragSlots[i].seq < oldest.seq) oldest = fragSlots[i];
        }
        oldest.reset(seq, fragCnt, pktFlags, nowMs);
        return oldest;
    }

    private void tryRecoverGroupWithFecLocked(FragSlot slot, FecGroup fg) {
        if (fg == null || fg.xorPayload == null || slot.parts == null) return;
        int missingCount = 0;
        int missingIdx = -1;
        int knownLenXor = 0;
        for (int i = fg.groupStart; i < fg.groupStart + fg.groupCnt; i++) {
            byte[] part = slot.parts[i];
            if (part == null) {
                missingCount++;
                missingIdx = i;
                if (missingCount > 1) return;
            } else {
                knownLenXor ^= part.length;
            }
        }
        if (missingCount != 1 || missingIdx < 0) return;

        int recLen = fg.lenXor ^ knownLenXor;
        if (recLen <= 0 || recLen > fg.xorPayload.length || recLen > 1500) return;

        byte[] recovered = new byte[recLen];
        System.arraycopy(fg.xorPayload, 0, recovered, 0, recLen);
        for (int i = fg.groupStart; i < fg.groupStart + fg.groupCnt; i++) {
            if (i == missingIdx) continue;
            byte[] part = slot.parts[i];
            int lim = Math.min(recLen, part.length);
            for (int b = 0; b < lim; b++) {
                recovered[b] ^= part[b];
            }
        }
        slot.parts[missingIdx] = recovered;
        slot.gotCount++;
        slot.totalBytes += recLen;
        fecRecoveredTotal.incrementAndGet();
        missingFragsWindow.incrementAndGet();
    }

    private byte[] extractCompleteSlotLocked(FragSlot slot) {
        byte[] out = new byte[slot.totalBytes];
        int off = 0;
        for (int i = 0; i < slot.fragCnt; i++) {
            byte[] p = slot.parts[i];
            if (p == null) return null;
            System.arraycopy(p, 0, out, off, p.length);
            off += p.length;
        }
        slot.clear();
        return out;
    }

    private byte[] buildNackForSlotLocked(FragSlot slot, long nowMs) {
        if (slot.parts == null) return null;
        int[] missing = new int[32];
        int mCnt = 0;
        for (int i = 0; i < slot.fragCnt && mCnt < 32; i++) {
            if (slot.parts[i] == null) {
                missing[mCnt++] = i;
            }
        }
        if (mCnt == 0) return null;
        slot.lastNackMs = nowMs;
        if (slot.gotCount > slot.lastNackGotCount) {
            slot.lastNackGotCount = slot.gotCount;
            slot.nackSentTimes = 1;
        } else {
            slot.nackSentTimes++;
        }
        missingFragsWindow.addAndGet(mCnt);

        ByteBuffer bb = ByteBuffer.allocate(28 + mCnt * 2).order(ByteOrder.BIG_ENDIAN);
        bb.put(MAGIC);
        bb.put(PTYPE_NACK);
        bb.put((byte) mCnt);
        bb.putShort((short) 0);
        bb.put(authTag);
        bb.put(sid);
        bb.putInt(slot.seq);
        for (int i = 0; i < mCnt; i++) {
            bb.putShort((short) missing[i]);
        }
        return bb.array();
    }

    private void onFrameAssembled(int seq, int pktFlags, byte[] fullPacket, PacketHandler cb) {
        List<byte[]> readyToDeliver = new ArrayList<>(2);
        boolean askPli = false;

        synchronized (fragLock) {
            if (pktFlags == FLAG_KEYFRAME) {
                awaitingKeyframe.set(false);
                holdFrames.clear();
                lastDeliveredSeq = seq;
                readyToDeliver.add(fullPacket);
                // Purge obsolete incomplete slots prior to IDR
                for (FragSlot s : fragSlots) {
                    if (s.seq >= 0 && s.seq < seq) s.clear();
                }
            } else if (pktFlags == FLAG_UNCHANGED) {
                if (seq > lastDeliveredSeq) {
                    lastDeliveredSeq = seq;
                }
                readyToDeliver.add(fullPacket);
            } else if (awaitingKeyframe.get()) {
                askPli = true;
            } else if (lastDeliveredSeq == 0 || seq == lastDeliveredSeq + 1) {
                lastDeliveredSeq = seq;
                readyToDeliver.add(fullPacket);
                while (!holdFrames.isEmpty()) {
                    Map.Entry<Integer, CompletedFrame> first = holdFrames.firstEntry();
                    if (first.getKey() == lastDeliveredSeq + 1) {
                        holdFrames.pollFirstEntry();
                        lastDeliveredSeq = first.getKey();
                        readyToDeliver.add(first.getValue().payload);
                    } else if (first.getKey() <= lastDeliveredSeq) {
                        holdFrames.pollFirstEntry();
                    } else {
                        break;
                    }
                }
            } else if (seq > lastDeliveredSeq + 1) {
                // Out-of-order completed frame waiting for NACK recovery of earlier frame
                holdFrames.put(seq, new CompletedFrame(pktFlags, fullPacket));
                if (holdFrames.size() > 8 || (seq - lastDeliveredSeq) >= 9) {
                    // Gap exceeded recovery window: request fresh IDR
                    holdFrames.clear();
                    awaitingKeyframe.set(true);
                    askPli = true;
                }
            }
        }

        if (askPli) {
            sendPliThrottled();
        }
        for (byte[] p : readyToDeliver) {
            cb.onNnf2Packet(p, 0, p.length);
        }
    }

    private void ensureSpraySockets(int targetCount) {
        synchronized (spraySocks) {
            while (spraySocks.size() < targetCount && running.get()) {
                try {
                    DatagramSocket es = new DatagramSocket();
                    es.setReceiveBufferSize(512 * 1024);
                    es.setSendBufferSize(256 * 1024);
                    es.setSoTimeout(250);
                    PhysicalNetHelper.bindDatagramToWan(es);
                    spraySocks.add(es);
                    startRecvThread(es, false);
                } catch (Exception e) {
                    break;
                }
            }
        }
    }

    private void performHandshakeAttempt() {
        DatagramSocket ws = wanSock;
        if (ws == null || ws.isClosed()) return;

        int attempt = handshakeAttemptCount++;
        boolean symSpray = attempt >= 1;
        if (symSpray) {
            ensureSpraySockets(20);
        }

        stunPubIp = null;
        stunPubPort = 0;
        stunLatch = new CountDownLatch(1);
        sendStunRequest(ws);
        try { stunLatch.await(420, TimeUnit.MILLISECONDS); } catch (InterruptedException ignored) {}

        JSONArray myCands = buildLocalCandidates();
        JSONObject offer = new JSONObject();
        try {
            offer.put("t", "p2p_offer");
            offer.put("sid", sidHex);
            offer.put("sym_spray", symSpray);
            offer.put("cands", myCands);
        } catch (Exception ignored) {
            return;
        }
        Log.i("NNP2", "offer sid=" + sidHex + " attempt=" + attempt + " symSpray=" + symSpray
                + " stun=" + stunPubIp + ":" + stunPubPort + " cands=" + myCands.length());

        SignalingSender ss = signalingSender;
        boolean sentViaWs = ss != null && ss.sendOfferViaWs(offer);
        if (!sentViaWs && !signalBaseUrl.isEmpty()) {
            try {
                HostAgentClient http = new HostAgentClient();
                JSONObject ans = http.postJsonRawUrl(signalBaseUrl + "/api/p2p/offer", token, offer, 2200);
                onSignalingAnswer(ans);
            } catch (Exception e) {
                Log.w("NNP2", "http offer failed: " + e.getMessage());
            }
        }

        for (int round = 0; round < 8 && running.get() && !isConnected(); round++) {
            List<PeerCandidate> snap;
            synchronized (candLock) {
                snap = new ArrayList<>(remoteCands);
            }
            if (!snap.isEmpty()) {
                sendPunchAndHelloBurst(snap, 1);
            }
            sleepQuiet(125);
        }
    }

    private JSONArray buildLocalCandidates() {
        JSONArray arr = new JSONArray();
        try {
            int wanLocalPort = (wanSock != null && !wanSock.isClosed()) ? wanSock.getLocalPort() : 0;
            if (wanLocalPort > 0) {
                for (String v6 : PhysicalNetHelper.getLocalGlobalIpv6s()) {
                    JSONObject c6 = new JSONObject();
                    c6.put("ip", v6);
                    c6.put("port", wanLocalPort);
                    c6.put("kind", "ipv6");
                    arr.put(c6);
                }
            }
            if (stunPubIp != null && stunPubPort > 0) {
                JSONObject w = new JSONObject();
                w.put("ip", stunPubIp);
                w.put("port", stunPubPort);
                w.put("kind", "wan");
                arr.put(w);
            }
            int portForLan = (lanSock != null && !lanSock.isClosed())
                    ? lanSock.getLocalPort()
                    : wanLocalPort;
            if (portForLan > 0) {
                for (String lip : PhysicalNetHelper.getLocalLanIpv4s()) {
                    JSONObject l = new JSONObject();
                    l.put("ip", lip);
                    l.put("port", portForLan);
                    l.put("kind", "lan");
                    arr.put(l);
                }
            }
        } catch (Exception ignored) {}
        return arr;
    }

    private void sendPunchAndHelloBurst(List<PeerCandidate> cands, int repeats) {
        if (cands == null) return;
        byte[] hello = buildHelloPacket(streamWanted.get());
        List<DatagramSocket> sprayCopy;
        synchronized (spraySocks) {
            sprayCopy = new ArrayList<>(spraySocks);
        }
        for (int r = 0; r < repeats && running.get(); r++) {
            for (PeerCandidate c : cands) {
                try {
                    InetSocketAddress addr = new InetSocketAddress(InetAddress.getByName(c.ip), c.port);
                    if ("lan".equals(c.kind) && lanSock != null && !lanSock.isClosed()) {
                        lanSock.send(new DatagramPacket(hello, hello.length, addr));
                    }
                    if (wanSock != null && !wanSock.isClosed()) {
                        wanSock.send(new DatagramPacket(hello, hello.length, addr));
                    }
                    if ("wan".equals(c.kind)) {
                        for (DatagramSocket es : sprayCopy) {
                            if (es != null && !es.isClosed()) {
                                es.send(new DatagramPacket(hello, hello.length, addr));
                            }
                        }
                    }
                } catch (Exception ignored) {}
            }
            if (isEmulator() && wanSock != null && !wanSock.isClosed()) {
                for (int emuPort : new int[]{48082, 48081}) {
                    try {
                        InetSocketAddress emuAddr = new InetSocketAddress(InetAddress.getByName("10.0.2.2"), emuPort);
                        wanSock.send(new DatagramPacket(hello, hello.length, emuAddr));
                    } catch (Exception ignored) {}
                }
            }
        }
    }

    private byte[] buildHelloPacket(boolean active) {
        int hFlags = active ? (preferH264 ? 0x03 : 0x01) : 0x00;
        ByteBuffer bb = ByteBuffer.allocate(40).order(ByteOrder.BIG_ENDIAN);
        bb.put(MAGIC);
        bb.put(PTYPE_HELLO);
        bb.put((byte) hFlags);
        bb.putShort((short) 0);
        bb.put(authTag);
        bb.putLong(System.nanoTime());
        bb.put(sid);
        // +8B QoS extension tail for the host-side link-pressure BWE
        bb.putShort((short) Math.min(65535, Math.max(0, minRttMs)));
        bb.putShort((short) Math.min(65535, Math.max(0, rttMs)));
        bb.putShort((short) Math.min(1000, Math.max(0, currentLossPermille)));
        bb.putShort((short) (fecRecoveredTotal.get() & 0xFFFF));
        return bb.array();
    }

    private void sendHello(boolean active) {
        sendToActive(buildHelloPacket(active));
    }

    private void sendPliThrottled() {
        long now = System.currentTimeMillis();
        if (now - lastPliSentMs < PLI_MIN_INTERVAL_MS) return;
        lastPliSentMs = now;
        pliSentTotal.incrementAndGet();
        ByteBuffer bb = ByteBuffer.allocate(24).order(ByteOrder.BIG_ENDIAN);
        bb.put(MAGIC);
        bb.put(PTYPE_PLI);
        bb.put((byte) 0);
        bb.putShort((short) 0);
        bb.put(authTag);
        bb.put(sid);
        sendToActive(bb.array());
    }

    private void sendByeQuiet() {
        ByteBuffer bb = ByteBuffer.allocate(24).order(ByteOrder.BIG_ENDIAN);
        bb.put(MAGIC);
        bb.put(PTYPE_BYE);
        bb.put((byte) 0);
        bb.putShort((short) 0);
        bb.put(authTag);
        bb.put(sid);
        sendToActive(bb.array());
    }

    private boolean sendToActive(byte[] payload) {
        DatagramSocket s = activeSock;
        InetSocketAddress peer = activePeer;
        if (s == null || peer == null || s.isClosed()) return false;
        try {
            s.send(new DatagramPacket(payload, payload.length, peer));
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    public static ProbeResult quickProbe(Context ctx, String signalBaseUrl, String token, int timeoutMs) {
        if (signalBaseUrl == null || signalBaseUrl.isEmpty()) return null;
        PhysicalNetHelper.init(ctx);
        byte[] tag = computeAuthTag(token == null ? "" : token);
        byte[] probeSid = new byte[8];
        new SecureRandom().nextBytes(probeSid);
        String probeSidHex = toHex(probeSid);

        DatagramSocket ws = null;
        DatagramSocket ls = null;
        try {
            ws = new DatagramSocket();
            ws.setSoTimeout(400);
            PhysicalNetHelper.bindDatagramToWan(ws);

            sendStunRequest(ws);
            String pubIp = null;
            int pubPort = 0;
            byte[] buf = new byte[1024];
            long stunDeadline = System.currentTimeMillis() + 420L;
            while (System.currentTimeMillis() < stunDeadline) {
                try {
                    DatagramPacket dp = new DatagramPacket(buf, buf.length);
                    ws.receive(dp);
                    if (dp.getLength() >= 20 && buf[0] == 0x01 && buf[1] == 0x01) {
                        int[] outP = new int[1];
                        String ip = parseStunResponse(buf, dp.getLength(), outP);
                        if (ip != null) {
                            pubIp = ip;
                            pubPort = outP[0];
                            break;
                        }
                    }
                } catch (Exception ignored) {
                    break;
                }
            }

            Network wanNet = PhysicalNetHelper.getWanNetwork();
            Network lanNet = PhysicalNetHelper.getLanNetwork();
            if (lanNet != null && !lanNet.equals(wanNet)) {
                ls = new DatagramSocket();
                ls.setSoTimeout(35);
                PhysicalNetHelper.bindDatagramToLan(ls);
            }

            JSONArray myCands = new JSONArray();
            for (String v6 : PhysicalNetHelper.getLocalGlobalIpv6s()) {
                JSONObject c6 = new JSONObject();
                c6.put("ip", v6);
                c6.put("port", ws.getLocalPort());
                c6.put("kind", "ipv6");
                myCands.put(c6);
            }
            if (pubIp != null && pubPort > 0) {
                JSONObject w = new JSONObject();
                w.put("ip", pubIp);
                w.put("port", pubPort);
                w.put("kind", "wan");
                myCands.put(w);
            }
            int portLan = ls != null ? ls.getLocalPort() : ws.getLocalPort();
            for (String lip : PhysicalNetHelper.getLocalLanIpv4s()) {
                JSONObject l = new JSONObject();
                l.put("ip", lip);
                l.put("port", portLan);
                l.put("kind", "lan");
                myCands.put(l);
            }

            JSONObject offer = new JSONObject();
            offer.put("t", "p2p_offer");
            offer.put("sid", probeSidHex);
            offer.put("cands", myCands);

            HostAgentClient cli = new HostAgentClient();
            String base = signalBaseUrl.endsWith("/") ? signalBaseUrl.substring(0, signalBaseUrl.length() - 1) : signalBaseUrl;
            JSONObject ans = cli.postJsonRawUrl(base + "/api/p2p/offer", token, offer, Math.min(timeoutMs + 500, 1800));
            List<PeerCandidate> remote = parseCandidates(ans.optJSONArray("cands"));
            Log.i("NNP2", "quickProbe stun=" + pubIp + ":" + pubPort + " ansCands=" + remote.size());
            if (isEmulator()) {
                remote.add(new PeerCandidate("10.0.2.2", 48082, "lan"));
                remote.add(new PeerCandidate("10.0.2.2", 48081, "lan"));
            }
            if (remote.isEmpty()) return null;

            long deadline = System.currentTimeMillis() + Math.max(400, timeoutMs);
            ws.setSoTimeout(65);
            while (System.currentTimeMillis() < deadline) {
                ByteBuffer hb = ByteBuffer.allocate(32).order(ByteOrder.BIG_ENDIAN);
                hb.put(MAGIC).put(PTYPE_HELLO).put((byte) 0).putShort((short) 0)
                        .put(tag).putLong(System.nanoTime()).put(probeSid);
                byte[] hello = hb.array();
                for (PeerCandidate c : remote) {
                    try {
                        InetSocketAddress a = new InetSocketAddress(InetAddress.getByName(c.ip), c.port);
                        if ("lan".equals(c.kind) && ls != null) {
                            ls.send(new DatagramPacket(hello, hello.length, a));
                        }
                        ws.send(new DatagramPacket(hello, hello.length, a));
                    } catch (Exception ignored) {}
                }

                for (DatagramSocket s : new DatagramSocket[]{ls, ws}) {
                    if (s == null) continue;
                    try {
                        DatagramPacket dp = new DatagramPacket(buf, buf.length);
                        s.receive(dp);
                        int len = dp.getLength();
                        if (len >= 24 && buf[0] == 'N' && buf[1] == 'N' && buf[2] == 'P' && buf[3] == '2' && buf[4] == PTYPE_PONG) {
                            boolean match = true;
                            for (int i = 0; i < 8; i++) {
                                if (buf[16 + i] != probeSid[i]) { match = false; break; }
                            }
                            if (!match) continue;
                            long sentNs = ByteBuffer.wrap(buf, 8, 8).order(ByteOrder.BIG_ENDIAN).getLong();
                            int rtt = (int) Math.max(1L, Math.min(999L, (System.nanoTime() - sentNs) / 1_000_000L));
                            InetSocketAddress from = (InetSocketAddress) dp.getSocketAddress();
                            String ep = from.getAddress().getHostAddress() + ":" + from.getPort();
                            boolean priv = (buf[5] & 0x01) != 0 || PhysicalNetHelper.isPrivateLanHost(from.getAddress().getHostAddress());

                            ByteBuffer bye = ByteBuffer.allocate(24).order(ByteOrder.BIG_ENDIAN);
                            bye.put(MAGIC).put(PTYPE_BYE).put((byte) 0).putShort((short) 0).put(tag).put(probeSid);
                            s.send(new DatagramPacket(bye.array(), bye.capacity(), from));
                            Log.i("NNP2", "quickProbe HIT ep=" + ep + " rtt=" + rtt + "ms priv=" + priv);
                            return new ProbeResult(true, priv, rtt, ep);
                        }
                    } catch (Exception ignored) {}
                }
            }
            Log.i("NNP2", "quickProbe timeout without PONG");
        } catch (Exception e) {
            Log.w("NNP2", "quickProbe err: " + e.getMessage());
        } finally {
            if (ws != null) { try { ws.close(); } catch (Exception ignored) {} }
            if (ls != null) { try { ls.close(); } catch (Exception ignored) {} }
        }
        return null;
    }

    private static List<PeerCandidate> parseCandidates(JSONArray arr) {
        List<PeerCandidate> out = new ArrayList<>();
        if (arr == null) return out;
        for (int i = 0; i < arr.length(); i++) {
            JSONObject o = arr.optJSONObject(i);
            if (o == null) continue;
            String ip = o.optString("ip", "").trim();
            int port = o.optInt("port", 0);
            String kind = o.optString("kind", "wan");
            if (!ip.isEmpty() && port > 0 && port <= 65535) {
                out.add(new PeerCandidate(ip, port, kind));
            }
        }
        return out;
    }

    private static void sendStunRequest(DatagramSocket sock) {
        if (STUN_HOST.isEmpty()) return;
        try {
            byte[] txid = new byte[12];
            new SecureRandom().nextBytes(txid);
            ByteBuffer bb = ByteBuffer.allocate(20).order(ByteOrder.BIG_ENDIAN);
            bb.putShort((short) 0x0001);
            bb.putShort((short) 0x0000);
            bb.putInt(STUN_MAGIC_COOKIE);
            bb.put(txid);
            byte[] req = bb.array();
            sock.send(new DatagramPacket(req, req.length, InetAddress.getByName(STUN_HOST), STUN_PORT));
        } catch (Exception ignored) {}
    }

    private static String parseStunResponse(byte[] data, int len, int[] outPort) {
        if (len < 20) return null;
        ByteBuffer bb = ByteBuffer.wrap(data, 0, len).order(ByteOrder.BIG_ENDIAN);
        int msgType = bb.getShort(0) & 0xFFFF;
        int cookie = bb.getInt(4);
        if (msgType != 0x0101 || cookie != STUN_MAGIC_COOKIE) return null;

        String fallbackIp = null;
        int fallbackPort = 0;
        int pos = 20;
        while (pos + 4 <= len) {
            int attrType = bb.getShort(pos) & 0xFFFF;
            int attrLen = bb.getShort(pos + 2) & 0xFFFF;
            int valPos = pos + 4;
            if (valPos + attrLen > len) break;
            if (attrType == 0x0020 && attrLen >= 8 && (data[valPos + 1] & 0xFF) == 0x01) {
                int port = (bb.getShort(valPos + 2) & 0xFFFF) ^ (STUN_MAGIC_COOKIE >>> 16);
                int rawIp = bb.getInt(valPos + 4) ^ STUN_MAGIC_COOKIE;
                outPort[0] = port;
                return ((rawIp >>> 24) & 0xFF) + "." + ((rawIp >>> 16) & 0xFF) + "."
                        + ((rawIp >>> 8) & 0xFF) + "." + (rawIp & 0xFF);
            }
            if (attrType == 0x0001 && attrLen >= 8 && (data[valPos + 1] & 0xFF) == 0x01 && fallbackIp == null) {
                fallbackPort = bb.getShort(valPos + 2) & 0xFFFF;
                fallbackIp = (data[valPos + 4] & 0xFF) + "." + (data[valPos + 5] & 0xFF) + "."
                        + (data[valPos + 6] & 0xFF) + "." + (data[valPos + 7] & 0xFF);
            }
            pos += 4 + ((attrLen + 3) & ~3);
        }
        if (fallbackIp != null) {
            outPort[0] = fallbackPort;
        }
        return fallbackIp;
    }

    private static byte[] computeAuthTag(String tok) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] full = md.digest(("nnp2:" + (tok == null ? "" : tok)).getBytes(StandardCharsets.UTF_8));
            return Arrays.copyOf(full, 8);
        } catch (Exception e) {
            return new byte[8];
        }
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) sb.append(String.format("%02x", b & 0xFF));
        return sb.toString();
    }

    private static boolean isEmulator() {
        return Build.FINGERPRINT.contains("generic")
                || Build.MODEL.contains("Emulator")
                || Build.MODEL.contains("sdk_gphone");
    }

    private static void sleepQuiet(long ms) {
        try { Thread.sleep(ms); } catch (InterruptedException ignored) {}
    }
}

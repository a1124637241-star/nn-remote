package com.yg.nnremote.core;

import android.content.Context;
import android.os.Build;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;

/**
 * 智能连接路由（物理网卡直连优先 + 自动绕过手机 VPN/代理）：
 * 1) 始终通过 PhysicalNetHelper 绑定物理 Wi-Fi / 蜂窝网卡直连访问中继或局域网
 * 2) 并发端到端探测局域网候选，命中即直连 + Sunshine 硬件低延迟串流
 * 3) 仅在无 VPN 且 EasyTier 实测比物理直连云通道更快时才选 127.0.0.1:48080，否则秒进物理直连云通道
 */
public class P2PRouteManager {
    public static class RouteResult {
        public final boolean reachable;
        public final boolean sunshineDirectReady;
        public final boolean webrtcReady;
        public final boolean usingBuiltInEasyTier;
        public final String sunshineHost;
        public final String agentBaseUrl;
        public final String label;
        public final int rttMs;
        public final String diagSummary;
        public final JSONObject cachedInfo;

        public RouteResult(boolean reachable, boolean sunshineDirectReady, boolean webrtcReady,
                           boolean usingBuiltInEasyTier, String sunshineHost, String agentBaseUrl,
                           String label, int rttMs, String diagSummary, JSONObject cachedInfo) {
            this.reachable = reachable;
            this.sunshineDirectReady = sunshineDirectReady;
            this.webrtcReady = webrtcReady;
            this.usingBuiltInEasyTier = usingBuiltInEasyTier;
            this.sunshineHost = sunshineHost;
            this.agentBaseUrl = agentBaseUrl;
            this.label = label;
            this.rttMs = rttMs;
            this.diagSummary = diagSummary;
            this.cachedInfo = cachedInfo;
        }
    }

    private static volatile Process easytierProc;
    private static final StringBuilder easyTierLog = new StringBuilder();
    private static final int[] BASE_FORWARD_TCP_PORTS = {47984, 47989, 48010};
    private static final int[] FORWARD_UDP_PORTS = {47998, 47999, 48000, 48010};

    public static synchronized void stopBuiltInEasyTier() {
        if (easytierProc != null) {
            try { easytierProc.destroyForcibly(); } catch (Exception ignored) {}
            easytierProc = null;
        }
    }

    public static String getBuiltInLogs() {
        synchronized (easyTierLog) {
            return easyTierLog.toString();
        }
    }

    public static int tcpPing(String ip, int port, int timeoutMs) {
        return PhysicalNetHelper.connectTcpDirect(ip, port, timeoutMs);
    }

    /**
     * End-to-end HTTP /api/health probe over physical network (Proxy.NO_PROXY).
     */
    public static int httpHealthPing(String baseUrl, int timeoutMs) {
        long t0 = System.nanoTime();
        try {
            OkHttpClient cli = PhysicalNetHelper.getProbeClientForUrl(baseUrl, timeoutMs);
            Request req = new Request.Builder()
                    .url(baseUrl + "/api/health")
                    .header("Connection", "close")
                    .get()
                    .build();
            try (Response resp = cli.newCall(req).execute()) {
                if (!resp.isSuccessful() || resp.body() == null) return -1;
                String body = resp.body().string();
                if (!body.contains("nn-host-agent")) return -1;
            }
            return (int) Math.max(1, (System.nanoTime() - t0) / 1_000_000L);
        } catch (Exception e) {
            return -1;
        }
    }

    public static RouteResult probeAndConnect(Context ctx, NnConfig cfg) {
        PhysicalNetHelper.init(ctx);
        StringBuilder diag = new StringBuilder();
        Set<String> candidates = new LinkedHashSet<>();

        if (cfg.customHostIp != null && !cfg.customHostIp.isEmpty()) {
            candidates.add(cfg.customHostIp);
        }
        if (Build.FINGERPRINT.contains("generic") || Build.MODEL.contains("Emulator") || Build.MODEL.contains("sdk_gphone")) {
            candidates.add("10.0.2.2");
        }

        boolean onlineTmp = false;
        int relayRtt = -1;
        JSONObject cachedInfoTmp = null;
        String rawRelay = cfg.relayUrl == null ? "" : cfg.relayUrl.trim();
        final String relayBase = rawRelay.endsWith("/") ? rawRelay.substring(0, rawRelay.length() - 1) : rawRelay;

        HostAgentClient probeHttp = new HostAgentClient();
        if (!relayBase.isEmpty()) {
            long t0 = System.nanoTime();
            try {
                JSONObject info = probeHttp.getJsonRawUrl(relayBase + "/api/info", cfg.agentToken);
                relayRtt = (int) Math.max(1, (System.nanoTime() - t0) / 1_000_000L);
                int warmRtt = httpHealthPing(relayBase, 1200);
                if (warmRtt > 0) {
                    relayRtt = warmRtt;
                }
                onlineTmp = info.optBoolean("ok", true);
                cachedInfoTmp = info;
                JSONArray ips = info.optJSONArray("ips");
                if (ips != null) {
                    for (int i = 0; i < ips.length(); i++) {
                        String ip = ips.optString(i, "").trim();
                        if (!ip.isEmpty() && !ip.startsWith("100.") && !ip.startsWith("198.18.")) {
                            candidates.add(ip);
                        }
                    }
                }
                diag.append("云端信令通道: 在线 (").append(relayRtt).append(" ms)\n");
            } catch (Exception e) {
                diag.append("云端中继状态: 暂不可达 (").append(e.getMessage()).append(")\n");
            }
        }
        final boolean relayHostOnline = onlineTmp;
        final JSONObject finalCachedInfo = cachedInfoTmp;

        for (String lan : cfg.lanCandidates) {
            if (lan != null && !lan.isEmpty()) candidates.add(lan);
        }
        if (cfg.hasEasyTier()) candidates.add(cfg.easytierVirtualHost);

        final int hostPort = cfg.effectiveHostPort();
        // Concurrent HTTP health probe across physical LAN & direct candidates
        ExecutorService pool = Executors.newFixedThreadPool(Math.max(2, candidates.size()));
        List<Callable<RouteResult>> tasks = new ArrayList<>();
        for (String ip : candidates) {
            tasks.add(() -> {
                String candidateUrl = "http://" + ip + ":" + hostPort;
                int rttAgent = httpHealthPing(candidateUrl, 800);
                int rttSun = tcpPing(ip, 47989, 700);
                if (rttAgent >= 0) {
                    boolean directSun = rttSun >= 0 && !ip.equals("127.0.0.1");
                    String tag = "10.0.2.2".equals(ip) ? "本机P2P" : "局域网P2P";
                    return new RouteResult(true, directSun, true,
                            false, directSun ? ip : "", candidateUrl, tag, rttAgent, "", finalCachedInfo);
                }
                return null;
            });
        }

        try {
            List<Future<RouteResult>> futures = pool.invokeAll(tasks);
            RouteResult best = null;
            for (Future<RouteResult> f : futures) {
                RouteResult r = f.get();
                if (r != null && (best == null || r.rttMs < best.rttMs)) {
                    best = r;
                }
            }
            if (best != null) {
                diag.append("直连探测: ").append(best.label).append(" (").append(best.rttMs).append(" ms)");
                return new RouteResult(true, best.sunshineDirectReady, best.webrtcReady,
                        false, best.sunshineHost, best.agentBaseUrl, best.label, best.rttMs, diag.toString(), finalCachedInfo);
            }
        } catch (Exception ignored) {
        } finally {
            pool.shutdownNow();
        }
        diag.append("局域网探测: 未命中同网段主机\n");

        // Native in-process UDP hole punching over physical WAN/LAN interfaces (bypasses phone VPN/FlClash)
        if (relayHostOnline && !"webrtc".equals(cfg.preferredEngine)) {
            UdpP2PClient.ProbeResult p2pProbe = UdpP2PClient.quickProbe(ctx, relayBase, cfg.agentToken, 750);
            if (p2pProbe != null && p2pProbe.connected) {
                String p2pLbl = p2pProbe.isLan ? "局域网P2P" : "P2P直连";
                diag.append("P2P直连打洞: 成功 (")
                        .append(p2pProbe.peerEndpoint)
                        .append(" · ")
                        .append(p2pProbe.rttMs)
                        .append(" ms)");
                return new RouteResult(true, false, true, false,
                        "", relayBase, p2pLbl, p2pProbe.rttMs, diag.toString(), finalCachedInfo);
            }
            diag.append("P2P直连打洞: 未穿透（进入串流后将继续后台打洞，当前由云端中继兜底）\n");
        }

        boolean vpnActive = PhysicalNetHelper.isVpnActive();
        // Built-in EasyTier P2P fallback only when VPN is off
        if (!"webrtc".equals(cfg.preferredEngine) && !vpnActive && cfg.hasEasyTier()) {
            boolean launched = startBuiltInEasyTier(ctx, cfg);
            diag.append("直连加速服务: ").append(launched ? "启动中..." : "系统环境限制未启用").append("\n");
            if (launched) {
                for (int i = 0; i < 6; i++) {
                    if (easytierProc == null || !easytierProc.isAlive()) {
                        appendLog("[P2P] exited early, using physical relay channel");
                        break;
                    }
                    String localEasyTierUrl = "http://127.0.0.1:" + hostPort;
                    int rttAgent = httpHealthPing(localEasyTierUrl, 650);
                    if (rttAgent >= 0) {
                        if (!relayHostOnline || relayRtt < 0 || rttAgent < relayRtt - 15) {
                            diag.append("高速直连隧道: 端到端校验通过 (").append(rttAgent).append(" ms)");
                            return new RouteResult(true, false, true, true,
                                    "", localEasyTierUrl,
                                    "P2P直连", rttAgent, diag.toString(), finalCachedInfo);
                        } else {
                            diag.append("物理云端通道更快 (").append(relayRtt).append(" ms < ").append(rttAgent).append(" ms)");
                            break;
                        }
                    }
                    try { Thread.sleep(300); } catch (InterruptedException ignored) { break; }
                }
            }
        }

        if (relayHostOnline) {
            diag.append("云端中继: 已就绪 (").append(relayRtt).append(" ms)");
            return new RouteResult(true, false, true, false,
                    "", relayBase, "云端中继", Math.max(1, relayRtt), diag.toString(), finalCachedInfo);
        }

        return new RouteResult(false, false, false, false,
                "", "", "离线", -1, diag.toString(), null);
    }

    private static void appendLog(String line) {
        synchronized (easyTierLog) {
            if (easyTierLog.length() > 8000) easyTierLog.delete(0, 4000);
            easyTierLog.append(line).append('\n');
        }
    }

    private static synchronized boolean startBuiltInEasyTier(Context ctx, NnConfig cfg) {
        if (easytierProc != null && easytierProc.isAlive()) return true;
        File bin = new File(ctx.getApplicationInfo().nativeLibraryDir, "libeasytier_node.so");
        if (!bin.exists()) {
            appendLog("[P2P] binary missing: " + bin.getAbsolutePath());
            return false;
        }
        if (!bin.canExecute()) {
            //noinspection ResultOfMethodCallIgnored
            bin.setExecutable(true);
        }

        List<String> cmd = new ArrayList<>();
        cmd.add(bin.getAbsolutePath());
        cmd.add("--no-listener");
        cmd.add("-d");
        cmd.add("--no-tun");
        cmd.add("--use-smoltcp");
        cmd.add("-r");
        cmd.add("0");
        cmd.add("--bind-device");
        cmd.add("false");
        cmd.add("--disable-upnp");
        cmd.add("true");
        cmd.add("--disable-ipv6");
        cmd.add("true");
        cmd.add("--latency-first");
        cmd.add("--network-name");
        cmd.add(cfg.easytierNetName);
        cmd.add("--network-secret");
        cmd.add(cfg.easytierNetSecret);
        cmd.add("-p");
        cmd.add(cfg.easytierNode);
        cmd.add("-p");
        cmd.add(cfg.easytierUdpNode);
        String stun = cfg.effectiveStunHost();
        if (!stun.isEmpty()) {
            cmd.add("--stun-servers");
            cmd.add(stun + ":" + cfg.effectiveStunPort());
        }
        cmd.add("--hostname");
        cmd.add("android-" + Build.MODEL.replaceAll("\\s+", "_"));

        String target = cfg.easytierVirtualHost;
        Set<Integer> tcpPorts = new LinkedHashSet<>();
        for (int p : BASE_FORWARD_TCP_PORTS) tcpPorts.add(p);
        tcpPorts.add(cfg.effectiveHostPort());
        for (int p : tcpPorts) {
            cmd.add("--port-forward");
            cmd.add("tcp://127.0.0.1:" + p + "/" + target + ":" + p);
        }
        for (int p : FORWARD_UDP_PORTS) {
            cmd.add("--port-forward");
            cmd.add("udp://127.0.0.1:" + p + "/" + target + ":" + p);
        }

        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectErrorStream(true);
            pb.directory(ctx.getFilesDir());
            easytierProc = pb.start();
            appendLog("[P2P] started");
            new Thread(() -> {
                try (BufferedReader br = new BufferedReader(new InputStreamReader(easytierProc.getInputStream()))) {
                    String line;
                    while ((line = br.readLine()) != null) appendLog(line);
                } catch (Exception ignored) {}
            }, "P2P-Logger").start();
            return true;
        } catch (Throwable t) {
            appendLog("[P2P] start failed: " + t.getMessage());
            return false;
        }
    }
}
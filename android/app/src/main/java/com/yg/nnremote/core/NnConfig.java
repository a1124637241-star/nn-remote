package com.yg.nnremote.core;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

public class NnConfig {
    private static final String PREF = "nn_remote_prefs";

    public String uniqueId = "";
    public String clientName = "nn远程";
    public String agentToken = "";
    /** 自建中继地址，如 https://relay.example.com:34433/nn；空 = 只走局域网直连 */
    public String relayUrl = "";
    /** P2P 打洞用的 STUN 主机（空则用中继主机；都空则不打洞） */
    public String stunHost = "";
    /** P2P 打洞用的 STUN 端口（默认 3478） */
    public int stunPort = 3478;
    /** 电脑端 Host Agent HTTP 端口（默认 48080） */
    public int hostPort = 48080;
    public String easytierNode = "";
    public String easytierUdpNode = "";
    public String easytierVirtualHost = "";
    public String easytierNetName = "";
    public String easytierNetSecret = "";
    public List<String> lanCandidates = new ArrayList<>();
    public String hostName = "";

    public String customHostIp;
    public String preferredEngine; // auto | sunshine | webrtc
    public String defaultControlMode; // pointer_mode | touch_mode | mode_vk
    public float pointerSensitivity;
    public int streamWidth;
    public int streamHeight;
    public int streamFps;
    public int streamBitrateKbps;

    public boolean autoAdaptPhone;
    public boolean showHud;
    public boolean showCornerButtons;
    public boolean showThumbMouse;
    public boolean pinchToZoom;
    public boolean scrollFollowFinger;
    public boolean clickVibrate;
    public int autoHideToolbarMode; // 0=never, 1=hide_with_vk, 2=auto_hide
    public boolean autoLockOnExit;
    public boolean preferPortrait;
    public boolean autoPopupIme;

    public boolean rightCtrlToWin;
    public boolean rightAltToEsc;
    public boolean capsToTab;
    public int vkOpacityPct; // 20..100
    public String qualityPreset; // auto | hd | uhd | origin | custom

    public static NnConfig load(Context ctx) {
        NnConfig cfg = new NnConfig();
        SharedPreferences sp = ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE);
        cfg.uniqueId = sp.getString("unique_id", "");
        if (cfg.uniqueId.isEmpty()) {
            // 每台手机随机生成一个客户端 ID（原来写死成同一个值）
            byte[] b = new byte[8];
            new java.security.SecureRandom().nextBytes(b);
            StringBuilder hex = new StringBuilder();
            for (byte x : b) hex.append(String.format("%02X", x));
            cfg.uniqueId = hex.toString();
            sp.edit().putString("unique_id", cfg.uniqueId).apply();
        }
        cfg.hostName = sp.getString("host_name", "");
        cfg.relayUrl = sp.getString("relay_url", "");
        cfg.stunHost = sp.getString("stun_host", "");
        cfg.stunPort = sanitizePort(sp.getInt("stun_port", 3478), 3478);
        cfg.hostPort = sanitizePort(sp.getInt("host_port", 48080), 48080);
        cfg.easytierNode = sp.getString("et_node", "");
        cfg.easytierUdpNode = sp.getString("et_udp_node", "");
        cfg.easytierVirtualHost = sp.getString("et_virtual_host", "");
        cfg.easytierNetName = sp.getString("et_net_name", "");
        cfg.easytierNetSecret = sp.getString("et_net_secret", "");
        String lans = sp.getString("lan_candidates", "");
        for (String ip : lans.split(",")) {
            if (!ip.trim().isEmpty()) cfg.lanCandidates.add(ip.trim());
        }
        UdpP2PClient.setStunServer(cfg.effectiveStunHost(), cfg.effectiveStunPort());
        cfg.customHostIp = sp.getString("custom_host_ip", "");
        cfg.preferredEngine = sp.getString("preferred_engine", "auto");
        cfg.defaultControlMode = sp.getString("default_mode", "pointer_mode");
        cfg.pointerSensitivity = sp.getFloat("pointer_sens", 1.45f);
        cfg.streamWidth = sp.getInt("stream_w", 1600);
        cfg.streamHeight = sp.getInt("stream_h", 900);
        cfg.streamFps = sp.getInt("stream_fps", 60);
        cfg.streamBitrateKbps = sp.getInt("stream_bitrate", 20000);
        cfg.autoAdaptPhone = sp.getBoolean("auto_adapt_phone", false);
        cfg.showHud = sp.getBoolean("show_hud", true);
        cfg.showCornerButtons = sp.getBoolean("show_corner_btns", false);
        cfg.showThumbMouse = sp.getBoolean("show_thumb_mouse", false);
        cfg.pinchToZoom = sp.getBoolean("pinch_to_zoom", true);
        cfg.scrollFollowFinger = sp.getBoolean("scroll_follow_finger", false);
        cfg.clickVibrate = sp.getBoolean("click_vibrate", true);
        cfg.autoHideToolbarMode = sp.getInt("auto_hide_toolbar_mode", 0);
        cfg.autoLockOnExit = sp.getBoolean("auto_lock_on_exit", false);
        cfg.preferPortrait = sp.getBoolean("prefer_portrait", false);
        cfg.autoPopupIme = sp.getBoolean("auto_popup_ime", true);
        cfg.rightCtrlToWin = sp.getBoolean("right_ctrl_to_win", true);
        cfg.rightAltToEsc = sp.getBoolean("right_alt_to_esc", false);
        cfg.capsToTab = sp.getBoolean("caps_to_tab", true);
        cfg.vkOpacityPct = sp.getInt("vk_opacity_pct", 65);
        String savedToken = sp.getString("agent_token", "");
        if (!savedToken.isEmpty()) cfg.agentToken = savedToken;
        if (sp.getInt("pref_ui_ver", 0) < 280) {
            cfg.defaultControlMode = "pointer_mode";
            cfg.pointerSensitivity = 1.45f;
            cfg.showCornerButtons = false;
            cfg.showThumbMouse = false;
            cfg.autoHideToolbarMode = 0;
            cfg.preferPortrait = false;
            cfg.autoPopupIme = true;
            sp.edit()
                    .putString("default_mode", "pointer_mode")
                    .putFloat("pointer_sens", 1.45f)
                    .putBoolean("show_corner_btns", false)
                    .putBoolean("show_thumb_mouse", false)
                    .putInt("auto_hide_toolbar_mode", 0)
                    .putBoolean("prefer_portrait", false)
                    .putBoolean("auto_popup_ime", true)
                    .putInt("pref_ui_ver", 280)
                    .apply();
        }
        cfg.qualityPreset = sp.getString("quality_preset", "auto");
        if (sp.getInt("pref_ui_ver", 0) < 300) {
            // v3.0 默认值：显示鼠标按键/虚拟鼠标默认开，自动隐藏=按键映射启用时隐藏
            cfg.showCornerButtons = true;
            cfg.showThumbMouse = true;
            cfg.autoHideToolbarMode = 1;
            cfg.scrollFollowFinger = true;
            sp.edit()
                    .putBoolean("show_corner_btns", true)
                    .putBoolean("show_thumb_mouse", true)
                    .putInt("auto_hide_toolbar_mode", 1)
                    .putBoolean("scroll_follow_finger", true)
                    .putInt("pref_ui_ver", 300)
                    .apply();
        }
        return cfg;
    }

    public void save(Context ctx) {
        ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE).edit()
                .putString("custom_host_ip", customHostIp == null ? "" : customHostIp.trim())
                .putString("preferred_engine", preferredEngine == null ? "auto" : preferredEngine)
                .putString("default_mode", defaultControlMode)
                .putFloat("pointer_sens", pointerSensitivity)
                .putInt("stream_w", streamWidth)
                .putInt("stream_h", streamHeight)
                .putInt("stream_fps", streamFps)
                .putInt("stream_bitrate", streamBitrateKbps)
                .putBoolean("auto_adapt_phone", autoAdaptPhone)
                .putBoolean("show_hud", showHud)
                .putBoolean("show_corner_btns", showCornerButtons)
                .putBoolean("show_thumb_mouse", showThumbMouse)
                .putBoolean("pinch_to_zoom", pinchToZoom)
                .putBoolean("scroll_follow_finger", scrollFollowFinger)
                .putBoolean("click_vibrate", clickVibrate)
                .putInt("auto_hide_toolbar_mode", autoHideToolbarMode)
                .putBoolean("auto_lock_on_exit", autoLockOnExit)
                .putBoolean("prefer_portrait", preferPortrait)
                .putBoolean("auto_popup_ime", autoPopupIme)
                .putBoolean("right_ctrl_to_win", rightCtrlToWin)
                .putBoolean("right_alt_to_esc", rightAltToEsc)
                .putBoolean("caps_to_tab", capsToTab)
                .putInt("vk_opacity_pct", vkOpacityPct)
                .putString("quality_preset", qualityPreset == null ? "auto" : qualityPreset)
                .putString("agent_token", agentToken == null ? "" : agentToken.trim())
                .putString("host_name", nz(hostName))
                .putString("relay_url", nz(relayUrl))
                .putString("stun_host", nz(stunHost))
                .putInt("stun_port", effectiveStunPort())
                .putInt("host_port", effectiveHostPort())
                .putString("et_node", nz(easytierNode))
                .putString("et_udp_node", nz(easytierUdpNode))
                .putString("et_virtual_host", nz(easytierVirtualHost))
                .putString("et_net_name", nz(easytierNetName))
                .putString("et_net_secret", nz(easytierNetSecret))
                .putString("lan_candidates", String.join(",", lanCandidates))
                .apply();
        UdpP2PClient.setStunServer(effectiveStunHost(), effectiveStunPort());
    }

    private static String nz(String s) { return s == null ? "" : s.trim(); }

    private static int sanitizePort(int port, int fallback) {
        return (port > 0 && port <= 65535) ? port : fallback;
    }

    public int effectiveHostPort() {
        return sanitizePort(hostPort, 48080);
    }

    public int effectiveStunPort() {
        return sanitizePort(stunPort, 3478);
    }

    public boolean hasEasyTier() {
        return easytierNode != null && !easytierNode.isEmpty()
                && easytierVirtualHost != null && !easytierVirtualHost.isEmpty();
    }

    /** STUN 主机：显式配置优先，否则取中继 URL 的主机名。 */
    public String effectiveStunHost() {
        if (stunHost != null && !stunHost.isEmpty()) return stunHost;
        try {
            if (relayUrl != null && !relayUrl.isEmpty()) {
                String h = android.net.Uri.parse(relayUrl).getHost();
                return h == null ? "" : h;
            }
        } catch (Exception ignored) {}
        return "";
    }

    /**
     * 解析电脑端显示的配对码（nn1: + base64url(JSON)），写入令牌、局域网地址、中继和 EasyTier 配置。
     * @return 成功返回电脑名，失败抛 IllegalArgumentException
     */
    public String applyPairCode(String code) {
        String c = code == null ? "" : code.trim();
        if (!c.startsWith("nn1:")) throw new IllegalArgumentException("不是有效的配对码（应以 nn1: 开头）");
        try {
            byte[] raw = android.util.Base64.decode(c.substring(4),
                    android.util.Base64.URL_SAFE | android.util.Base64.NO_WRAP | android.util.Base64.NO_PADDING);
            JSONObject o = new JSONObject(new String(raw, StandardCharsets.UTF_8));
            agentToken = o.getString("token");
            hostName = o.optString("name", "");
            hostPort = sanitizePort(o.optInt("port", 48080), 48080);
            relayUrl = o.optString("relay", "");
            Object stunObj = o.opt("stun");
            if (stunObj instanceof JSONObject) {
                JSONObject so = (JSONObject) stunObj;
                stunHost = so.optString("host", "").trim();
                stunPort = sanitizePort(so.optInt("port", 3478), 3478);
            } else if (stunObj instanceof String) {
                String s = ((String) stunObj).trim();
                int colon = s.lastIndexOf(':');
                if (colon > 0 && s.indexOf(':') == colon) {
                    stunHost = s.substring(0, colon).trim();
                    try {
                        stunPort = sanitizePort(Integer.parseInt(s.substring(colon + 1).trim()), 3478);
                    } catch (NumberFormatException ignored) {
                        stunPort = 3478;
                    }
                } else {
                    stunHost = s;
                    stunPort = 3478;
                }
            } else if (stunObj instanceof Number) {
                stunHost = "";
                stunPort = sanitizePort(((Number) stunObj).intValue(), 3478);
            } else {
                stunHost = "";
                stunPort = 3478;
            }
            int explicitStunPort = o.optInt("stun_port", 0);
            if (explicitStunPort > 0 && explicitStunPort <= 65535) {
                stunPort = explicitStunPort;
            }
            lanCandidates.clear();
            JSONArray lan = o.optJSONArray("lan");
            if (lan != null) for (int i = 0; i < lan.length(); i++) lanCandidates.add(lan.getString(i));
            if (customHostIp == null || customHostIp.isEmpty()) {
                customHostIp = lanCandidates.isEmpty() ? "" : lanCandidates.get(0);
            }
            JSONObject et = o.optJSONObject("easytier");
            easytierNode = et == null ? "" : et.optString("node", "");
            easytierUdpNode = et == null ? "" : et.optString("udp_node", "");
            easytierVirtualHost = et == null ? "" : et.optString("virtual_host", "");
            easytierNetName = et == null ? "" : et.optString("net_name", "");
            easytierNetSecret = et == null ? "" : et.optString("net_secret", "");
            return hostName;
        } catch (Exception e) {
            throw new IllegalArgumentException("配对码解析失败：" + e.getMessage());
        }
    }
}

package com.yg.nnremote.ui;

import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.res.Configuration;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Outline;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.view.ViewGroup;
import android.view.ViewOutlineProvider;
import android.view.inputmethod.EditorInfo;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.RadioButton;
import android.widget.ScrollView;
import android.widget.SeekBar;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.appcompat.app.AppCompatActivity;

import com.yg.nnremote.R;
import com.yg.nnremote.core.HostAgentClient;
import com.yg.nnremote.core.P2PRouteManager;
import com.yg.nnremote.core.PhysicalNetHelper;
import com.yg.nnremote.core.NnConfig;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends AppCompatActivity {
    private NnConfig cfg;
    private final HostAgentClient agent = new HostAgentClient();
    private final ExecutorService ioExec = Executors.newCachedThreadPool();
    private final Handler ui = new Handler(Looper.getMainLooper());

    private volatile P2PRouteManager.RouteResult activeRoute;
    private volatile JSONObject latestHostInfo;
    private volatile String currentDir = "";
    private volatile String parentDir = "";
    private volatile String termCwd = "";
    private volatile boolean privacyState = false;

    private final List<JSONObject> fileEntries = new ArrayList<>();
    private ArrayAdapter<JSONObject> fileAdapter;

    // Pages & Navigation
    private View viewDeviceList, viewDeviceDetail, viewDetailMore, viewTerminal, viewFilesPage, tabAssist, tabSettings;
    private View bottomNavContainer, navDevice, navAssist, navSettings;
    private ImageView navDeviceIcon, navAssistIcon, navSettingsIcon;
    private TextView navDeviceText, navAssistText, navSettingsText;

    // Page tracking: 0=list, 1=assist, 2=mine, 10=detail, 11=more, 12=terminal, 13=files
    private int currentPage = 0;
    private int filesReturnPage = 10;

    // Device views
    private TextView deviceGroupHeader, listStatusText, listHostNameTv, listSpecsTv;
    private TextView detailStatusBadge, detailHostTitle, mineHostBadge, filePathTv, tvDiagLog, tvTermOutput;
    private View listStatusDot, detailStatusDot;
    private ImageView listPreviewIv, detailPreviewIv;
    private LinearLayout fileShortcutsRow, termShortcutsRow;
    private ScrollView termOutputScroll;
    private EditText etTermCmd;

    private final ActivityResultLauncher<String[]> filePickerLauncher =
            registerForActivityResult(new ActivityResultContracts.OpenDocument(), this::handlePickedFile);

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        PhysicalNetHelper.init(this);
        cfg = NnConfig.load(this);

        bindViews();
        bindActions();
        showPage(0);
        runRouteProbe();
    }

    private void bindViews() {
        viewDeviceList = findViewById(R.id.viewDeviceList);
        viewDeviceDetail = findViewById(R.id.viewDeviceDetail);
        viewDetailMore = findViewById(R.id.viewDetailMore);
        viewTerminal = findViewById(R.id.viewTerminal);
        viewFilesPage = findViewById(R.id.viewFilesPage);
        tabAssist = findViewById(R.id.tabAssist);
        tabSettings = findViewById(R.id.tabSettings);

        bottomNavContainer = findViewById(R.id.bottomNavContainer);
        navDevice = findViewById(R.id.navDevice);
        navAssist = findViewById(R.id.navAssist);
        navSettings = findViewById(R.id.navSettings);
        navDeviceIcon = findViewById(R.id.navDeviceIcon);
        navAssistIcon = findViewById(R.id.navAssistIcon);
        navSettingsIcon = findViewById(R.id.navSettingsIcon);
        navDeviceText = findViewById(R.id.navDeviceText);
        navAssistText = findViewById(R.id.navAssistText);
        navSettingsText = findViewById(R.id.navSettingsText);

        deviceGroupHeader = findViewById(R.id.deviceGroupHeader);
        listStatusDot = findViewById(R.id.listStatusDot);
        listStatusText = findViewById(R.id.listStatusText);
        listHostNameTv = findViewById(R.id.listHostNameTv);
        listSpecsTv = findViewById(R.id.listSpecsTv);
        listPreviewIv = findViewById(R.id.listPreviewIv);

        detailStatusDot = findViewById(R.id.detailStatusDot);
        detailStatusBadge = findViewById(R.id.detailStatusBadge);
        detailHostTitle = findViewById(R.id.detailHostTitle);
        detailPreviewIv = findViewById(R.id.detailPreviewIv);
        mineHostBadge = findViewById(R.id.mineHostBadge);

        filePathTv = findViewById(R.id.filePathTv);
        fileShortcutsRow = findViewById(R.id.fileShortcutsRow);
        tvDiagLog = findViewById(R.id.tvDiagLog);
        termShortcutsRow = findViewById(R.id.termShortcutsRow);
        termOutputScroll = findViewById(R.id.termOutputScroll);
        tvTermOutput = findViewById(R.id.tvTermOutput);
        etTermCmd = findViewById(R.id.etTermCmd);

        applyRoundClip(findViewById(R.id.listPreviewBox), 10f);
        applyRoundClip(findViewById(R.id.detailPreviewBox), 12f);

        ListView fileLv = findViewById(R.id.fileListView);
        fileAdapter = new ArrayAdapter<JSONObject>(this, android.R.layout.simple_list_item_2, android.R.id.text1, fileEntries) {
            @Override
            public View getView(int pos, View convertView, ViewGroup parent) {
                View v = super.getView(pos, convertView, parent);
                v.setBackgroundColor(getColor(R.color.nn_light_card));
                JSONObject item = getItem(pos);
                TextView t1 = v.findViewById(android.R.id.text1);
                TextView t2 = v.findViewById(android.R.id.text2);
                boolean isDir = item != null && item.optBoolean("is_dir");
                t1.setText((isDir ? "📁  " : "📄  ") + (item != null ? item.optString("name") : ""));
                t1.setTextColor(getColor(R.color.nn_text_primary));
                t1.setTextSize(14f);
                long sz = item != null ? item.optLong("size", 0) : 0;
                t2.setText(isDir ? "点击进入文件夹" : formatSize(sz) + " · 点击下载到手机");
                t2.setTextColor(getColor(R.color.nn_text_secondary));
                t2.setTextSize(11f);
                return v;
            }
        };
        fileLv.setAdapter(fileAdapter);
        fileLv.setOnItemClickListener((p, v, pos, id) -> {
            JSONObject item = fileEntries.get(pos);
            if (item.optBoolean("is_dir")) {
                loadDirectory(item.optString("path"));
            } else {
                downloadRemoteFile(item.optString("path"), item.optString("name"));
            }
        });

        buildTerminalShortcuts();
    }

    private void applyRoundClip(View v, float radiusDp) {
        if (v == null) return;
        v.setClipToOutline(true);
        v.setOutlineProvider(new ViewOutlineProvider() {
            @Override
            public void getOutline(View view, Outline outline) {
                float r = radiusDp * getResources().getDisplayMetrics().density;
                outline.setRoundRect(0, 0, view.getWidth(), view.getHeight(), r);
            }
        });
    }

    private void bindActions() {
        navDevice.setOnClickListener(v -> showPage(0));
        navAssist.setOnClickListener(v -> showPage(1));
        navSettings.setOnClickListener(v -> showPage(2));

        findViewById(R.id.btnTopRefresh).setOnClickListener(v -> {
            toast("正在刷新设备状态...");
            runRouteProbe();
        });

        findViewById(R.id.deviceListCard).setOnClickListener(v -> showPage(10));
        findViewById(R.id.btnDetailBack).setOnClickListener(v -> showPage(0));
        findViewById(R.id.btnDetailMoreMenu).setOnClickListener(v -> showPage(11));

        // 进入桌面：默认跟随手机当前方向，不强锁横屏！
        findViewById(R.id.detailPreviewBox).setOnClickListener(v -> launchRemoteDesktop(false));

        findViewById(R.id.btnToolFiles).setOnClickListener(v -> openFilesPage(10));
        findViewById(R.id.btnToolViewOnly).setOnClickListener(v -> launchRemoteDesktop(true));
        findViewById(R.id.btnToolTerminal).setOnClickListener(v -> showPage(12));
        findViewById(R.id.btnToolMore).setOnClickListener(v -> showPage(11));

        // 快速启动常用电脑应用
        findViewById(R.id.qaExplorer).setOnClickListener(v -> triggerHostApp("explorer", "文件资源管理器"));
        findViewById(R.id.qaBrowser).setOnClickListener(v -> triggerHostApp("browser", "默认浏览器"));
        findViewById(R.id.qaTaskMgr).setOnClickListener(v -> triggerHostApp("taskmgr", "任务管理器"));
        findViewById(R.id.qaCmd).setOnClickListener(v -> triggerHostApp("cmd", "PowerShell"));
        findViewById(R.id.qaNotepad).setOnClickListener(v -> triggerHostApp("notepad", "记事本"));
        findViewById(R.id.qaCalc).setOnClickListener(v -> triggerHostApp("calc", "计算器"));

        // 更多工具子页
        findViewById(R.id.btnMoreBack).setOnClickListener(v -> showPage(10));
        findViewById(R.id.moreRowFiles).setOnClickListener(v -> openFilesPage(11));
        findViewById(R.id.moreRowViewOnly).setOnClickListener(v -> launchRemoteDesktop(true));
        findViewById(R.id.moreRowTerminal).setOnClickListener(v -> showPage(12));
        findViewById(R.id.moreRowPrivacy).setOnClickListener(v -> toggleHostPrivacy());
        findViewById(R.id.moreRowLock).setOnClickListener(v -> {
            if (!agent.isConfigured()) { toast("设备未在线"); return; }
            agent.sendSystemAction("lock_screen");
            toast("已锁定电脑屏幕");
        });
        findViewById(R.id.moreRowReboot).setOnClickListener(v -> confirmDangerousAction("确认重启电脑？", "reboot"));
        findViewById(R.id.moreRowShutdown).setOnClickListener(v -> confirmDangerousAction("确认关闭电脑？", "shutdown"));

        // 终端子页
        findViewById(R.id.btnTermBack).setOnClickListener(v -> showPage(10));
        findViewById(R.id.btnTermClear).setOnClickListener(v -> tvTermOutput.setText(""));
        findViewById(R.id.btnTermRun).setOnClickListener(v -> executeTermCmd(etTermCmd.getText().toString()));
        etTermCmd.setOnEditorActionListener((tv, actionId, ev) -> {
            if (actionId == EditorInfo.IME_ACTION_SEND || actionId == EditorInfo.IME_ACTION_DONE) {
                executeTermCmd(etTermCmd.getText().toString());
                return true;
            }
            return false;
        });

        // 文件传输子页
        findViewById(R.id.btnFilesBack).setOnClickListener(v -> showPage(filesReturnPage));
        findViewById(R.id.btnFileUpDir).setOnClickListener(v -> {
            if (parentDir != null && !parentDir.isEmpty()) loadDirectory(parentDir);
        });
        findViewById(R.id.btnUploadFile).setOnClickListener(v -> filePickerLauncher.launch(new String[]{"*/*"}));
        findViewById(R.id.mineRowFiles).setOnClickListener(v -> openFilesPage(2));

        // 远程协助页
        EditText etAssistIp = findViewById(R.id.etAssistIp);
        EditText etAssistToken = findViewById(R.id.etAssistToken);
        etAssistIp.setText(cfg.customHostIp);
        etAssistToken.setText(cfg.agentToken);

        findViewById(R.id.btnAssistConnect).setOnClickListener(v -> {
            cfg.customHostIp = etAssistIp.getText().toString().trim();
            String tk = etAssistToken.getText().toString().trim();
            if (!tk.isEmpty()) cfg.agentToken = tk;
            cfg.save(this);
            toast("正在连接目标设备...");
            runRouteProbe();
        });
        findViewById(R.id.btnRunDiag).setOnClickListener(v -> {
            toast("正在检测...");
            runRouteProbe();
        });
        findViewById(R.id.btnCopyWebUrl).setOnClickListener(v -> {
            try {
                String url = cfg.relayUrl + "/?token=" + URLEncoder.encode(cfg.agentToken, StandardCharsets.UTF_8.name());
                ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
                if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("nn远程 URL", url));
                toast("已复制网页控制链接");
            } catch (Exception ignored) {}
        });

        // 我的设置页
        RadioButton rbPointer = findViewById(R.id.rbPointer);
        RadioButton rbTouch = findViewById(R.id.rbTouch);
        if ("pointer_mode".equals(cfg.defaultControlMode)) rbPointer.setChecked(true);
        else rbTouch.setChecked(true);

        SeekBar sbSens = findViewById(R.id.sbSensitivity);
        TextView tvSens = findViewById(R.id.tvSensLabel);
        int prog = Math.max(0, Math.min(25, Math.round((cfg.pointerSensitivity - 0.5f) * 10f)));
        sbSens.setProgress(prog);
        tvSens.setText(String.format(Locale.US, "指针移动灵敏度: %.2fx", cfg.pointerSensitivity));
        sbSens.setOnSeekBarChangeListener(new SeekBar.OnSeekBarChangeListener() {
            @Override public void onProgressChanged(SeekBar s, int p, boolean fromUser) {
                tvSens.setText(String.format(Locale.US, "指针移动灵敏度: %.2fx", 0.5f + p * 0.1f));
            }
            @Override public void onStartTrackingTouch(SeekBar s) {}
            @Override public void onStopTrackingTouch(SeekBar s) {}
        });

        Switch swPreferPortrait = findViewById(R.id.swPreferPortrait);
        Switch swPinch = findViewById(R.id.swPinchZoom);
        Switch swFollow = findViewById(R.id.swScrollFollow);
        Switch swVibrate = findViewById(R.id.swClickVibrate);
        Switch swAutoAdapt = findViewById(R.id.swAutoAdapt);
        Switch swHud = findViewById(R.id.swDefaultHud);
        Switch swLockExit = findViewById(R.id.swAutoLockExit);
        Switch swHideTb = findViewById(R.id.swAutoHideTb);
        Switch swRcWin = findViewById(R.id.swRightCtrlWin);
        Switch swRaEsc = findViewById(R.id.swRightAltEsc);
        Switch swCapsTab = findViewById(R.id.swCapsTab);
        RadioButton rbAuto = findViewById(R.id.rbEngineAuto);
        RadioButton rbSun = findViewById(R.id.rbEngineSunshine);
        RadioButton rbRtc = findViewById(R.id.rbEngineWebRtc);
        EditText etCustomHost = findViewById(R.id.etCustomHost);
        EditText etCustomToken = findViewById(R.id.etCustomToken);

        swPreferPortrait.setChecked(cfg.preferPortrait);
        swPinch.setChecked(cfg.pinchToZoom);
        swFollow.setChecked(cfg.scrollFollowFinger);
        swVibrate.setChecked(cfg.clickVibrate);
        swAutoAdapt.setChecked(cfg.autoAdaptPhone);
        swHud.setChecked(cfg.showHud);
        swLockExit.setChecked(cfg.autoLockOnExit);
        swHideTb.setChecked(cfg.autoHideToolbarMode > 0);
        swRcWin.setChecked(cfg.rightCtrlToWin);
        swRaEsc.setChecked(cfg.rightAltToEsc);
        swCapsTab.setChecked(cfg.capsToTab);
        if ("sunshine".equals(cfg.preferredEngine)) rbSun.setChecked(true);
        else if ("webrtc".equals(cfg.preferredEngine)) rbRtc.setChecked(true);
        else rbAuto.setChecked(true);
        etCustomHost.setText(cfg.customHostIp);
        etCustomToken.setText(cfg.agentToken);

        findViewById(R.id.btnSaveSettings).setOnClickListener(v -> {
            cfg.preferPortrait = swPreferPortrait.isChecked();
            cfg.preferredEngine = rbSun.isChecked() ? "sunshine" : rbRtc.isChecked() ? "webrtc" : "auto";
            cfg.defaultControlMode = rbPointer.isChecked() ? "pointer_mode" : "touch_mode";
            cfg.pointerSensitivity = 0.5f + sbSens.getProgress() * 0.1f;
            cfg.pinchToZoom = swPinch.isChecked();
            cfg.scrollFollowFinger = swFollow.isChecked();
            cfg.clickVibrate = swVibrate.isChecked();
            cfg.autoAdaptPhone = swAutoAdapt.isChecked();
            cfg.showHud = swHud.isChecked();
            cfg.autoLockOnExit = swLockExit.isChecked();
            cfg.autoHideToolbarMode = swHideTb.isChecked() ? 1 : 0;
            cfg.rightCtrlToWin = swRcWin.isChecked();
            cfg.rightAltToEsc = swRaEsc.isChecked();
            cfg.capsToTab = swCapsTab.isChecked();
            cfg.customHostIp = etCustomHost.getText().toString().trim();
            String tk = etCustomToken.getText().toString().trim();
            String pairName = null;
            // 令牌框里粘贴的是电脑端配对码（nn1:...）：一次性导入令牌 / 局域网地址 / 中继配置
            if (tk.startsWith("nn1:")) {
                try {
                    if (cfg.customHostIp.startsWith("nn1:")) cfg.customHostIp = "";
                    pairName = cfg.applyPairCode(tk);
                    etCustomHost.setText(cfg.customHostIp);
                    etCustomToken.setText(cfg.agentToken);
                } catch (IllegalArgumentException e) {
                    toast(e.getMessage());
                    return;
                }
            } else if (!tk.isEmpty()) {
                cfg.agentToken = tk;
            }
            cfg.save(this);
            toast(pairName != null ? "已配对：" + (pairName.isEmpty() ? "电脑" : pairName) : "设置已保存");
            if (pairName != null) uploadClientCertToHosts();
            showPage(0);
            runRouteProbe();
        });
    }

    /** 配对后把本机的 Sunshine 客户端证书交给电脑（仅 Sunshine 备用引擎需要；失败不影响原生引擎）。 */
    private void uploadClientCertToHosts() {
        final String token = cfg.agentToken;
        final java.util.List<String> hosts = new java.util.ArrayList<>(cfg.lanCandidates);
        if (cfg.customHostIp != null && !cfg.customHostIp.isEmpty() && !hosts.contains(cfg.customHostIp)) {
            hosts.add(0, cfg.customHostIp);
        }
        new Thread(() -> {
            try {
                org.json.JSONObject body = new org.json.JSONObject();
                body.put("name", android.os.Build.MODEL);
                body.put("uniqueid", cfg.uniqueId);
                body.put("cert", com.yg.nnremote.core.PrePairedCryptoProvider.clientCertPem(this));
                int hostPort = cfg.effectiveHostPort();
                for (String h : hosts) {
                    try {
                        agent.postJsonRawUrl("http://" + h + ":" + hostPort + "/api/sunshine/client-cert", token, body, 2500);
                        return;
                    } catch (Exception ignored) {}
                }
            } catch (Exception ignored) {}
        }, "nn-cert-upload").start();
    }

    private void showPage(int page) {
        currentPage = page;
        viewDeviceList.setVisibility(page == 0 ? View.VISIBLE : View.GONE);
        tabAssist.setVisibility(page == 1 ? View.VISIBLE : View.GONE);
        tabSettings.setVisibility(page == 2 ? View.VISIBLE : View.GONE);
        viewDeviceDetail.setVisibility(page == 10 ? View.VISIBLE : View.GONE);
        viewDetailMore.setVisibility(page == 11 ? View.VISIBLE : View.GONE);
        viewTerminal.setVisibility(page == 12 ? View.VISIBLE : View.GONE);
        viewFilesPage.setVisibility(page == 13 ? View.VISIBLE : View.GONE);

        boolean isRootTab = page == 0 || page == 1 || page == 2;
        bottomNavContainer.setVisibility(isRootTab ? View.VISIBLE : View.GONE);
        if (isRootTab) {
            navDeviceIcon.setImageResource(page == 0 ? R.drawable.ic_home_device_selected : R.drawable.ic_home_device_normal);
            navAssistIcon.setImageResource(page == 1 ? R.drawable.ic_home_assist_selected : R.drawable.ic_home_assist_normal);
            navSettingsIcon.setImageResource(page == 2 ? R.drawable.ic_home_mine_selected : R.drawable.ic_home_mine_normal);
            navDeviceText.setTextColor(getColor(page == 0 ? R.color.nn_brand_1 : R.color.nn_text_secondary));
            navAssistText.setTextColor(getColor(page == 1 ? R.color.nn_brand_1 : R.color.nn_text_secondary));
            navSettingsText.setTextColor(getColor(page == 2 ? R.color.nn_brand_1 : R.color.nn_text_secondary));
        }
    }

    @Override
    public void onBackPressed() {
        if (currentPage == 13) { showPage(filesReturnPage); return; }
        if (currentPage == 11 || currentPage == 12) { showPage(10); return; }
        if (currentPage == 10) { showPage(0); return; }
        super.onBackPressed();
    }

    private void openFilesPage(int returnTo) {
        if (!agent.isConfigured()) {
            toast("设备尚未连接");
            return;
        }
        filesReturnPage = returnTo;
        showPage(13);
        loadDirectory(currentDir);
    }

    private void launchRemoteDesktop(boolean viewOnly) {
        P2PRouteManager.RouteResult r = activeRoute;
        if (r == null || !r.reachable) {
            toast("正在连接设备，请稍候...");
            runRouteProbe();
            return;
        }
        // 默认跟随当前手机屏幕方向（除非设置页里开启强制竖屏）
        boolean currentIsPortrait = getResources().getConfiguration().orientation == Configuration.ORIENTATION_PORTRAIT;
        boolean startPortrait = cfg.preferPortrait || currentIsPortrait;

        Intent it = new Intent(this, StreamActivity.class);
        it.putExtra("sunshine_host", r.sunshineHost);
        it.putExtra("sunshine_ready", r.sunshineDirectReady);
        it.putExtra("webrtc_ready", r.webrtcReady);
        it.putExtra("agent_base_url", r.agentBaseUrl);
        it.putExtra("route_label", r.label);
        it.putExtra("start_portrait", startPortrait);
        it.putExtra("view_only", viewOnly);
        if (latestHostInfo != null) {
            JSONArray ds = latestHostInfo.optJSONArray("displays");
            if (ds != null) it.putExtra("displays_json", ds.toString());
        }
        startActivity(it);
    }

    private void triggerHostApp(String appKey, String title) {
        if (!agent.isConfigured()) {
            toast("设备未在线");
            return;
        }
        agent.launchHostApp(appKey);
        toast("已在电脑打开 " + title);
    }

    private void buildTerminalShortcuts() {
        String[][] presets = {
                {"系统信息", "Get-ComputerInfo | Select-Object CsName,OsName,OsVersion"},
                {"桌面目录", "Get-ChildItem $HOME\\Desktop | Select-Object Name,Length"},
                {"显卡状态", "nvidia-smi --query-gpu=name,utilization.gpu,temperature.gpu,memory.used --format=csv,noheader"},
                {"网络 IP", "Get-NetIPAddress -AddressFamily IPv4 | Where-Object {$_.IPAddress -notlike '127.*'} | Select-Object InterfaceAlias,IPAddress"},
                {"进程 Top10", "Get-Process | Sort-Object CPU -Descending | Select-Object -First 10 ProcessName,CPU,WorkingSet64"}
        };
        float d = getResources().getDisplayMetrics().density;
        for (String[] item : presets) {
            Button b = new Button(this);
            b.setText(item[0]);
            b.setTextSize(12f);
            b.setAllCaps(false);
            b.setTextColor(getColor(R.color.nn_text_primary));
            b.setPadding(Math.round(12 * d), 0, Math.round(12 * d), 0);
            b.setMinHeight(0);
            b.setMinimumHeight(0);
            GradientDrawable gd = new GradientDrawable();
            gd.setColor(0xFFEAEEF5);
            gd.setCornerRadius(16 * d);
            b.setBackground(gd);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT, Math.round(32 * d));
            lp.rightMargin = Math.round(8 * d);
            b.setLayoutParams(lp);
            b.setOnClickListener(v -> executeTermCmd(item[1]));
            termShortcutsRow.addView(b);
        }
    }

    private void executeTermCmd(String cmd) {
        if (cmd == null || cmd.trim().isEmpty()) return;
        if (!agent.isConfigured()) {
            toast("设备尚未连接");
            return;
        }
        String clean = cmd.trim();
        etTermCmd.setText("");
        appendTermText("\nPS> " + clean + "\n");
        ioExec.execute(() -> {
            try {
                JSONObject res = agent.execTerminal(clean, termCwd);
                termCwd = res.optString("cwd", termCwd);
                String out = res.optString("output", "");
                if (out.isEmpty()) out = "(命令已执行，无输出)\n";
                String finalOut = out.endsWith("\n") ? out : (out + "\n");
                ui.post(() -> appendTermText(finalOut));
            } catch (Exception e) {
                ui.post(() -> appendTermText("[错误] " + e.getMessage() + "\n"));
            }
        });
    }

    private void appendTermText(String s) {
        tvTermOutput.append(s);
        termOutputScroll.post(() -> termOutputScroll.fullScroll(View.FOCUS_DOWN));
    }

    private void confirmDangerousAction(String title, String action) {
        new AlertDialog.Builder(this)
                .setTitle(title)
                .setMessage("执行后远程连接将断开，请确认电脑端文档已保存。")
                .setPositiveButton("确定", (d, w) -> {
                    agent.sendSystemAction(action);
                    toast("指令已发送");
                })
                .setNegativeButton("取消", null)
                .show();
    }

    private void toggleHostPrivacy() {
        if (!agent.isConfigured()) {
            toast("设备尚未连接");
            return;
        }
        ioExec.execute(() -> {
            try {
                JSONObject r = agent.setDisplayMode("privacy", 0, 0, 0, !privacyState);
                privacyState = r.optBoolean("enabled", !privacyState);
                ui.post(() -> toast(privacyState ? "已开启防窥黑屏" : "已关闭防窥黑屏"));
            } catch (Exception e) {
                ui.post(() -> toast("操作失败"));
            }
        });
    }

    private void runRouteProbe() {
        setDot(listStatusDot, getColor(R.color.nn_grey_3));
        listStatusText.setText("检查中");
        deviceGroupHeader.setText("在线设备");

        ioExec.execute(() -> {
            P2PRouteManager.RouteResult res = P2PRouteManager.probeAndConnect(this, cfg);
            activeRoute = res;
            if (res.reachable) {
                agent.configureBaseUrl(res.agentBaseUrl, cfg.agentToken);
                JSONObject info = null;
                byte[] preview = null;
                try {
                    info = agent.getInfo();
                } catch (Exception e) {
                    try {
                        Thread.sleep(200);
                        info = agent.getInfo();
                    } catch (Exception ignored) {}
                }
                if (info == null && res.cachedInfo != null) {
                    info = res.cachedInfo;
                }
                try {
                    preview = agent.fetchPreview(0);
                } catch (Exception ignored) {}
                if ((preview == null || preview.length == 0) && cfg.relayUrl != null && !cfg.relayUrl.trim().isEmpty()) {
                    try {
                        String rb = cfg.relayUrl.trim();
                        if (rb.endsWith("/")) rb = rb.substring(0, rb.length() - 1);
                        if (!rb.equals(res.agentBaseUrl)) {
                            HostAgentClient relayFallback = new HostAgentClient();
                            relayFallback.configureBaseUrl(rb, cfg.agentToken);
                            if (info == null) info = relayFallback.getInfo();
                            preview = relayFallback.fetchPreview(0);
                        }
                    } catch (Exception ignored) {}
                }
                latestHostInfo = info;
                byte[] finalPreview = preview;
                ui.post(() -> updateOnlineUI(res, latestHostInfo, finalPreview));
            } else {
                ui.post(() -> {
                    deviceGroupHeader.setText("离线设备 1");
                    setDot(listStatusDot, getColor(R.color.nn_red_alert));
                    setDot(detailStatusDot, getColor(R.color.nn_red_alert));
                    listStatusText.setText("离线");
                    detailStatusBadge.setText("离线");
                    listSpecsTv.setText("设备离线 · 请检查电脑端网络");
                    tvDiagLog.setText(res.diagSummary);
                });
            }
        });
    }

    private void updateOnlineUI(P2PRouteManager.RouteResult res, JSONObject info, byte[] preview) {
        deviceGroupHeader.setText("在线设备 1");
        setDot(listStatusDot, getColor(R.color.nn_green_online));
        setDot(detailStatusDot, getColor(R.color.nn_green_online));
        listStatusText.setText("在线");
        detailStatusBadge.setText("在线");

        if (info != null) {
            String host = info.optString("hostname", "我的电脑");
            listHostNameTv.setText(host);
            detailHostTitle.setText(host);
            mineHostBadge.setText(host);
            String dStr = "";
            JSONArray disps = info.optJSONArray("displays");
            if (disps != null && disps.length() > 0) {
                JSONObject d0 = disps.optJSONObject(0);
                if (d0 != null) {
                    dStr = d0.optInt("width") + "×" + d0.optInt("height") + " · ";
                }
            }
            String lbl = (res.label != null && !res.label.isEmpty()) ? (res.label + " · ") : "";
            listSpecsTv.setText(dStr + lbl + res.rttMs + "ms");
            JSONObject pv = info.optJSONObject("privacy");
            if (pv != null) privacyState = pv.optBoolean("enabled", false);
        }
        if (preview != null && preview.length > 0) {
            Bitmap bmp = BitmapFactory.decodeByteArray(preview, 0, preview.length);
            if (bmp != null && !isMostlyBlackBitmap(bmp)) {
                listPreviewIv.setImageBitmap(bmp);
                detailPreviewIv.setImageBitmap(bmp);
            }
        }
        tvDiagLog.setText(res.diagSummary);
    }

    private void loadDirectory(String path) {
        ioExec.execute(() -> {
            try {
                JSONObject data = agent.listFiles(path);
                currentDir = data.optString("path", "");
                parentDir = data.optString("parent", "");
                JSONArray shortcuts = data.optJSONArray("shortcuts");
                JSONArray entries = data.optJSONArray("entries");
                List<JSONObject> list = new ArrayList<>();
                if (entries != null) {
                    for (int i = 0; i < entries.length(); i++) list.add(entries.getJSONObject(i));
                }
                ui.post(() -> {
                    filePathTv.setText(currentDir.isEmpty() ? "电脑共享目录" : currentDir);
                    if (shortcuts != null) buildFileShortcuts(shortcuts);
                    fileEntries.clear();
                    fileEntries.addAll(list);
                    fileAdapter.notifyDataSetChanged();
                });
            } catch (Exception e) {
                ui.post(() -> toast("读取目录失败"));
            }
        });
    }

    private void buildFileShortcuts(JSONArray shortcuts) {
        fileShortcutsRow.removeAllViews();
        float d = getResources().getDisplayMetrics().density;
        for (int i = 0; i < shortcuts.length(); i++) {
            JSONObject sc = shortcuts.optJSONObject(i);
            if (sc == null) continue;
            Button b = new Button(this);
            b.setText(sc.optString("name"));
            b.setTextSize(12f);
            b.setAllCaps(false);
            b.setTextColor(getColor(R.color.nn_text_primary));
            b.setPadding(Math.round(12 * d), 0, Math.round(12 * d), 0);
            b.setMinHeight(0);
            b.setMinimumHeight(0);
            GradientDrawable gd = new GradientDrawable();
            gd.setColor(0xFFFFFFFF);
            gd.setCornerRadius(16 * d);
            b.setBackground(gd);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT, Math.round(32 * d));
            lp.rightMargin = Math.round(8 * d);
            b.setLayoutParams(lp);
            String targetPath = sc.optString("path");
            b.setOnClickListener(v -> loadDirectory(targetPath));
            fileShortcutsRow.addView(b);
        }
    }

    private void handlePickedFile(Uri uri) {
        if (uri == null) return;
        ioExec.execute(() -> {
            try (InputStream is = getContentResolver().openInputStream(uri)) {
                if (is == null) return;
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                byte[] buf = new byte[16384];
                int n;
                while ((n = is.read(buf)) > 0) bos.write(buf, 0, n);
                String name = uri.getLastPathSegment();
                if (name == null) name = "upload_" + System.currentTimeMillis();
                if (name.contains("/")) name = name.substring(name.lastIndexOf('/') + 1);
                agent.uploadFile(name, bos.toByteArray());
                ui.post(() -> {
                    toast("文件已上传到电脑");
                    loadDirectory(currentDir);
                });
            } catch (Exception e) {
                ui.post(() -> toast("上传失败"));
            }
        });
    }

    private void downloadRemoteFile(String remotePath, String name) {
        ioExec.execute(() -> {
            try {
                File dlDir = new File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), "nnRemote");
                if (!dlDir.exists()) //noinspection ResultOfMethodCallIgnored
                    dlDir.mkdirs();
                File outFile = new File(dlDir, name);
                agent.downloadFile(remotePath, outFile);
                ui.post(() -> toast("已保存到 Download/nnRemote/" + name));
            } catch (Exception e) {
                ui.post(() -> toast("下载失败"));
            }
        });
    }

    private static String formatSize(long b) {
        if (b < 1024) return b + " B";
        if (b < 1048576) return String.format(Locale.US, "%.1f KB", b / 1024.0);
        if (b < 1073741824) return String.format(Locale.US, "%.1f MB", b / 1048576.0);
        return String.format(Locale.US, "%.2f GB", b / 1073741824.0);
    }

    private static boolean isMostlyBlackBitmap(Bitmap bmp) {
        int w = bmp.getWidth(), h = bmp.getHeight();
        if (w <= 0 || h <= 0) return true;
        long sum = 0;
        int samples = 0;
        for (int gy = 1; gy <= 4; gy++) {
            int py = Math.min(h - 1, (h * gy) / 5);
            for (int gx = 1; gx <= 4; gx++) {
                int px = Math.min(w - 1, (w * gx) / 5);
                int c = bmp.getPixel(px, py);
                sum += android.graphics.Color.red(c) + android.graphics.Color.green(c) + android.graphics.Color.blue(c);
                samples += 3;
            }
        }
        return (sum / (double) Math.max(1, samples)) <= 4.0;
    }

    private void toast(String s) {
        Toast.makeText(this, s, Toast.LENGTH_SHORT).show();
    }

    /** 在线状态点：5dp 圆点。 */
    private static void setDot(View dot, int color) {
        android.graphics.drawable.GradientDrawable g = new android.graphics.drawable.GradientDrawable();
        g.setShape(android.graphics.drawable.GradientDrawable.OVAL);
        g.setColor(color);
        dot.setBackground(g);
    }
}

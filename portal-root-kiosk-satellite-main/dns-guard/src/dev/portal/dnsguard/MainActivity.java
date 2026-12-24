package dev.portal.dnsguard;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

public final class MainActivity extends Activity {
    private static final int REQUEST_CONSENT = 1;

    private static final int STATE_DONE = 0;
    private static final int STATE_PENDING = 1;

    private static final String EXTRA_MODE = "mode";
    private static final String EXTRA_TARGET = "target";
    private static final String EXTRA_START = "start";
    private static final String EXTRA_STOP = "stop";

    private static final int COLOR_BACKGROUND = Color.parseColor("#0F1216");
    private static final int COLOR_TITLE = Color.parseColor("#FFFFFF");
    private static final int COLOR_DONE = Color.parseColor("#C9D1D9");
    private static final int COLOR_GROUP_PENDING = Color.parseColor("#7C8794");
    private static final int COLOR_ITEM_PENDING = Color.parseColor("#5B6470");
    private static final int COLOR_MARK_DONE = Color.parseColor("#4CAF50");
    private static final int COLOR_MARK_PENDING = Color.parseColor("#3C434D");
    private static final int COLOR_DETAIL = Color.parseColor("#9AA4B0");

    private static final String DETAIL_TEXT =
            "The guard answers NXDOMAIN for the blocked names and forwards every other query "
                    + "to the upstream servers.";

    private static final String DETAIL_ALLOW =
            "The guard forwards every query, including the Meta update names, "
                    + "to the upstream servers.";

    private static final class Item {
        final String text;
        final int state;

        Item(String text, int state) {
            this.text = text;
            this.state = state;
        }
    }

    private static final class Group {
        final String title;
        final List<Item> items;

        Group(String title, List<Item> items) {
            this.title = title;
            this.items = items;
        }
    }

    private LinearLayout groupList;
    private TextView detailView;
    // Null means the detail line shows the default text for the current mode.
    private String detail;

    private final DnsGuardService.Listener guardListener = new DnsGuardService.Listener() {
        @Override
        public void onGuardStateChanged() {
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    render();
                }
            });
        }
    };

    @Override
    protected void onCreate(Bundle savedState) {
        super.onCreate(savedState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        setContentView(createContentView());
        enterImmersiveMode();
        applyExtras(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        applyExtras(intent);
    }

    @Override
    protected void onResume() {
        super.onResume();
        DnsGuardService.setListener(guardListener);
        render();
    }

    @Override
    protected void onPause() {
        DnsGuardService.setListener(null);
        super.onPause();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQUEST_CONSENT) {
            return;
        }
        detail = null;
        if (resultCode == RESULT_OK) {
            startGuard();
        } else {
            detail = "The VPN permission was declined, so the guard cannot start.";
        }
        render();
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (hasFocus) {
            enterImmersiveMode();
            render();
        }
    }

    private void applyExtras(Intent intent) {
        if (intent == null) {
            return;
        }
        detail = null;
        String mode = normalizeMode(intent.getStringExtra(EXTRA_MODE));
        String target = intent.getStringExtra(EXTRA_TARGET);
        if (mode != null) {
            DnsGuardService.writeSettings(this, mode, target);
        } else if (target != null) {
            DnsGuardService.writeSettings(this, null, target);
        }
        if (intent.getBooleanExtra(EXTRA_STOP, false)) {
            stopGuard();
        }
        if (intent.getBooleanExtra(EXTRA_START, false)) {
            startGuard();
        }
        render();
    }

    private static String normalizeMode(String value) {
        if (value == null) {
            return null;
        }
        String mode = value.trim().toLowerCase(Locale.US);
        if (DnsGuardService.MODE_BLOCK.equals(mode)
                || DnsGuardService.MODE_ALLOW.equals(mode)
                || DnsGuardService.MODE_REDIRECT.equals(mode)) {
            return mode;
        }
        return null;
    }

    private void startGuard() {
        Intent consent = VpnService.prepare(this);
        if (consent != null) {
            startActivityForResult(consent, REQUEST_CONSENT);
            return;
        }
        startService(new Intent(this, DnsGuardService.class));
    }

    private void stopGuard() {
        Intent intent = new Intent(this, DnsGuardService.class);
        intent.setAction(DnsGuardService.ACTION_STOP);
        startService(intent);
    }

    private void render() {
        boolean running = DnsGuardService.isRunning();
        DnsGuardService.Settings settings = DnsGuardService.readSettings(this);
        List<String> servers = running
                ? DnsGuardService.upstreamAddresses()
                : DnsGuardService.networkDnsServerAddresses(this);
        groupList.removeAllViews();
        addGroup(guardGroup(running, settings));
        if (running && strictPrivateDns()) {
            addGroup(privateDnsWarningGroup());
        }
        addGroup(blockedNamesGroup());
        addGroup(upstreamGroup(servers));
        detailView.setText(detail != null ? detail : detailText(settings));
    }

    private boolean strictPrivateDns() {
        String mode;
        try {
            mode = Settings.Global.getString(getContentResolver(), "private_dns_mode");
        } catch (RuntimeException error) {
            return false;
        }
        return "hostname".equals(mode);
    }

    private static Group guardGroup(boolean running, DnsGuardService.Settings settings) {
        List<Item> items = new ArrayList<>();
        items.add(new Item(
                running ? "Running" : "Not running",
                running ? STATE_DONE : STATE_PENDING));
        items.add(new Item(modeText(running, settings), running ? STATE_DONE : STATE_PENDING));
        return new Group("Guard", items);
    }

    // A stopped guard answers nothing, so its screen must not claim a mode while it is down.
    private static String modeText(boolean running, DnsGuardService.Settings settings) {
        if (!running) {
            return "Stopped, so nothing is blocked or redirected";
        }
        if (DnsGuardService.MODE_ALLOW.equals(settings.mode)) {
            return "Allowing Meta updates";
        }
        if (DnsGuardService.MODE_REDIRECT.equals(settings.mode)) {
            return "Redirecting OTA names to " + settings.target.getHostAddress();
        }
        return "Blocking Meta updates";
    }

    private static String detailText(DnsGuardService.Settings settings) {
        if (DnsGuardService.MODE_ALLOW.equals(settings.mode)) {
            return DETAIL_ALLOW;
        }
        if (DnsGuardService.MODE_REDIRECT.equals(settings.mode)) {
            return "The guard answers the Meta update names with "
                    + settings.target.getHostAddress()
                    + " and forwards every other query to the upstream servers.";
        }
        return DETAIL_TEXT;
    }

    private static Group blockedNamesGroup() {
        List<Item> items = new ArrayList<>();
        for (String name : DnsGuardService.blockedNames()) {
            items.add(new Item(name, STATE_DONE));
        }
        return new Group("Blocked names", items);
    }

    private static Group upstreamGroup(List<String> servers) {
        List<Item> items = new ArrayList<>();
        for (String server : servers) {
            items.add(new Item(server, STATE_DONE));
        }
        if (items.isEmpty()) {
            items.add(new Item("None from the network", STATE_PENDING));
        }
        return new Group("Upstream DNS", items);
    }

    private static Group privateDnsWarningGroup() {
        List<Item> items = new ArrayList<>();
        items.add(new Item("The guard needs Private DNS turned off", STATE_PENDING));
        return new Group("Warning", items);
    }

    private void addGroup(Group group) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        params.topMargin = dp(20);
        groupList.addView(createGroupView(group), params);
    }

    private View createContentView() {
        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(COLOR_BACKGROUND);

        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(48), dp(40), dp(48), dp(40));

        TextView title = new TextView(this);
        title.setText("OpenPortal DNS guard");
        title.setTextColor(COLOR_TITLE);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 32);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        content.addView(title);

        groupList = new LinearLayout(this);
        groupList.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams groupListParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        groupListParams.topMargin = dp(20);
        content.addView(groupList, groupListParams);

        detailView = new TextView(this);
        detailView.setTextColor(COLOR_DETAIL);
        detailView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18);
        LinearLayout.LayoutParams detailParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        detailParams.topMargin = dp(28);
        content.addView(detailView, detailParams);

        root.addView(content, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));

        return root;
    }

    private View createGroupView(Group group) {
        int state = groupState(group);

        LinearLayout container = new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setPadding(0, dp(10), 0, dp(10));

        LinearLayout.LayoutParams headerMarkParams = new LinearLayout.LayoutParams(
                dp(28), dp(28));
        headerMarkParams.rightMargin = dp(20);
        header.addView(createMark(state, 22), headerMarkParams);

        TextView title = new TextView(this);
        title.setText(group.title);
        title.setTextColor(groupColor(state));
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 24);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        header.addView(title, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        container.addView(header);

        for (Item item : group.items) {
            container.addView(createItemView(item));
        }
        return container;
    }

    private View createItemView(Item item) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(40), dp(8), 0, dp(8));

        LinearLayout.LayoutParams markParams = new LinearLayout.LayoutParams(
                dp(24), dp(24));
        markParams.rightMargin = dp(16);
        row.addView(createMark(item.state, 18), markParams);

        TextView text = new TextView(this);
        text.setText(item.text);
        text.setTextColor(itemColor(item.state));
        text.setTextSize(TypedValue.COMPLEX_UNIT_SP, 20);
        row.addView(text, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        return row;
    }

    private View createMark(int state, int textSizeSp) {
        TextView mark = new TextView(this);
        mark.setText(state == STATE_DONE ? "\u2713" : "\u2022");
        mark.setTextColor(state == STATE_DONE ? COLOR_MARK_DONE : COLOR_MARK_PENDING);
        mark.setTextSize(TypedValue.COMPLEX_UNIT_SP, textSizeSp);
        mark.setIncludeFontPadding(false);
        mark.setGravity(Gravity.CENTER);
        return mark;
    }

    private static int groupState(Group group) {
        for (Item item : group.items) {
            if (item.state != STATE_DONE) {
                return STATE_PENDING;
            }
        }
        return STATE_DONE;
    }

    private static int groupColor(int state) {
        return state == STATE_DONE ? COLOR_DONE : COLOR_GROUP_PENDING;
    }

    private static int itemColor(int state) {
        return state == STATE_DONE ? COLOR_DONE : COLOR_ITEM_PENDING;
    }

    private void enterImmersiveMode() {
        Window window = getWindow();
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            window.setDecorFitsSystemWindows(false);
            WindowInsetsController controller = window.getInsetsController();
            if (controller != null) {
                controller.hide(WindowInsets.Type.systemBars());
                controller.setSystemBarsBehavior(
                        WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);
            }
            return;
        }
        window.getDecorView().setSystemUiVisibility(
                View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY
                        | View.SYSTEM_UI_FLAG_FULLSCREEN
                        | View.SYSTEM_UI_FLAG_HIDE_NAVIGATION
                        | View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                        | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                        | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION);
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }
}

package dev.portal.setupscreen;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.res.ColorStateList;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Rect;
import android.graphics.Typeface;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.provider.Settings;
import android.util.Log;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.ViewTreeObserver;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public final class SetupActivity extends Activity {
    private static final String TAG = "PortalSetupScreen";
    static final String EXTRA_STATE = "state";
    // The time the state was first received, so a state restored after a reboot keeps its original age.
    static final String EXTRA_RECEIVED = "received";
    private static final String EXTRA_SUBSTEP = "substep";
    private static final String EXTRA_SUBSTATE = "substate";
    private static final String EXTRA_COUNTDOWN = "countdown";
    private static final String EXTRA_COUNTDOWN_REASON = "countdownreason";
    private static final String EXTRA_COUNTDOWN_TOKEN = "countdowntoken";
    private static final String EXTRA_DIALOG = "dialog";
    private static final String EXTRA_DIALOG_TOKEN = "dialogtoken";
    static final String EXTRA_NO_WAKE = "nowake";
    private static final String PREFS_NAME = "setup-state";
    private static final String PREF_STATE = "state";
    private static final String PREF_RECEIVED = "received";
    private static final String PREF_PC_GONE = "pcgone";
    static final long STATE_MAX_AGE_MS = 24L * 60 * 60 * 1000;
    private static final String DEFAULT_TITLE = "Setting up your Portal";
    private static final long SLOW_RESTART_MS = 6000L;
    private static final String SLOW_RESTART_MESSAGE =
            "The reboot is taking longer than expected. Please hold the power button to shut down"
                    + " normally and then turn the Portal back on.";
    // The watchdog gives up when the computer has said nothing for 15 seconds, and only once the
    // screen has been up for 30 seconds, which covers the wait for the computer after a restart.
    private static final long WATCHDOG_SILENCE_MS = 15000L;
    private static final long WATCHDOG_GRACE_MS = 30000L;
    private static final long WATCHDOG_CLOSE_MS = 8000L;
    // The watchdog looks twice a second, so it gives up within a second of the silence running out.
    private static final long WATCHDOG_TICK_MS = 500L;
    private static final String PC_GONE_MESSAGE = "The run was stopped before it finished.";

    private static final int STATE_DONE = 0;
    private static final int STATE_ACTIVE = 1;
    private static final int STATE_PENDING = 2;
    private static final int STATE_FAILED = 3;
    private static final int STATE_SKIPPED = 4;

    private static final int COLOR_BACKGROUND = Color.parseColor("#0F1216");
    private static final int COLOR_TITLE = Color.parseColor("#FFFFFF");
    private static final int COLOR_DONE = Color.parseColor("#C9D1D9");
    private static final int COLOR_ACTIVE = Color.parseColor("#FFFFFF");
    private static final int COLOR_GROUP_PENDING = Color.parseColor("#7C8794");
    private static final int COLOR_ITEM_PENDING = Color.parseColor("#5B6470");
    private static final int COLOR_MARK_DONE = Color.parseColor("#4CAF50");
    private static final int COLOR_MARK_ACTIVE = Color.parseColor("#4FC3F7");
    private static final int COLOR_MARK_PENDING = Color.parseColor("#3C434D");
    private static final int COLOR_MARK_FAILED = Color.parseColor("#E5484D");
    private static final int COLOR_DETAIL = Color.parseColor("#9AA4B0");
    private static final int COLOR_ERROR_BACKGROUND = Color.parseColor("#B3261E");
    private static final int COLOR_ERROR_MESSAGE = Color.parseColor("#FFFFFF");
    private static final int COLOR_ERROR_HINT = Color.parseColor("#F2CFCB");

    private static final class Item {
        final String text;
        final String detail;
        final int state;
        final List<Item> children;

        Item(String text, String detail, int state, List<Item> children) {
            this.text = text;
            this.detail = detail;
            this.state = state;
            this.children = children;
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

    // The last state the screen was given, kept so a reboot during a run can put it back.
    static final class StoredState {
        final String json;
        final long received;

        StoredState(String json, long received) {
            this.json = json;
            this.received = received;
        }

        boolean isFinished() {
            try {
                return new JSONObject(json).optBoolean("finished", false);
            } catch (JSONException error) {
                Log.w(TAG, "cannot read the finished flag from the stored state", error);
                return false;
            }
        }
    }

    private TextView titleView;
    private ScrollView checklistScroll;
    private LinearLayout groupList;
    private View activeRow;
    private View failedRow;
    private int failedDepth = -1;
    private TextView detailView;
    private LinearLayout errorBanner;
    private TextView errorMessage;
    private TextView runningWarning;
    private LinearLayout countdownPanel;
    private TextView countdownLabel;
    private TextView countdownNumber;
    private TextView countdownReasonView;
    private TextView countdownNotice;
    private Button rebootNowButton;

    private List<Group> groups = Collections.emptyList();
    private String title = DEFAULT_TITLE;
    private String detail = "";
    private String error = "";
    private boolean finished;
    private String countdown = "";
    private String countdownReason = "";
    private String countdownToken = "";
    private boolean slowRestartShown;
    private AlertDialog needsInternetDialog;
    private String dialogToken = "";
    // Whether the screen already holds a state; a countdown tick then leaves the checklist alone.
    private boolean contentShown;
    // Whether the screen is showing the give-up, which a message from the computer takes back.
    private boolean giveUpShown;
    // Uptime marks: when this screen came up, and when the computer last said anything.
    private long screenUpAt;
    private long lastMessageAt;
    // When the computer last beat, written by the beat reader's own thread and read here.
    private static volatile long beatAt;
    private final Handler slowRestartHandler = new Handler(Looper.getMainLooper());
    private final Runnable slowRestart = new Runnable() {
        @Override
        public void run() {
            slowRestartShown = true;
            renderCountdown();
        }
    };
    private final Handler watchdogHandler = new Handler(Looper.getMainLooper());
    private final Runnable watchdogCheck = new Runnable() {
        @Override
        public void run() {
            watchdogHandler.postDelayed(this, WATCHDOG_TICK_MS);
            if (pcHasGoneQuiet()) {
                giveUp();
            }
        }
    };
    private final Runnable watchdogClose = new Runnable() {
        @Override
        public void run() {
            finish();
        }
    };

    @Override
    protected void onCreate(Bundle savedState) {
        super.onCreate(savedState);
        Intent intent = getIntent();
        if (isPcGone(this) && restoresStoredState(intent)) {
            finish();
            return;
        }
        screenUpAt = SystemClock.uptimeMillis();
        noteMessage();
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        if (!intent.hasExtra(EXTRA_NO_WAKE)) {
            setTurnScreenOn(true);
        }
        setShowWhenLocked(true);
        setContentView(createContentView());
        applyState(intent);
        render();
        enterImmersiveMode();
        watchdogHandler.postDelayed(watchdogCheck, WATCHDOG_TICK_MS);
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        noteMessage();
        boolean tookBackGiveUp = takeBackGiveUp();
        if (!intent.hasExtra(EXTRA_NO_WAKE)) {
            setTurnScreenOn(true);
        }
        boolean changed = applyState(intent);
        if (isFinishing()) {
            return;
        }
        if (changed || tookBackGiveUp) {
            render();
        } else {
            renderCountdown();
        }
    }

    @Override
    protected void onDestroy() {
        dismissNeedsInternetDialog();
        slowRestartHandler.removeCallbacks(slowRestart);
        watchdogHandler.removeCallbacks(watchdogCheck);
        watchdogHandler.removeCallbacks(watchdogClose);
        super.onDestroy();
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (hasFocus) {
            enterImmersiveMode();
        }
    }

    // The scripts send the state, a substep update or a countdown; a start with none puts
    // back the stored state. Returns whether the checklist changed, so a countdown tick
    // only redraws its panel.
    private boolean applyState(Intent intent) {
        if (intent == null) {
            return false;
        }
        String countdownText = intent.getStringExtra(EXTRA_COUNTDOWN);
        countdown = countdownText == null ? "" : countdownText;
        String reasonText = intent.getStringExtra(EXTRA_COUNTDOWN_REASON);
        countdownReason = reasonText == null ? "" : reasonText;
        String tokenText = intent.getStringExtra(EXTRA_COUNTDOWN_TOKEN);
        countdownToken = tokenText == null ? "" : tokenText;
        boolean tick = !isBlank(countdown);
        if (countdownText != null || intent.hasExtra(EXTRA_STATE) || intent.hasExtra(EXTRA_SUBSTEP)
                || intent.hasExtra(EXTRA_DIALOG)) {
            clearSlowRestart();
        }
        if (tick) {
            slowRestartHandler.postDelayed(slowRestart, SLOW_RESTART_MS);
        }
        String value = intent.getStringExtra(EXTRA_STATE);
        if (value != null) {
            String merged = mergeState(value);
            boolean changed = merged != null && applyStateJson(merged);
            if (changed) {
                storeState(merged, intent.getLongExtra(EXTRA_RECEIVED, System.currentTimeMillis()));
            }
            applyDialog(intent, error);
            return changed;
        }
        String substep = intent.getStringExtra(EXTRA_SUBSTEP);
        if (substep != null) {
            applyDialog(intent, "");
            return applySubstep(substep, intent.getStringExtra(EXTRA_SUBSTATE));
        }
        if (countdownText != null && contentShown) {
            applyDialog(intent, "");
            return false;
        }
        applyDialog(intent, "");
        return restoreStoredState();
    }

    // A state may leave out the whole item list, which keeps the checklist on screen; an error
    // fails the item that was running, and that mark is stored with the state.
    private String mergeState(String value) {
        try {
            JSONObject root = new JSONObject(value);
            boolean changed = false;
            if (root.optJSONArray("groups") == null) {
                JSONArray kept = storedGroups();
                if (kept != null) {
                    root.put("groups", kept);
                    changed = true;
                }
            }
            if (!stringValue(root, "error").isEmpty() && failActiveItem(root)) {
                changed = true;
            }
            return changed ? root.toString() : value;
        } catch (JSONException parseError) {
            Log.w(TAG, "ignoring malformed setup state", parseError);
            return null;
        }
    }

    // The item list of the state the screen last showed, which is the one a state that leaves its
    // own list out keeps.
    private JSONArray storedGroups() {
        StoredState stored = readStoredState(this);
        if (stored == null) {
            return null;
        }
        try {
            return new JSONObject(stored.json).optJSONArray("groups");
        } catch (JSONException unreadable) {
            Log.w(TAG, "cannot read the stored setup state", unreadable);
            return null;
        }
    }

    private static boolean failActiveItem(JSONObject root) throws JSONException {
        JSONArray groupArray = root.optJSONArray("groups");
        if (groupArray == null) {
            return false;
        }
        for (int groupIndex = 0; groupIndex < groupArray.length(); groupIndex++) {
            JSONObject groupObject = groupArray.optJSONObject(groupIndex);
            if (groupObject == null) {
                continue;
            }
            if (failActiveIn(groupObject.optJSONArray("items"))) {
                return true;
            }
        }
        return false;
    }

    // Fails the deepest running item of this list, a child when a child is the one running, and
    // returns whether one was found.
    private static boolean failActiveIn(JSONArray itemArray) throws JSONException {
        if (itemArray == null) {
            return false;
        }
        for (int itemIndex = 0; itemIndex < itemArray.length(); itemIndex++) {
            JSONObject itemObject = itemArray.optJSONObject(itemIndex);
            if (itemObject == null) {
                continue;
            }
            if (failActiveIn(itemObject.optJSONArray("items"))) {
                return true;
            }
            if ("active".equals(stringValue(itemObject, "state"))) {
                itemObject.put("state", "failed");
                return true;
            }
        }
        return false;
    }

    // Reads one state JSON string into what the screen shows; a state with no item list keeps the
    // checklist that is already on screen.
    private boolean applyStateJson(String value) {
        try {
            JSONObject root = new JSONObject(value);
            String stateTitle = stringValue(root, "title");
            title = stateTitle.isEmpty() ? DEFAULT_TITLE : stateTitle;
            if (root.optJSONArray("groups") != null) {
                groups = parseGroups(root);
            }
            detail = stringValue(root, "detail");
            error = stringValue(root, "error");
            finished = root.optBoolean("finished", false);
            contentShown = true;
            return true;
        } catch (JSONException parseError) {
            Log.w(TAG, "ignoring malformed setup state", parseError);
            return false;
        }
    }

    // A substep update changes the state of the item with this exact text and nothing else, and
    // leaves the stored state alone when no item carries that text.
    private boolean applySubstep(String text, String substate) {
        StoredState stored = readStoredState(this);
        if (stored == null || namedState(substate) < 0) {
            return false;
        }
        try {
            JSONObject root = new JSONObject(stored.json);
            if (!setItemState(root, text, substate)) {
                Log.w(TAG, "the substep named no item: " + text);
                return false;
            }
            String merged = root.toString();
            if (!applyStateJson(merged)) {
                return false;
            }
            storeState(merged, stored.received);
            return true;
        } catch (JSONException parseError) {
            Log.w(TAG, "ignoring a substep update for an unreadable stored state", parseError);
            return false;
        }
    }

    // Changes the state of every item with this exact text, at any depth, returning whether any
    // matched.
    private static boolean setItemState(JSONObject root, String text, String substate)
            throws JSONException {
        JSONArray groupArray = root.optJSONArray("groups");
        if (groupArray == null) {
            return false;
        }
        boolean matched = false;
        for (int groupIndex = 0; groupIndex < groupArray.length(); groupIndex++) {
            JSONObject groupObject = groupArray.optJSONObject(groupIndex);
            if (groupObject == null) {
                continue;
            }
            if (setItemStateIn(groupObject.optJSONArray("items"), text, substate)) {
                matched = true;
            }
        }
        return matched;
    }

    private static boolean setItemStateIn(JSONArray itemArray, String text, String substate)
            throws JSONException {
        if (itemArray == null) {
            return false;
        }
        boolean matched = false;
        for (int itemIndex = 0; itemIndex < itemArray.length(); itemIndex++) {
            JSONObject itemObject = itemArray.optJSONObject(itemIndex);
            if (itemObject == null) {
                continue;
            }
            if (text.equals(stringValue(itemObject, "text"))) {
                itemObject.put("state", substate);
                matched = true;
            }
            if (setItemStateIn(itemObject.optJSONArray("items"), text, substate)) {
                matched = true;
            }
        }
        return matched;
    }

    // Puts back the state kept from the last update, without changing or re-saving it.
    private boolean restoreStoredState() {
        StoredState stored = readStoredState(this);
        return stored != null && applyStateJson(stored.json);
    }

    static StoredState readStoredState(Context context) {
        SharedPreferences values = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        String json = values.getString(PREF_STATE, null);
        if (json == null) {
            return null;
        }
        return new StoredState(json, values.getLong(PREF_RECEIVED, 0));
    }

    private void storeState(String json, long received) {
        SharedPreferences.Editor editor = getSharedPreferences(PREFS_NAME, MODE_PRIVATE).edit();
        editor.putString(PREF_STATE, json);
        editor.putLong(PREF_RECEIVED, received);
        if (!editor.commit()) {
            Log.w(TAG, "could not save the setup state");
        }
    }

    // A launch that carries a received time is the screen putting back the state it kept, not the
    // computer saying something.
    private static boolean restoresStoredState(Intent intent) {
        return intent.hasExtra(EXTRA_RECEIVED);
    }

    // A beat says the computer is alive, which is what the watchdog measures.
    static void noteBeat() {
        beatAt = SystemClock.uptimeMillis();
    }

    // Every message from the computer restarts the silence the watchdog measures, and clears the
    // flag a give-up left behind.
    private void noteMessage() {
        lastMessageAt = SystemClock.uptimeMillis();
        clearPcGone(this);
    }

    // The computer is talking again, so the give-up goes away whole: the close it left coming is
    // called off, its banner goes, and the run counts on. Returns whether one was showing.
    private boolean takeBackGiveUp() {
        watchdogHandler.removeCallbacks(watchdogClose);
        if (!giveUpShown) {
            return false;
        }
        giveUpShown = false;
        error = "";
        return true;
    }

    static boolean isPcGone(Context context) {
        return context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getBoolean(PREF_PC_GONE, false);
    }

    static void setPcGone(Context context) {
        SharedPreferences.Editor editor =
                context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit();
        editor.putBoolean(PREF_PC_GONE, true);
        if (!editor.commit()) {
            Log.w(TAG, "could not save the PC gone flag");
        }
    }

    // The flag is written only when it is set, so the beats that arrive every few seconds cost
    // nothing.
    static void clearPcGone(Context context) {
        SharedPreferences values =
                context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        if (!values.getBoolean(PREF_PC_GONE, false)) {
            return;
        }
        if (!values.edit().remove(PREF_PC_GONE).commit()) {
            Log.w(TAG, "could not clear the PC gone flag");
        }
    }

    // True when the computer has gone quiet while a run is still on screen and past its grace.
    private boolean pcHasGoneQuiet() {
        if (!contentShown || finished || !isBlank(error)) {
            return false;
        }
        long now = SystemClock.uptimeMillis();
        long lastHeard = Math.max(lastMessageAt, beatAt);
        return now - lastHeard >= WATCHDOG_SILENCE_MS && now - screenUpAt >= WATCHDOG_GRACE_MS;
    }

    // The computer has gone quiet mid-run: say so in the banner, close the needs-internet dialog,
    // remember it, and close the screen a few seconds later.
    private void giveUp() {
        countdown = "";
        countdownReason = "";
        clearSlowRestart();
        error = PC_GONE_MESSAGE;
        giveUpShown = true;
        dismissNeedsInternetDialog();
        setPcGone(this);
        Log.i(TAG, "the computer has gone quiet, so the run is given up");
        render();
        watchdogHandler.postDelayed(watchdogClose, WATCHDOG_CLOSE_MS);
    }

    private static List<Group> parseGroups(JSONObject root) {
        List<Group> groups = new ArrayList<>();
        JSONArray groupArray = root.optJSONArray("groups");
        if (groupArray == null) {
            return groups;
        }
        for (int groupIndex = 0; groupIndex < groupArray.length(); groupIndex++) {
            JSONObject groupObject = groupArray.optJSONObject(groupIndex);
            if (groupObject == null) {
                continue;
            }
            groups.add(new Group(
                    stringValue(groupObject, "title"),
                    parseItems(groupObject.optJSONArray("items"))));
        }
        return groups;
    }

    private static List<Item> parseItems(JSONArray itemArray) {
        List<Item> items = new ArrayList<>();
        if (itemArray == null) {
            return items;
        }
        for (int itemIndex = 0; itemIndex < itemArray.length(); itemIndex++) {
            JSONObject itemObject = itemArray.optJSONObject(itemIndex);
            if (itemObject == null) {
                continue;
            }
            String text = stringValue(itemObject, "text");
            if (text.isEmpty()) {
                continue;
            }
            List<Item> children = parseItems(itemObject.optJSONArray("items"));
            int ownState = itemState(stringValue(itemObject, "state"));
            int state = children.isEmpty() ? ownState : groupState(children);
            if (ownState == STATE_FAILED) {
                state = STATE_FAILED;
            }
            items.add(new Item(text, stringValue(itemObject, "detail"), state, children));
        }
        return items;
    }

    private static int itemState(String value) {
        int state = namedState(value);
        return state < 0 ? STATE_PENDING : state;
    }

    // The state a name stands for, or -1 when it is not one of the five state names.
    private static int namedState(String value) {
        if ("done".equals(value)) {
            return STATE_DONE;
        }
        if ("active".equals(value)) {
            return STATE_ACTIVE;
        }
        if ("failed".equals(value)) {
            return STATE_FAILED;
        }
        if ("skipped".equals(value)) {
            return STATE_SKIPPED;
        }
        if ("pending".equals(value)) {
            return STATE_PENDING;
        }
        return -1;
    }

    private static String stringValue(JSONObject object, String name) {
        Object value = object.opt(name);
        return value instanceof String ? (String) value : "";
    }

    private void render() {
        titleView.setText(title);
        groupList.removeAllViews();
        activeRow = null;
        failedRow = null;
        for (Group group : groups) {
            LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT);
            params.topMargin = dp(20);
            groupList.addView(createGroupView(group), params);
        }
        String shownDetail = activeItemDetail();
        if (shownDetail.isEmpty()) {
            shownDetail = detail;
        }
        detailView.setText(shownDetail);
        detailView.setVisibility(isBlank(shownDetail) ? View.GONE : View.VISIBLE);
        renderCountdown();
        errorMessage.setText(error);
        errorBanner.setVisibility(isBlank(error) ? View.GONE : View.VISIBLE);
        boolean running = !finished && isBlank(error);
        runningWarning.setVisibility(running ? View.VISIBLE : View.GONE);
        keepCurrentStepInView();
    }

    // The detail of the item the run is on, which the screen shows in place of the state's own.
    private String activeItemDetail() {
        for (Group group : groups) {
            String shown = runningDetail(group.items);
            if (shown != null) {
                return shown;
            }
        }
        return "";
    }

    // The detail line for a list of items: the deepest running one's own, or the nearest item
    // above it when that one has none; null when nothing in the list is running.
    private static String runningDetail(List<Item> items) {
        for (Item item : items) {
            String nested = runningDetail(item.children);
            if (nested != null) {
                return nested.isEmpty() ? item.detail : nested;
            }
            if (item.state == STATE_ACTIVE) {
                return item.detail;
            }
        }
        return null;
    }

    // Scrolls the checklist until the running step, or the deepest failed one when none is
    // running, is in view, which needs a laid-out row, so the scroll waits for the draw that
    // follows the layout.
    private void keepCurrentStepInView() {
        final View row = activeRow != null ? activeRow : failedRow;
        if (row == null) {
            return;
        }
        checklistScroll.getViewTreeObserver().addOnPreDrawListener(
                new ViewTreeObserver.OnPreDrawListener() {
                    @Override
                    public boolean onPreDraw() {
                        checklistScroll.getViewTreeObserver().removeOnPreDrawListener(this);
                        row.requestRectangleOnScreen(
                                new Rect(0, 0, row.getWidth(), row.getHeight() + dp(12)), true);
                        return true;
                    }
                });
    }

    // The countdown panel: the text before the first number, that number large below it, and the
    // reason under it; a restart that has taken too long replaces all three with the message.
    private void renderCountdown() {
        if (isBlank(countdown)) {
            countdownPanel.setVisibility(View.GONE);
            return;
        }
        rebootNowButton.setVisibility(slowRestartShown ? View.GONE : View.VISIBLE);
        if (slowRestartShown) {
            countdownLabel.setVisibility(View.GONE);
            countdownNumber.setVisibility(View.GONE);
            countdownReasonView.setVisibility(View.GONE);
            countdownNotice.setVisibility(View.VISIBLE);
            countdownPanel.setVisibility(View.VISIBLE);
            return;
        }
        countdownNotice.setVisibility(View.GONE);
        int first = firstDigit(countdown);
        if (first < 0) {
            countdownLabel.setText(countdown);
            countdownLabel.setVisibility(View.VISIBLE);
            countdownNumber.setVisibility(View.GONE);
        } else {
            int last = first;
            while (last < countdown.length() && Character.isDigit(countdown.charAt(last))) {
                last++;
            }
            String label = labelLine(countdown.substring(0, first));
            countdownLabel.setText(label);
            countdownLabel.setVisibility(label.isEmpty() ? View.GONE : View.VISIBLE);
            countdownNumber.setText(countdown.substring(first, last));
            countdownNumber.setVisibility(View.VISIBLE);
        }
        countdownReasonView.setText(countdownReason);
        countdownReasonView.setVisibility(isBlank(countdownReason) ? View.GONE : View.VISIBLE);
        countdownPanel.setVisibility(View.VISIBLE);
    }

    private void clearSlowRestart() {
        slowRestartHandler.removeCallbacks(slowRestart);
        slowRestartShown = false;
    }

    // The index of the first digit, or -1 when the text has none.
    private static int firstDigit(String text) {
        for (int index = 0; index < text.length(); index++) {
            if (Character.isDigit(text.charAt(index))) {
                return index;
            }
        }
        return -1;
    }

    // The text before the number, tidied into a label: "Rebooting in " becomes "Rebooting in:".
    private static String labelLine(String prefix) {
        int end = prefix.length();
        while (end > 0 && " .-:,".indexOf(prefix.charAt(end - 1)) >= 0) {
            end--;
        }
        return end == 0 ? "" : prefix.substring(0, end) + ":";
    }

    private static boolean isBlank(String value) {
        return value == null || value.isEmpty();
    }

    private View createContentView() {
        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(COLOR_BACKGROUND);

        LinearLayout column = new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        column.setPadding(0, dp(40), 0, 0);

        runningWarning = new TextView(this);
        runningWarning.setText("Please do not turn off or reboot the device.");
        runningWarning.setTextColor(COLOR_MARK_FAILED);
        runningWarning.setTextSize(TypedValue.COMPLEX_UNIT_SP, 26);
        runningWarning.setPadding(dp(48), 0, dp(48), 0);
        LinearLayout.LayoutParams warningParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        warningParams.bottomMargin = dp(16);
        column.addView(runningWarning, warningParams);

        titleView = new TextView(this);
        titleView.setTextColor(COLOR_TITLE);
        titleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 32);
        titleView.setTypeface(Typeface.DEFAULT_BOLD);
        titleView.setPadding(dp(48), 0, dp(48), 0);
        column.addView(titleView);

        checklistScroll = new ScrollView(this);
        groupList = new LinearLayout(this);
        groupList.setOrientation(LinearLayout.VERTICAL);
        groupList.setPadding(dp(48), dp(20), dp(48), dp(28));
        checklistScroll.addView(groupList);
        LinearLayout.LayoutParams scrollParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f);
        column.addView(checklistScroll, scrollParams);

        detailView = new TextView(this);
        detailView.setTextColor(COLOR_DETAIL);
        detailView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18);
        detailView.setPadding(dp(48), 0, dp(48), dp(40));
        column.addView(detailView);

        errorBanner = createErrorBanner();
        column.addView(errorBanner, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));

        root.addView(column, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));

        countdownPanel = createCountdownPanel();
        FrameLayout.LayoutParams panelParams = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        panelParams.gravity = Gravity.CENTER;
        root.addView(countdownPanel, panelParams);
        return root;
    }

    // A boxed panel across the middle of the screen, in the screen's own black so only its text
    // shows. Each line fills the box and centers its own text, so no line is squeezed by another's
    // width.
    private LinearLayout createCountdownPanel() {
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setBackgroundColor(COLOR_BACKGROUND);
        panel.setPadding(dp(64), dp(56), dp(64), dp(56));

        countdownLabel = new TextView(this);
        countdownLabel.setTextColor(COLOR_DONE);
        countdownLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 40);
        countdownLabel.setGravity(Gravity.CENTER);
        panel.addView(countdownLabel, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));

        countdownNumber = new TextView(this);
        countdownNumber.setTextColor(COLOR_ACTIVE);
        countdownNumber.setTextSize(TypedValue.COMPLEX_UNIT_SP, 180);
        countdownNumber.setTypeface(Typeface.DEFAULT_BOLD);
        countdownNumber.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams numberParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        numberParams.topMargin = dp(12);
        panel.addView(countdownNumber, numberParams);

        countdownReasonView = new TextView(this);
        countdownReasonView.setTextColor(COLOR_DETAIL);
        countdownReasonView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 26);
        countdownReasonView.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams reasonParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        reasonParams.topMargin = dp(16);
        panel.addView(countdownReasonView, reasonParams);

        countdownNotice = new TextView(this);
        countdownNotice.setText(SLOW_RESTART_MESSAGE);
        countdownNotice.setTextColor(COLOR_TITLE);
        countdownNotice.setTextSize(TypedValue.COMPLEX_UNIT_SP, 32);
        countdownNotice.setGravity(Gravity.CENTER);
        panel.addView(countdownNotice, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));

        rebootNowButton = createActionButton("Reboot now", COLOR_BACKGROUND, COLOR_MARK_ACTIVE);
        rebootNowButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View clicked) {
                Log.i(TAG, "REBOOT_NOW token=" + countdownToken);
            }
        });
        LinearLayout.LayoutParams rebootParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        rebootParams.topMargin = dp(28);
        rebootParams.gravity = Gravity.CENTER_HORIZONTAL;
        panel.addView(rebootNowButton, rebootParams);
        return panel;
    }

    private View createGroupView(Group group) {
        int state = groupState(group.items);

        LinearLayout container = new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setPadding(0, dp(10), 0, dp(10));

        LinearLayout.LayoutParams headerMarkParams = new LinearLayout.LayoutParams(
                dp(28), dp(28));
        headerMarkParams.rightMargin = dp(20);
        header.addView(createMark(state, 22, false), headerMarkParams);

        TextView title = new TextView(this);
        title.setText(group.title);
        title.setTextColor(groupColor(state));
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 24);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        header.addView(title, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        container.addView(header);

        for (Item item : group.items) {
            addItemViews(container, item, 0);
        }
        return container;
    }

    private void addItemViews(LinearLayout container, Item item, int depth) {
        container.addView(createItemView(item, depth));
        for (Item child : item.children) {
            addItemViews(container, child, depth + 1);
        }
    }

    private View createItemView(Item item, int depth) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(40 + 24 * depth), dp(8), 0, dp(8));

        LinearLayout.LayoutParams markParams = new LinearLayout.LayoutParams(
                dp(24), dp(24));
        markParams.rightMargin = dp(16);
        row.addView(createMark(item.state, 18, item.children.isEmpty()), markParams);

        TextView text = new TextView(this);
        text.setText(item.text);
        text.setTextColor(itemColor(item.state));
        text.setTextSize(TypedValue.COMPLEX_UNIT_SP, 20);
        if (item.state == STATE_ACTIVE) {
            text.setTypeface(Typeface.DEFAULT_BOLD);
        }
        if (item.state == STATE_SKIPPED) {
            text.setPaintFlags(text.getPaintFlags() | Paint.STRIKE_THRU_TEXT_FLAG);
        }
        row.addView(text, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        if (item.state == STATE_ACTIVE) {
            activeRow = row;
        } else if (item.state == STATE_FAILED && (failedRow == null || depth > failedDepth)) {
            failedRow = row;
            failedDepth = depth;
        }
        return row;
    }

    // The mark for a row: only the step that is working gets a spinner; the phase and
    // category rows above it get three dots that brighten in turn.
    private View createMark(int state, int textSizeSp, boolean working) {
        if (state == STATE_ACTIVE && working) {
            ProgressBar spinner = new ProgressBar(
                    this, null, android.R.attr.progressBarStyleSmall);
            spinner.setIndeterminate(true);
            spinner.setIndeterminateTintList(ColorStateList.valueOf(COLOR_MARK_ACTIVE));
            return spinner;
        }
        if (state == STATE_ACTIVE) {
            return new WaitingDots(this);
        }
        TextView mark = new TextView(this);
        mark.setText(markText(state));
        mark.setTextColor(markColor(state));
        mark.setTextSize(TypedValue.COMPLEX_UNIT_SP, textSizeSp);
        mark.setIncludeFontPadding(false);
        mark.setGravity(Gravity.CENTER);
        return mark;
    }

    // The waiting mark for a phase or category row: three dots that brighten in turn.
    private static final class WaitingDots extends View {
        private static final int COUNT = 3;
        private static final float RADIUS_DP = 2f;
        private static final float GAP_DP = 7f;
        private static final float STEP = 0.18f;
        private static final long CYCLE_MS = 1500L;

        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final float radius;
        private final float gap;
        private final long startedAt;

        WaitingDots(Context context) {
            super(context);
            paint.setColor(COLOR_MARK_ACTIVE);
            radius = RADIUS_DP * getResources().getDisplayMetrics().density;
            gap = GAP_DP * getResources().getDisplayMetrics().density;
            startedAt = SystemClock.uptimeMillis();
        }

        @Override
        protected void onDraw(Canvas canvas) {
            float centreY = getHeight() / 2f;
            float firstX = getWidth() / 2f - gap;
            long elapsed = SystemClock.uptimeMillis() - startedAt;
            for (int i = 0; i < COUNT; i++) {
                float phase = elapsed % CYCLE_MS / (float) CYCLE_MS - i * STEP;
                if (phase < 0) {
                    phase += 1f;
                }
                float bright = (1f - (float) Math.cos(2 * Math.PI * phase)) / 2f;
                paint.setAlpha(Math.round(60 + 195 * bright));
                canvas.drawCircle(firstX + i * gap, centreY, radius, paint);
            }
            paint.setAlpha(255);
            postInvalidateOnAnimation();
        }
    }

    private static String markText(int state) {
        if (state == STATE_DONE) {
            return "\u2713";
        }
        if (state == STATE_FAILED) {
            return "\u2715";
        }
        if (state == STATE_SKIPPED) {
            return "\u2013";
        }
        return "\u2022";
    }

    private static int markColor(int state) {
        if (state == STATE_DONE) {
            return COLOR_MARK_DONE;
        }
        if (state == STATE_FAILED) {
            return COLOR_MARK_FAILED;
        }
        return COLOR_MARK_PENDING;
    }

    // The state a list adds up to: failed when any failed, done when all are done, active while
    // any runs, skipped when one was declined, and pending otherwise.
    private static int groupState(List<Item> items) {
        boolean allDone = !items.isEmpty();
        boolean anyActive = false;
        boolean anyFailed = false;
        boolean anySkipped = false;
        for (Item item : items) {
            if (item.state == STATE_ACTIVE) {
                anyActive = true;
            }
            if (item.state == STATE_FAILED) {
                anyFailed = true;
            }
            if (item.state == STATE_SKIPPED) {
                anySkipped = true;
            }
            if (item.state != STATE_DONE) {
                allDone = false;
            }
        }
        if (allDone) {
            return STATE_DONE;
        }
        if (anyFailed) {
            return STATE_FAILED;
        }
        if (anyActive) {
            return STATE_ACTIVE;
        }
        return anySkipped ? STATE_SKIPPED : STATE_PENDING;
    }

    private static int groupColor(int state) {
        if (state == STATE_DONE) {
            return COLOR_DONE;
        }
        if (state == STATE_ACTIVE) {
            return COLOR_ACTIVE;
        }
        if (state == STATE_FAILED) {
            return COLOR_MARK_FAILED;
        }
        return COLOR_GROUP_PENDING;
    }

    private static int itemColor(int state) {
        if (state == STATE_DONE) {
            return COLOR_DONE;
        }
        if (state == STATE_ACTIVE) {
            return COLOR_ACTIVE;
        }
        if (state == STATE_FAILED) {
            return COLOR_MARK_FAILED;
        }
        return COLOR_ITEM_PENDING;
    }

    private LinearLayout createErrorBanner() {
        LinearLayout banner = new LinearLayout(this);
        banner.setOrientation(LinearLayout.VERTICAL);
        banner.setBackgroundColor(COLOR_ERROR_BACKGROUND);
        banner.setPadding(dp(48), dp(20), dp(48), dp(20));

        errorMessage = new TextView(this);
        errorMessage.setTextColor(COLOR_ERROR_MESSAGE);
        errorMessage.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18);
        errorMessage.setTypeface(Typeface.DEFAULT_BOLD);
        banner.addView(errorMessage);

        TextView hint = new TextView(this);
        hint.setText("Check the script's window on your computer for details.");
        hint.setTextColor(COLOR_ERROR_HINT);
        hint.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        LinearLayout.LayoutParams hintParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        hintParams.topMargin = dp(6);
        banner.addView(hint, hintParams);

        Button exitButton = createActionButton("Exit", COLOR_ERROR_BACKGROUND, COLOR_ERROR_MESSAGE);
        exitButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View clicked) {
                exitApp();
            }
        });
        LinearLayout.LayoutParams exitParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        exitParams.topMargin = dp(14);
        banner.addView(exitButton, exitParams);
        return banner;
    }

    // The Exit button on the error banner: the user is done with the screen, so it closes and
    // stays closed (the same memory a give-up leaves) until a later run puts it back.
    private void exitApp() {
        setPcGone(this);
        finish();
    }

    // A large, plain button for the two things the user may ask for on the screen: closing it
    // after a failure, and skipping the rest of a restart countdown.
    private Button createActionButton(String text, int textColor, int backgroundColor) {
        Button button = new Button(this);
        button.setText(text);
        button.setTextColor(textColor);
        button.setTextSize(TypedValue.COMPLEX_UNIT_SP, 22);
        button.setTypeface(Typeface.DEFAULT_BOLD);
        button.setAllCaps(false);
        button.setBackgroundColor(backgroundColor);
        button.setPadding(dp(40), dp(14), dp(40), dp(14));
        return button;
    }

    // A state that reports an error clears the needs-internet dialog; a dialog extra shows or
    // clears it, and any other value leaves it alone.
    private void applyDialog(Intent intent, String error) {
        if (!isBlank(error)) {
            dismissNeedsInternetDialog();
        }
        String dialog = intent.getStringExtra(EXTRA_DIALOG);
        if ("needs_internet".equals(dialog)) {
            showNeedsInternetDialog(intent.getStringExtra(EXTRA_DIALOG_TOKEN));
        } else if ("none".equals(dialog)) {
            dismissNeedsInternetDialog();
        }
    }

    private void showNeedsInternetDialog(String token) {
        dismissNeedsInternetDialog();
        dialogToken = token == null ? "" : token;
        AlertDialog.Builder builder =
                new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Light_Dialog_Alert);
        builder.setMessage("This step requires an internet connection.");
        builder.setCancelable(false);
        builder.setPositiveButton("Open settings", new DialogInterface.OnClickListener() {
            @Override
            public void onClick(DialogInterface dialog, int which) {
                openPortalSettings();
                Log.i(TAG, "DIALOG_RESULT token=" + dialogToken + " action=settings");
            }
        });
        builder.setNegativeButton("Cancel", new DialogInterface.OnClickListener() {
            @Override
            public void onClick(DialogInterface dialog, int which) {
                Log.i(TAG, "DIALOG_RESULT token=" + dialogToken + " action=cancel");
            }
        });
        final AlertDialog dialog = builder.create();
        dialog.setOnDismissListener(new DialogInterface.OnDismissListener() {
            @Override
            public void onDismiss(DialogInterface dismissed) {
                if (needsInternetDialog == dialog) {
                    needsInternetDialog = null;
                }
            }
        });
        needsInternetDialog = dialog;
        dialog.show();
    }

    private void dismissNeedsInternetDialog() {
        if (needsInternetDialog != null) {
            needsInternetDialog.dismiss();
        }
    }

    private void openPortalSettings() {
        try {
            startActivity(new Intent(Settings.ACTION_WIFI_SETTINGS));
        } catch (ActivityNotFoundException missing) {
            try {
                startActivity(new Intent(Settings.ACTION_SETTINGS));
            } catch (ActivityNotFoundException error) {
                Log.w(TAG, "could not open the Portal's settings app", error);
            }
        }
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

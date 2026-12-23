package dev.portal.setupscreen;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Rect;
import android.graphics.Typeface;
import android.os.Build;
import android.os.Bundle;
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
    private static final String PREFS_NAME = "setup-state";
    private static final String PREF_STATE = "state";
    private static final String PREF_RECEIVED = "received";
    static final long STATE_MAX_AGE_MS = 24L * 60 * 60 * 1000;
    private static final String DEFAULT_TITLE = "Setting up your Portal";

    private static final int STATE_DONE = 0;
    private static final int STATE_ACTIVE = 1;
    private static final int STATE_PENDING = 2;
    private static final int STATE_FAILED = 3;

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
    private TextView detailView;
    private LinearLayout errorBanner;
    private TextView errorMessage;
    private TextView runningWarning;
    private LinearLayout countdownPanel;
    private TextView countdownLabel;
    private TextView countdownNumber;

    private List<Group> groups = Collections.emptyList();
    private String title = DEFAULT_TITLE;
    private String detail = "";
    private String error = "";
    private boolean finished;
    private String countdown = "";
    // Whether the screen already holds a state; a countdown tick then leaves the checklist alone.
    private boolean contentShown;

    @Override
    protected void onCreate(Bundle savedState) {
        super.onCreate(savedState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        setTurnScreenOn(true);
        setShowWhenLocked(true);
        setContentView(createContentView());
        applyState(getIntent());
        render();
        enterImmersiveMode();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        if (applyState(intent)) {
            render();
        } else {
            renderCountdown();
        }
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (hasFocus) {
            enterImmersiveMode();
        }
    }

    // The launcher and the revert script send the display state as one JSON string, a substep update
    // for one item, or a countdown; a start with none of those puts back the last stored state.
    // Returns whether the checklist itself changed, so a countdown tick only redraws its panel.
    private boolean applyState(Intent intent) {
        if (intent == null) {
            return false;
        }
        String countdownText = intent.getStringExtra(EXTRA_COUNTDOWN);
        countdown = countdownText == null ? "" : countdownText;
        String value = intent.getStringExtra(EXTRA_STATE);
        if (value != null) {
            if (!applyStateJson(value)) {
                return false;
            }
            storeState(value, intent.getLongExtra(EXTRA_RECEIVED, System.currentTimeMillis()));
            return true;
        }
        String substep = intent.getStringExtra(EXTRA_SUBSTEP);
        if (substep != null) {
            return applySubstep(substep, intent.getStringExtra(EXTRA_SUBSTATE));
        }
        if (countdownText != null && contentShown) {
            return false;
        }
        return restoreStoredState();
    }

    // Reads one state JSON string into what the screen shows.
    private boolean applyStateJson(String value) {
        try {
            JSONObject root = new JSONObject(value);
            String stateTitle = stringValue(root, "title");
            title = stateTitle.isEmpty() ? DEFAULT_TITLE : stateTitle;
            groups = parseGroups(root);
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

    // Changes the state of every item with this exact text, returning whether any matched.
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
            JSONArray itemArray = groupObject.optJSONArray("items");
            if (itemArray == null) {
                continue;
            }
            for (int itemIndex = 0; itemIndex < itemArray.length(); itemIndex++) {
                JSONObject itemObject = itemArray.optJSONObject(itemIndex);
                if (itemObject == null || !text.equals(stringValue(itemObject, "text"))) {
                    continue;
                }
                itemObject.put("state", substate);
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
                    parseItems(groupObject)));
        }
        return groups;
    }

    private static List<Item> parseItems(JSONObject groupObject) {
        List<Item> items = new ArrayList<>();
        JSONArray itemArray = groupObject.optJSONArray("items");
        if (itemArray == null) {
            return items;
        }
        for (int itemIndex = 0; itemIndex < itemArray.length(); itemIndex++) {
            JSONObject itemObject = itemArray.optJSONObject(itemIndex);
            if (itemObject == null) {
                continue;
            }
            String text = stringValue(itemObject, "text");
            if (!text.isEmpty()) {
                items.add(new Item(
                        text, itemState(stringValue(itemObject, "state"))));
            }
        }
        return items;
    }

    private static int itemState(String value) {
        int state = namedState(value);
        return state < 0 ? STATE_PENDING : state;
    }

    // The state a name stands for, or -1 when it is not one of the four state names.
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
        detailView.setText(detail);
        detailView.setVisibility(isBlank(detail) ? View.GONE : View.VISIBLE);
        renderCountdown();
        errorMessage.setText(error);
        errorBanner.setVisibility(isBlank(error) ? View.GONE : View.VISIBLE);
        boolean running = !finished && isBlank(error);
        runningWarning.setVisibility(running ? View.VISIBLE : View.GONE);
        keepCurrentStepInView();
    }

    // Scrolls the checklist until the running step, or the failed one when none is running, is in
    // view, which needs a laid-out row, so the scroll waits for the draw that follows the layout.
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

    // The countdown panel: the text before the first number, and that number large below it.
    private void renderCountdown() {
        if (isBlank(countdown)) {
            countdownPanel.setVisibility(View.GONE);
            return;
        }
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
        countdownPanel.setVisibility(View.VISIBLE);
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
        return panel;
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
        if (item.state == STATE_ACTIVE) {
            text.setTypeface(Typeface.DEFAULT_BOLD);
        }
        row.addView(text, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        if (item.state == STATE_ACTIVE) {
            activeRow = row;
        } else if (item.state == STATE_FAILED && failedRow == null) {
            failedRow = row;
        }
        return row;
    }

    private View createMark(int state, int textSizeSp) {
        if (state == STATE_ACTIVE) {
            ProgressBar spinner = new ProgressBar(
                    this, null, android.R.attr.progressBarStyleSmall);
            spinner.setIndeterminate(true);
            spinner.setIndeterminateTintList(ColorStateList.valueOf(COLOR_MARK_ACTIVE));
            return spinner;
        }
        TextView mark = new TextView(this);
        mark.setText(markText(state));
        mark.setTextColor(markColor(state));
        mark.setTextSize(TypedValue.COMPLEX_UNIT_SP, textSizeSp);
        mark.setIncludeFontPadding(false);
        mark.setGravity(Gravity.CENTER);
        return mark;
    }

    private static String markText(int state) {
        if (state == STATE_DONE) {
            return "\u2713";
        }
        if (state == STATE_FAILED) {
            return "\u2715";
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

    private static int groupState(Group group) {
        boolean allDone = !group.items.isEmpty();
        boolean anyActive = false;
        boolean anyFailed = false;
        for (Item item : group.items) {
            if (item.state == STATE_ACTIVE) {
                anyActive = true;
            }
            if (item.state == STATE_FAILED) {
                anyFailed = true;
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
        return anyActive ? STATE_ACTIVE : STATE_PENDING;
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
        return banner;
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

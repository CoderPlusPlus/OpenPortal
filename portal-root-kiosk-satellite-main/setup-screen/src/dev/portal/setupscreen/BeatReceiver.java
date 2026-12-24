package dev.portal.setupscreen;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

// A beat says the computer is alive: it starts the watchdog's silence again, clears the give-up
// flag, and brings back a screen that had given up, without turning the display on.
public final class BeatReceiver extends BroadcastReceiver {
    static final String BEAT_ACTION = "dev.portal.setupscreen.BEAT";
    private static final String TAG = "PortalSetupScreen";

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || !BEAT_ACTION.equals(intent.getAction())) {
            return;
        }
        SetupActivity.noteBeat();
        if (!SetupActivity.isPcGone(context)) {
            return;
        }
        SetupActivity.clearPcGone(context);
        Intent start = new Intent(context, SetupActivity.class);
        start.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        start.putExtra(SetupActivity.EXTRA_NO_WAKE, true);
        context.startActivity(start);
        Log.i(TAG, "the computer is back, so the setup screen is shown again");
    }
}

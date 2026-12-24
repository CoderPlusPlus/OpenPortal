package dev.portal.setupscreen;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

// Puts the setup screen back after a reboot, unless the stored state is finished or a day old.
public final class BootReceiver extends BroadcastReceiver {
    private static final String TAG = "PortalSetupScreen";

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || !Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())) {
            return;
        }
        SetupActivity.StoredState stored = SetupActivity.readStoredState(context);
        if (stored == null) {
            return;
        }
        if (stored.isFinished()) {
            Log.i(TAG, "the stored setup state is finished, so the screen stays away");
            return;
        }
        if (System.currentTimeMillis() - stored.received > SetupActivity.STATE_MAX_AGE_MS) {
            Log.i(TAG, "the stored setup state is more than a day old, so the screen stays away");
            return;
        }
        Intent start = new Intent(context, SetupActivity.class);
        start.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        start.putExtra(SetupActivity.EXTRA_STATE, stored.json);
        start.putExtra(SetupActivity.EXTRA_RECEIVED, stored.received);
        context.startActivity(start);
        Log.i(TAG, "showing the stored setup state again after boot");
    }
}

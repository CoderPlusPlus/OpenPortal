package dev.portal.setupscreen;

import android.content.Context;
import android.content.Intent;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.SystemClock;
import android.util.Log;

import java.lang.reflect.Method;

// Watches the computer's beat stamp for changes on a thread of its own; a change means the
// computer is alive, and nothing the computer is doing on the Portal can hold the read up.
public final class BeatReader {
    static final String BEAT_PROPERTY = "debug.portal.beat";
    private static final String TAG = "PortalSetupScreen";
    private static final long POLL_MS = 500L;
    // Two beats are five seconds apart, so a gap this long means one was missed.
    private static final long LATE_MS = 10000L;

    private static HandlerThread thread;
    private static String lastValue = "";
    private static long lastChangeAt;
    private static Method getMethod;
    private static boolean troubleLogged;

    private BeatReader() {
    }

    static void start(Context context) {
        if (thread != null) {
            return;
        }
        thread = new HandlerThread("beat-reader");
        thread.start();
        Handler handler = new Handler(thread.getLooper());
        handler.post(new Poll(context.getApplicationContext(), handler));
    }

    private static final class Poll implements Runnable {
        private final Context context;
        private final Handler handler;

        Poll(Context context, Handler handler) {
            this.context = context;
            this.handler = handler;
        }

        @Override
        public void run() {
            handler.postDelayed(this, POLL_MS);
            String value = readStamp();
            if (value == null || value.isEmpty() || value.equals(lastValue)) {
                return;
            }
            long now = SystemClock.uptimeMillis();
            if (!lastValue.isEmpty() && now - lastChangeAt >= LATE_MS) {
                Log.w(TAG, "the computer's beat is late: " + (now - lastChangeAt) + " ms");
            }
            lastValue = value;
            lastChangeAt = now;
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

    // The stamp is a plain property the computer writes, read through the platform's own
    // SystemProperties. The lookup is kept and a failure logged once, because the reader
    // tries again every tick and would otherwise fill the log.
    private static String readStamp() {
        try {
            if (getMethod == null) {
                Class<?> properties = Class.forName("android.os.SystemProperties");
                getMethod = properties.getMethod("get", String.class);
            }
            return (String) getMethod.invoke(null, BEAT_PROPERTY);
        } catch (Exception error) {
            if (!troubleLogged) {
                troubleLogged = true;
                Log.w(TAG, "cannot read the computer's beat: " + error);
            }
            return null;
        }
    }
}

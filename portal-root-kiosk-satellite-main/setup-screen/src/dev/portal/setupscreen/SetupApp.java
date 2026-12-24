package dev.portal.setupscreen;

import android.app.Application;

// The beat reader runs with the app's process rather than with the screen, so a beat that
// arrives after the screen has closed still brings it back while the process lasts.
public final class SetupApp extends Application {
    @Override
    public void onCreate() {
        super.onCreate();
        BeatReader.start(this);
    }
}

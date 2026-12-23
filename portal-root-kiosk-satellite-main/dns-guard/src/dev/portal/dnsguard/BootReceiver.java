package dev.portal.dnsguard;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

// Starts the guard again after a reboot, unless it was switched off or was
// never switched on, so a block or a redirect outlives a restart the device
// makes on its own.
public final class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || !Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())) {
            return;
        }
        String mode = DnsGuardService.storedMode(context);
        if (mode == null || DnsGuardService.MODE_ALLOW.equals(mode)) {
            return;
        }
        context.startForegroundService(new Intent(context, DnsGuardService.class));
    }
}

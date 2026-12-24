Putting your Portal back on the older firmware

This puts a first-generation Meta Portal (the 15.6-inch Portal+ or the 10-inch Portal, the 2018
models) back on the older firmware. It does that through the Portal's own update system: the Portal
downloads the older firmware and installs it exactly the way Meta's own updates arrive, and then it
restarts itself onto the older build. Nothing is flashed by hand.

You would do this to undo a firmware update that Meta sent out, because an update like that can take
away the work OpenPortal did. If you would like to know how the trick works, the reference document
in the project's docs folder (docs\reference\how-it-works.md) explains it.


What you need

- A Windows PC.
- The USB cable that came with the Portal. It has to be a cable that carries data, not a
  charge-only cable.
- The Portal connected to Wi-Fi.
- The firmware file described in the next section.


The firmware file

OpenPortal does not provide the firmware file. You have to get it yourself.

Put the file in the firmware folder next to this file, and its name has to be exactly:

    aloha-1041515800015050.zip

You can search archive.org for aloha-1041515800015050.zip to find it.

The script reads the name it wants from the update server, and the server ships set to offer that
firmware, so that is the name it looks for. If the script stops and reports a missing firmware file
under a different name, the server has been pointed at a different build, and the name the script
printed is the one to use: search archive.org for that name and put the file in the folder the
script printed.

In both cases the script stops before it touches the Portal and tells you the exact name and folder
it wants.


How to run it

1. Connect the Portal to your PC with the USB cable, and leave the cable connected until the script
   says it is done.
2. On the Portal, open Settings -> Debug and tap ADB Enabled.
3. Watch the Portal's screen for an "Allow USB debugging?" prompt and tap Allow.
4. Make sure the Portal is connected to Wi-Fi.
5. On your PC, double-click Revert-PortalFirmware.cmd.

The script fetches its own helper tools (adb and Python) the first time it runs, so the first run can
sit on "Checking tools" for a minute or two.

The first run also makes Windows Firewall ask whether to let Python listen on the network, because
the update server listens on port 443. Choose "Allow access". If that prompt is dismissed, the
Portal can never reach the server, the download never starts, and the run ends in its 30-minute
timeout.


What you will see

The script prints its log folder's path, then shows the risk warning below, which you have to accept
before anything happens. Then it works through these steps, printing what it is doing as it goes:

1. It finds the Portal and reads its current build number.
2. It checks that the PC and the Portal are on the same network and starts a small update server on
   your PC.
3. It makes sure the Portal keeps a way back in over Wi-Fi, and points the Portal's update lookups at
   your PC.
4. It prepares the Portal to accept the older firmware. This part uses the exploit, so the Portal may
   look busy or slow for a few minutes, and it restarts once part way through; the script's redirect
   comes back by itself after that restart.
5. The Portal then downloads the older firmware (about 1.2 GB) and installs it. This is the long part:
   it usually takes 10 to 20 minutes, and a slow Wi-Fi connection takes longer. The script prints the
   download percentage and the Portal's own update messages while it waits.
6. When the update says it is ready, the script asks whether to restart the Portal. Say yes and the
   Portal restarts onto the older build.
7. At the end you get a box that says "Done!  Your Portal is back on the older firmware."

At the end of every run, whether it worked or not, the script stops the little update server on your
PC and puts the Portal's own settings back: the update lookups point at Meta again, and the Private
DNS, always-on VPN and app verification settings are the ones it found. The run reads the app
verification state before it changes anything, turns it off while it installs its own apps, and the
end of the run puts the state it found back. If an earlier run was stopped before it put the
Portal's settings back, this run puts back the settings that run saved. An older version of the
script did not record the app verification state with them, so where the saved settings have none,
the run puts back the state it found and says the setting from before the earlier run cannot be put
back.
On a Portal that OpenPortal set up, app verification is off on purpose and the run leaves it that
way, so the Play Store can keep installing apps. If you want Meta's updates blocked, run OpenPortal
again when you are done.


While it runs

Do not unplug the USB cable, and do not switch the Portal off, while the script is running. The
Portal needs the cable and its Wi-Fi connection until it is finished. The Portal's screen may go
dark, or it may restart on its own, during the run; that is expected.

The Portal's own screen shows a checklist while the script runs: the step it is on is marked, and
while the firmware downloads the screen shows the download percentage, then the install's
progress while the update is applied. That screen means work is
in progress, so leave the Portal alone until the script says it is done. If a step fails, or you
stop the script early, the screen shows what happened, and it stays there until a run that works
clears it.

If you stop the script early with Ctrl+C, it still tidies up: it turns the update lookups off, puts
the Portal's Private DNS, always-on VPN and app verification settings back, and stops the update
server.


The risk warning

USE AT YOUR OWN RISK.  I AM NOT RESPONSIBLE IF THE SCRIPT RESULTS IN A BRICKED DEVICE!

I've tested the script myself, but like any script that uses exploits, there's always a
small risk of a boot loop or other unrecoverable error happening.  You agree by using the
script that you have read and understand this warning.


If something goes wrong

- Look at the red lines the script printed. They say what went wrong in plain words; the short
  'PORTAL_REVERT_FAILED' line is only a marker.
- Every run writes a log folder, and the script prints its path near the start on the line that
  begins with "Logs:". The folder sits under your Temp folder, in
  %LOCALAPPDATA%\Temp\opencode\portal-revert, and it holds the server's output and the
  provisioner's log.
- Just run the script again. Running it as many times as you like is safe, and a run that failed
  part way leaves nothing that has to be undone first.
- If the script cannot see the Portal, turn ADB back on the Portal under Settings -> Debug, tap
  Allow if a prompt appears, and run the script again.
- If the Portal seems stuck, unplug it and plug it back in, then run the script again.
- If the Portal never finishes the download, make sure it is switched on and connected to Wi-Fi, then
  run the script again. The download needs the script's own server, so it cannot carry on while the
  script is not running; a new run starts it from the beginning, which does no harm.

If you cannot get it working, please open an issue on GitHub and include the log folder.

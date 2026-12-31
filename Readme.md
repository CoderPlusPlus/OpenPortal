# OpenPortal

**Give your Meta Portal its Google apps back.**

Meta quietly walked away from the Portal, and a lot of what made the device useful went
with it. OpenPortal puts the missing pieces back: it sets up Google Play Services and the
Play Store, and it installs the **standard Facebook Messenger** app — the same build you'd
get from an app store, not a patched copy — so it updates like a normal app instead of
needing to be patched by hand. It can also stop the Portal from updating itself, so a later
Meta update can't undo the work, and it can put the Portal back on its older firmware if an
update has already broken things.

## Disclaimer
USE AT YOUR OWN RISK.  I AM NOT RESPONSIBLE IF THE SCRIPT RESULTS IN A BRICKED DEVICE!

I've tested the script myself, but like any script that uses exploits, there's always a
small risk of a boot loop or other unrecoverable error happening.  You agree by using the
script that you have read and understand this warning.

## Device fingerprint
Facebook/aloha_prod/aloha:9/PKQ1.191202.001/1041515800015050:user/prod-keys

## How to Run

### Prerequisites

Before you start, gather these:

1. **A Windows PC** and a **USB cable that carries data** (not a charge-only cable).

2. **A first-generation Meta Portal (codenamed "aloha").** That's the **15.6-inch Portal+** or
   the **10-inch Portal** — the 2018 models, which share the same firmware. OpenPortal is
   built for that firmware only. (The underlying exploit also supports later Portals —
   Portal Go, Portal Mini, Portal TV, and the second-generation Portals — but OpenPortal's
   script is written for the first-generation "aloha" models, so those others aren't
   supported here, though they could probably be made to work fairly easily.)

3. **Wi-Fi on the Portal.** Connect the Portal to a Wi-Fi network before you start. The
   script uses a small wireless helper channel to recover the Portal if it restarts
   mid-way, and that channel needs the Portal to have a network address.

4. **Four Google app files.** The script can't fetch these for you, so download them by
   hand from APKMirror and put them in the **`stack`** folder next to this Readme (create
   the folder if it isn't already there):

   - **Google Play Services 26.44.32** —
     [download page](https://www.apkmirror.com/apk/google-inc/google-play-services/google-play-services-26-44-32-release/google-play-services-26-44-32-100400-1015688330-3-android-apk-download/) —
     make sure the variant is **arm64-v8a + armeabi-v7a · Android 9.0+ · nodpi**, and
     download the **APK** (not the "Bundle").
   - **Google Services Framework 9** —
     [download page](https://www.apkmirror.com/apk/google-inc/google-services-framework/google-services-framework-9-release/google-services-framework-9-3-android-apk-download/) —
     the variant is **noarch · Android 9.0+ · nodpi**.
   - **Google Account Manager 7.1.2** —
     [download page](https://www.apkmirror.com/apk/google-inc/google-account-manager/google-account-manager-7-1-2-release/google-account-manager-7-1-2-android-apk-download/) —
     the variant is **noarch · Android 6.0+ · nodpi**.
   - **Google Play Store 53.3.22** —
     [download page](https://www.apkmirror.com/apk/google-inc/google-play-store/google-play-store-53-3-22-release/google-play-store-53-3-22-24-0-pr-986337757-5-android-apk-download/) —
     make sure the variant is **arm64-v8a + x86 + x86_64 · Android 7.0+ · nodpi**, and
     download the **Bundle** (the Play Store must go in as a bundle).

   If any of these are missing, the script will tell you exactly which one it needs.

The script fetches its own helper tools (adb, Java, Python, and a small library for reading
app signatures) automatically, and it can download Messenger by itself too — so those four
Google files are the only things you have to gather by hand.

### Keep the Portal from updating itself during its first setup

A Portal that has just been set up, or just been factory reset, checks for a firmware update as
soon as it joins Wi-Fi — during its own first-time setup, before this tool can run on it.  If it
finds one, it may install it, and a firmware update can undo the work this tool does.

You can stop that with a DNS service that can rewrite names.  NextDNS is a good free choice (its
free plan covers about 300,000 lookups a month).  Add rewrites for both of these names, pointed
at any address that is not Facebook's — your own computer's address works fine:

- portalupdates.facebook.com
- graph.facebook.com

The rewrites only help if the Portal asks NextDNS, and a Portal that has not been set up yet
uses whatever DNS its Wi-Fi network hands it.  NextDNS's setup page lists the two DNS server
addresses for your profile; put those in your router's DNS settings before you connect the
Portal, so the Portal's lookups go through NextDNS from the moment it joins the Wi-Fi.

With those in place, the Portal's setup looks for the update, cannot reach it, and carries on
without one.  Once this tool has run and the DNS guard is on, the Portal blocks the updates by
itself, so the rewrites are only needed for that first setup.

### Steps

1. Plug the Portal into your PC with the USB cable.  The computer needs to stay plugged in
   and left running for the duration of the script.  The script may take 15-30 minutes to 
   complete.
2. On the Portal, open **Settings → Debug** and tap on **ADB Enabled**.  
3. Watch the Portal's screen — a **"Allow USB debugging?"** prompt will appear. Tap
   **Allow** (tick "always allow" if offered).
4. On your PC, open this folder and **double-click `OpenPortal.cmd`**.
5. For the most part, the script just does its thing.  Before it starts the work it asks
   whether to block Meta's firmware updates with an on-board DNS guard; say yes to keep the
   Portal from updating itself and undoing the work, and the guard is set up right then, so
   every step after that runs protected.  If you want Meta's updates back later, open a
   Command Prompt in this folder and run `OpenPortal.cmd -Phases 7`; that runs only the step
   that turns the block off.
   Towards the end it will ask you if you 
   want to install Facebook Messenger.  This is because an app on the Portal uses the same-named
   permission as Messenger does and that breaks installing Messenger.  So we add Messenger's cert
   to that app's previous certs so that Messenger install is allowed.  You don't have to install
   Messenger, but I give the option since the fix gets applied regardless.  If the Portal still
   has an old patched copy of Messenger on it, Android won't put the genuine one over it, so the
   script asks whether to remove that copy first: removing it signs you out of Messenger and
   clears its settings, and saying no leaves the copy as it is and tells you the Play Store can't
   install the genuine Messenger over it. The Portal will reboot 
   a few times in order to get the exploit to work, so its screen will go dark and come back. 
   That's expected behavior and is nothing to worry about.  It may reboot many times. Just watch 
   the script output for errors.
   While it works, the Portal's own screen shows a live checklist of the steps, grouped by
   phase, so you can see where it is even while it restarts.  A step you choose to skip is
   shown crossed out instead of ticked.  When the screen counts down to a restart you can tap
   **Reboot now** to restart the Portal straight away instead of waiting the count out.  If the
   Portal's screen says a step needs an internet connection, join a Wi-Fi network on the Portal:
   the script waits for you, and stops if you cancel.  If the screen says a restart is taking
   longer than expected, hold the power button to shut the Portal down and turn it back on; the
   message clears as soon as the script reports the next step.  When the setup finishes, the
   Portal goes back to its normal screen; if a step fails, or you stop the run early, the
   Portal's screen shows what happened and offers an **Exit** button to close it, and a later
   successful run cleans it up too.
6. When you see the box that says **"Done!  Your Portal has been opened!"**, Play Store is
   installed and ready to use, and the script has one last box to show you.
7. That last box holds the web page to register your Portal on and the Portal's ID.  Google
   won't let the Play Store install apps on a Portal it has no record of, and that page is
   where you add it.  The script asks whether to open the page in your browser; if you say
   yes, all you have to do is paste the ID in.  The box gives the number in the two forms
   Google's page has taken over the years, hexadecimal first and decimal under it, so try the
   first and use the other if the page won't take it.  The step that reads the ID normally
   rides along with a step that does other work; if that work was already done, the script
   asks whether to run the exploit just to get the ID, which reboots the Portal.  Say no and
   it tells you the registration page and the command that reads the ID by hand; that command
   runs the exploit's copy step, pulls the copy back to this PC, and prints the ID.  If the
   closing box still has no ID, it tells you to open the Play Store once on the Portal if you
   haven't yet, and gives the same page and command; re-running OpenPortal offers the
   question again.  A Portal on the other root route cannot make that copy, so its box gives
   the page only.
   
NOTE: While it runs, you'll see several reboots and may see things on the script like:

INSTALL_ATTEMPT_RESULT attempt=1 success=0 early_failure=0

That's ok.  The exploit it uses to grant Google Services the permissions it needs is based
on very specific timing and takes a few reboots to get the timing perfect.  If a real error
happens the log will use all red text and give detail on the error.  I know the output looks
overwhelming and may be scary to some, but it's very useful if something doesn't work.  You
can post your results to a github issue and I can see what happened.

### Your Opened Portal

Your portal now has the Google Play Store installed and holding the privileges it needs to 
function normally.  Open the Play Store, log in, and enjoy all of the apps that Meta took 
away.  I've personally tested Google Home, Photos, YouTube, YouTube Music, Spotify, and Netflix.

If the Play Store says the device isn't Play Protect certified, that is Google simply having no
record of the Portal.  The registration box the script ends with is where you fix it: register
the Portal once with the ID from that box, and the Play Store will install apps normally.

If you run into problems, please open an issue on GitHub and I'll do my best to help!

### If a Meta update already broke your Portal

If the Portal took a firmware update and Google Play stopped working, you can put the Portal
back on the older firmware it was built for.  That is a separate tool in the **`ota-server`**
folder: its readme (`ota-server\README.txt`) says where to put the firmware file and how to
run it.

### If you need to factory reset your Portal

With Meta's updates blocked, the Portal's own factory reset in Settings cannot finish, because
it asks Facebook to sign in first.  There is a way that needs no account and no network, and it
works with the Portal switched on and sitting at its home screen: hold the **Volume Down**
button, and hold the **Power** button as well, keeping both held until a **Factory reset** button
appears on screen.  Press that button and the Portal wipes itself back to a fresh setup.  A
quick tap of **Power** on its own only turns the screen off; both buttons have to be held
together.  You can run OpenPortal again afterwards to set it up.

## Special Thanks and Licenses

I'd like to give a heartfelt thanks to all of the devs that contributed to the tools that Open Portal uses.  Without their hard work, getting Google Play working on the portal wouldn't be possible.  Thank you!

OpenPortal stands on the work of the projects below.  Each is listed with the credit it asks for and a link to its home.

**portal-root-kiosk-satellite** — the provisioning tool that does the real work on the device.  It carries two root mechanisms: a port of the public GhostLock exploit (CVE-2026-43499), which serves the later Portal models, and OpenPortal's own exploit for the first-generation models (the corepattern route, under `exploit-corepattern`).

Licensed under the **Apache License 2.0** · © jxlarrea (Kiosk Satellite)
https://github.com/jxlarrea/portal-root-kiosk-satellite

*Modified for OpenPortal: the provisioning tool, the exploit sources and the small on-device tools in this project were changed to add the steps OpenPortal relies on.*

**KernelSnitch** — the timing side-channel technique the exploit uses to work its way around the kernel.

Licensed under the **MIT License** · © Lukas Maar
https://github.com/lukasmaar/kernelsnitch

**jhash (lookup3)** — the hash function used inside the exploit.

**Public domain** · © Bob Jenkins
https://burtleburtle.net/bob/hash/

**apkeep** — downloads the genuine Messenger app.

Licensed under the **MIT License** · © Electronic Frontier Foundation (EFF)
https://github.com/EFForg/apkeep

The tools below are downloaded from their official sources when they're needed, and aren't part of this package.  They're thanked here, but OpenPortal doesn't redistribute them.

**Android SDK Platform-Tools (adb)** — how OpenPortal talks to the Portal over USB.

Licensed under the **Apache License 2.0** · © Google
https://developer.android.com/tools/releases/platform-tools

**apksig** — reads an app's signing certificate, so OpenPortal can match Messenger's.

Licensed under the **Apache License 2.0** · © The Android Open Source Project
https://android.googlesource.com/platform/tools/apksig

**Eclipse Temurin (Java)** — runs the small helper that reads app signatures.

Licensed under the **GPLv2 with the Classpath Exception** · © Eclipse Adoptium
https://adoptium.net/

**Python** — runs the provisioning tool.

Licensed under the **Python Software Foundation License** · © Python Software Foundation
https://www.python.org/

The full text of every license listed above is in the **`THIRD-PARTY-NOTICES.md`** file next to this Readme.  OpenPortal's own code is released into the public domain under the **Unlicense** — see the **`LICENSE`** file.

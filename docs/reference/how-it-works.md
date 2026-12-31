# How OpenPortal works

OpenPortal gives a first-generation Meta Portal its Google apps back. The first-generation
models are the 15.6-inch Portal+ and the 10-inch Portal, which share one firmware and the
codename "aloha". The project does two separate jobs. The first job sets up Google Play on
the Portal, and then blocks Meta's firmware updates on the device itself so a later update
cannot quietly undo the work. The second job moves the Portal onto the firmware the
project's own update server offers, through the Portal's own update system. The server
ships set for the older firmware, so the usual use is to undo an update that broke Google
Play; the same route runs as an update when the server is set for a newer build.

## The parts

- **The launcher.** OpenPortal.cmd is the file you double-click. It starts `OpenPortal.ps1`,
  which does the work in numbered phases and checks the Portal after each one. Every phase
  is safe to run again: if the Portal is already in the wanted state, the phase reports that
  and moves on.
- **The shared helper file.** `tools\OpenPortalTools.ps1` holds what the scripts share:
  console output, the yes/no prompts, the bootstrap that finds or downloads the tools (adb,
  Java, Python, apksig), the adb plumbing that talks to the Portal, and the checklist screen
  the scripts put on the Portal while they work.
- **The device-side project folder.** `portal-root-kiosk-satellite-main` holds the root
  exploit, the small programs that run on the Portal, and the provisioner,
  `portal-root-kiosk-satellite-main\tools\provision_portal.py`, which drives all of it from
  the PC. The exploit has two routes: the newer one under
  `portal-root-kiosk-satellite-main\exploit-corepattern`, and the older one under
  `portal-root-kiosk-satellite-main\exploit`.
- **The DNS guard.** `portal-root-kiosk-satellite-main\dns-guard` builds the small Android
  app that answers the Portal's DNS queries and blocks Meta's update names.
- **The OTA server.** `ota-server` is where the revert route lives. `ota-server\server.py` is
  the small HTTPS server that serves the firmware file to the Portal, and the PC side of the
  revert is driven from this folder.

## The two root routes

The first-generation models use the corepattern route. The launcher, working through the
provisioner, pushes a few small prebuilt programs into the device's temporary folder,
/data/local/tmp. The exploit then makes the kernel's crash handler point at a helper script.
When the exploit crashes a child process, the kernel runs that helper as root. The helper
runs the staged programs and writes a log, and the host reads that log to see what happened
and whether it worked.

The exploit gets that far with a known bug in the Portal's kernel (CVE-2020-0423), which
gives it a way to write to kernel memory. It writes two things: the crash-handler pattern,
and the SELinux enforcing flag, so the helper runs with SELinux permissive.

The other Portal models use the older route. A preloaded library gives the exploit process
its root and runs the actions inside that process, with no crash and no helper. That route
stays in use for those models.

The corepattern exploit source lives under `portal-root-kiosk-satellite-main\exploit-corepattern`.
The older route lives under `portal-root-kiosk-satellite-main\exploit`. The provisioner
picks the route from the build of the device that is connected.

## What the launcher's phases do

### Phase 1 - root and a wireless recovery channel

Phase 1 runs the exploit for the first time and sets up the way back in. It sets the
persist.adb.tcp.port property to 5555, which makes the device's adb daemon listen on TCP
port 5555, and it verifies a working shell over adb connect. That channel rides on Wi-Fi and
survives reboots, so a later step can still be fixed if the USB connection or the boot goes
wrong.

### Phase 2 - the real Google stack

Installs Google Services Framework, the Google account manager, Google Play Services and the
Play Store. The files come from the stack folder next to the launcher, or from a folder the
user names. The Play Store arrives as a bundle and goes in as several parts. Meta's app
verifier is switched off first, because it refuses to install anything not signed by
Facebook. Play Services is then put on the Portal's battery-optimization whitelist: a
sideloaded app is not exempt from Android's background limits the way a system app is, so
without this Play Services shuts itself down in the background and the apps that use it fail.
The Play Store is then opened once, whether or not this run installed it, and the run goes
back to the checklist. Android does not start an app nobody has opened, and Google Services
writes the device ID the Play Protect registration asks for only the first time it runs, so
that one opening is what makes the ID readable. The run carries on if the store will not open,
or if Google Services does not start.

### Phase 3 - the signature permissions

Uses the exploit to add Google's signing certificate to the framework's list of past
signatures, marked as able to grant permissions. That is what lets Google Play Services and
the Play Store hold the signature and privileged permissions they need, MANAGE_USERS above
all, which a plain install can never get. The Portal reboots as part of this phase.

### Phase 4 - let the Play Store install apps

Turns off Meta's FacebookAppVerifier, which otherwise makes the Play Store fail every
install with INSTALL_FAILED_VERIFICATION_FAILURE. It then checks that the permission grant
from phase 3 still holds for Google Play Services and the Play Store.

### Phase 5 - the genuine Messenger

Installs the real Facebook Messenger, the same build you would get from an app store. A
Portal app called presence declares a permission with the same name as one of Messenger's,
and Android refuses the second app that declares it unless the signatures line up. The
exploit adds Messenger's certificate to presence's past signatures, with presence's own
certificate first so presence keeps its identity and the other Facebook apps still trust it.
A Portal that still holds the older patched Messenger, signed with that patch tool's own
key, cannot have it replaced in place: Android refuses the install, and the launcher asks
whether to remove that copy first, saying that the genuine Messenger cannot go in while it
is there and that removing it signs the user out of Messenger and clears its settings. Yes
removes it and installs the genuine one; no leaves it as it is and says the Play Store
cannot install the genuine Messenger over it. The launcher also asks before installing
Messenger at all; declining that first question skips only the install. The patch is
applied either way.

### Phase 6 - block Meta's OTA updates

The question is asked before any phase runs, whenever the run includes phase 6. If the answer
is yes, it installs the DNS guard app, saves the Private DNS setting and the always-on VPN app
the guard is about to take over, turns Private DNS off, starts the guard in block mode, and
makes the guard the always-on VPN app, so the phases that use the exploit run with Meta's
updates already blocked. Declining leaves the Portal as it
was. When the run reaches phase 6 itself, that phase asks nothing: it only checks that the guard's
process is running, that its tunnel is up, that Private DNS is off, that the guard is the
Portal's always-on VPN app, and that the update name no longer resolves.

### Phase 7 - allow Meta's OTA updates again

Asks first. If the answer is yes, it asks the guard app to stop whenever the app is installed,
so the app records its own allow mode and its boot receiver cannot bring the block back, and
waits for the tunnel to go away. It then clears the always-on VPN setting only when that
setting names the guard, putting back the app it took over, and restores the Private DNS
setting from the snapshot phase 6 saved; a setting no snapshot covers is left as the Portal
has it. A Portal that still cannot resolve the update name after the guard is off is reported
rather than failed, because that name has other reasons for not resolving. Phase 7 never runs
unless it is asked for by name.

## Registering the Portal for Play Protect

The Play Store refuses to install apps on a device Google has no record of, and says so with
"this device isn't Play Protect certified". Google keeps a page where such a device is
registered, and it wants the device's GSF ID, the number Google Services Framework reports to
Google.

That ID lives in Google Services Framework's own database, which cannot be read without root.
The exploit's helper copies the database while it has root, and the launcher asks for that copy
as part of the permission-grant run and the Messenger patch run, so when either of those runs
does its work the copy rides along with it: no extra restart and no extra exploit attempt.
Only the core-pattern route's helper can make that copy, so the launcher asks for it on that
route alone; the older route cannot, and the box falls back to the page-only form. The copy is
pulled back to the PC and read there by `tools\gsf_id.py` next to the launcher. Given a serial
and the provisioner's path, the same `tools\gsf_id.py` runs the dump-only exploit, pulls the
copy back, and prints the ID, which is what the by-hand command does.

A run that put the Google stack on the Portal, or that did the permission fix or the Messenger
patch, ends with a box in the script's window holding the page's address and the ID, and asks
whether to open the page in the browser, so the ID is the only thing that has to be copied.
The ID is shown in the hexadecimal form the page asks for, with the decimal form underneath
it, because the page has taken both over the years. A value the database stores as a negative
signed number is printed in its unsigned 64-bit form.

A Portal provisioned by an earlier version has no copy, because both runs that carry one skip
once their work is already done. When a run skips either of those runs and the device has no
usable copy, the launcher asks whether to run a dump-only exploit to make one, while the
Portal's setup screen is still up. A copy counts as usable only when it can be pulled and read
as a GSF ID, so a corrupt copy, an unreadable one, one taken before Google Services wrote the
ID, or one holding no valid ID does not stop the question being asked. Saying yes runs that
exploit, which reboots the Portal, and the ID is read afterwards. Saying no leaves the copy
unmade and prints the registration page and the command that reads the ID by hand. The question
is asked at most once per run, and not at all when a usable copy exists or the route cannot
make one. A run that never reaches either skip point but still has no ID, such as a run of just
phase 2, asks the same question in the closing box. A closing box that still has no ID on the
core-pattern route gives the registration page, tells the user to open the Play Store once if
it has not been opened, gives the same by-hand command, and says that re-running OpenPortal
offers the question again. On a route that cannot make the copy, the box gives the page and
that store advice without the command or the re-run advice.

Google Services writes that database only once it has run, so the ID is not there on a Portal
whose Play Store has never been opened. Phase 2 opens the store once for that reason, whether
or not it installed the store itself. A Portal that is factory reset is given a new ID, so it
is read again after the reset.

## The setup screen

While the launcher works, the Portal's own screen shows a checklist: plain-English steps for
the chosen phases, ticked off as each one finishes, with a short line underneath while a step
is running. A step the user declined is shown struck through rather than ticked. The checklist
has one group per phase, and each group holds the phase's own item with its steps indented
under it, so the screen says which part of the work is running: the three installs, the
battery step and the one that starts Google Services in phase 2, the two halves of the
permission fix and of the Messenger patch, and the DNS guard's install, switch-on and check. The numbered groups are headed with the short
numbered form: Phase 1 to Phase 5, and Phase 7 when that phase is chosen. The revert script
heads its groups with its own labels, the wording it prints in its window, because its phases
have no numbers. The guard's group leads the list, headed "Blocking Meta's updates first"
rather than a number,
because the guard is asked about and set up before any phase runs.
It is the small app built from `portal-root-kiosk-satellite-main\setup-screen`.
The launcher installs it after it finds the Portal and before the phases run, and removes it
again at the end of a successful run, so the Portal goes back to its normal screen.

The root work in the first phase is the part that restarts the Portal, so that phase's item,
"Getting root access", shows five steps of its own rather than one: "Starting from a clean
boot", "Setting up the wireless recovery channel", "Keeping ADB alive across restarts",
"Restarting to apply the changes" and "Restarting to check the changes stick". Only the run
that does that work ticks them, and any of the five it does not need is ticked off before the
run finishes, so none is left running. The revert script's exploit phase shows the same five
steps.

Every other run the scripts start while the checklist is up still announces its restarts: the
provisioner counts the Portal down on the screen before each one, prints a line in the script's
window for each count, and shows the checklist again as soon as the Portal answers after the
restart, instead of waiting for the screen to come back by itself. Every countdown counts from ten,
and a "Reboot now" button under the count restarts the Portal at once when the user taps it,
rather than waiting the count out. Whether a count carries a reason line is decided by the run
that makes the restart, not the wording on the checklist: a restart that belongs to a step the
run itself owns and ticks carries no reason line, because the screen already says what that step
does, while a restart made by a run that does not own the step carries a short reason under the
count, so the screen says why the Portal is going dark. A nested run's clean boot shows the
difference: phase 1's group names that restart as "Starting from a clean boot", but the nested
run does not own that step, so its countdown carries a reason. A count the Portal has not
answered for a few seconds gives way to a message telling the user to hold the power button to
shut the Portal down normally and turn it back on, which the run's next update replaces with
whatever is current. That covers the runs that set up the wireless recovery channel, grant the
permissions and patch Messenger, and the smaller runs the provisioner starts inside them. A run
that does not do the root work ticks none of the five steps, so the first phase's steps are not
disturbed.

The screen is a display apart from one question, and the user otherwise only talks to the
script. It remembers its last state and comes back by itself after a reboot while the run is
unfinished, as long as that state was last updated less than a day earlier, so it stays
visible through the restarts the first phase needs. The one question comes from the launcher's
first phase, which needs the Portal on a Wi-Fi network: that phase's payloads and its recovery
channel are all local, so a Portal with no Wi-Fi address gets the question on its own screen,
and the question clears once the address is there. Open settings opens the Portal's Wi-Fi
settings, and the run waits for the address and carries on; the question is not put again while
that settings screen is in front, so the user is not pulled off the network they are joining,
and it comes back when they return to the checklist. Cancel stops the run, which says on the
PC what it needs. While a run is unfinished the screen also carries a red warning at the top
not to turn the Portal off or restart it, which is not shown once the run has finished or has
failed. When a run fails or is stopped before it finishes, the reason appears on it in a red
banner, the step that was running is marked in red, and the banner carries an Exit button
that closes the screen and leaves it closed. Left alone, the app stays on the Portal until
a later successful run removes it. If its APK is missing, the run carries on and says so;
the checklist is never allowed to fail the setup.

While a run is in progress the screen also expects to hear from the PC at least every
fifteen seconds, whether that is a state update or the small beat the PC keeps going every
five seconds. The beat is a stamp the PC writes on the Portal, a number that changes with
every beat, and the screen watches it on a thread of its own, so nothing else the screen is
doing can hold the beat up. The beat normally changes nothing on the screen and never pulls
it to the front, because a start every five seconds would pull the user off the Portal's
settings screen while they join a network. A screen that hears nothing for fifteen seconds
once it has been up a little while treats the run as gone: it shows a banner saying the run
stopped and then closes itself, so a PC that is switched off or loses its connection cannot
leave the Portal showing a running step when nothing is running any more. A failure is
different, because there the PC says what went wrong, and that banner stays on the screen
until a later run replaces it. A screen that gave up this way remembers it, so restarting
the Portal does not bring it back. The next beat clears that memory and brings the screen
back in front without turning the display on, and that is the one time the beat pulls the
screen forward; the beat is watched from inside the app's process, so this works while that
process is still alive. The system can take that process away once the screen has closed,
and then nothing is watching the beat: the screen comes back on the run's next update,
which turns the display on. The launcher and the revert script keep the beat
going while a run is in progress and stop it when the run finishes rather than when the
screen goes away: a run that works stops it a few seconds before the screen is removed, and
a run that fails or is stopped before it finishes stops it and leaves the screen up with the
failure banner. An app left behind from an earlier run is refreshed by the next run's
install and removed by the next run that finishes successfully.

The firmware revert script in `ota-server` shows the same screen for its own phases, headed with
what that run is doing, a revert, an update, or putting the same build back on, rather than
setup. Its last phase's item is "Downloading and installing the firmware", with the download,
the install and the finish as its steps, and the live download and install percentages under
the step that is running. It takes the screen away the same way when a run works.

## Why the provisioner stays

The provisioner is the engine that runs the root exploit and carries out every device
action: staging the payloads, the clean boot, arming, retries, reading the helper's markers,
waiting across reboots, and checking the results. The launcher uses it for the exploit runs
themselves and for four actions: the wireless ADB recovery channel, the permission grants,
the Messenger certificate patch, and the copy of Google Services Framework's database that
the Play Protect registration's ID is read from.

The root mechanism is a plug-in inside the provisioner. The first-generation models use the
corepattern route, and the rest use the older route. The project's own exploit replaced the
old root mechanism for the first-generation models. It did not remove the need for the
engine around it.

So the provisioner stays. Removing it would mean writing its tested orchestration again in
the launcher and keeping the two in step. That is a large job with no benefit, and it would
split the shared code base that still serves the other Portal models.

One thing is worth saying plainly: the kiosk-only actions the launcher never uses, such as
debloat and device owner, are not ported to the corepattern route. If one is ever asked for,
the provisioner refuses loudly instead of quietly doing nothing.

## The DNS guard

The DNS guard is a small Android app, package dev.portal.dnsguard, that runs on the Portal
as a local VPN service. Android sends its DNS queries through the app, and the app answers
them itself: it guards two names, graph.facebook.com and portalupdates.facebook.com, and
forwards every other query to the real DNS servers the Wi-Fi network handed out. No other
traffic goes through it.

It has three modes:

- **Block** answers the two update names with NXDOMAIN, which means "no such name", and
  forwards everything else. This is what stops Meta's updates.
- **Allow** forwards every query, including the two update names.
- **Redirect** answers the two names with an address it is given, the PC running the OTA
  server, and forwards everything else. This is the mode the firmware revert uses.

The app's screen is a status display: the guard's running state and mode, the names it guards,
the upstream servers, and a warning while strict Private DNS is on. It has no controls of its
own; the launcher's phases and the revert script start it, stop it, and switch its modes.

Two Android settings matter. Strict Private DNS, the "hostname" mode, sends DNS over its own
encrypted connection, which goes straight out and skips the guard's tunnel, so the guard
cannot answer anything. The guard's screen shows a warning while strict Private DNS is on.
Phase 6 saves the old Private DNS setting before turning it off, and phase 7 puts it back.
The always-on VPN setting is what keeps the guard running: phase 6 makes the guard the
always-on VPN app, and the revert route does the same while it works, so Android starts the
guard again after a reboot. The guard also starts itself again at boot unless it was switched
off, so a block or a redirect outlives a restart either way.

One consequence is worth knowing: with the block in place, the Portal's own factory reset in
Settings cannot complete, because that flow asks Meta's servers for a sign-in. The Portal's own
hardware route still works and needs no network: with the Portal switched on and sitting at its
home screen, hold Volume Down and hold Power as well, keeping both held until a Factory reset
button appears. A quick tap of Power on its own only turns the screen off and never brings the
button up. Volume Up and Power together instead enters the bootloader's fastboot screen, the one
that reads "Please reboot"; with the bootloader locked it offers nothing for a normal user.

## The firmware revert route

The Portal's updater, otad, asks Meta's update service for a manifest and installs what the
manifest points at. The revert route points that request at a small HTTPS server on the
user's PC. The server answers with a manifest for the firmware it is set to offer and then
serves the firmware file itself. The Portal installs it through its own update path, with
no flashing tools and no unlocked bootloader.

Two checks would normally stop that, and the exploit gets past both by patching the running
update programs in memory:

- otad verifies the certificate of the server it downloads from (its TLS peer). One patch
  forces the "disable certificate verification" setting on, so the download path skips it.
- update_engine refuses to install a build older than the one running. One patch makes it
  skip the timestamp check.

The patch locations are found by scanning each running program for the text landmarks it contains
(log lines, and for otad a config name) and following the code that uses them, so the same tools
work on either firmware version without a list of addresses, and they refuse to patch at all if
the landmarks are not there.

The DNS guard then runs in redirect mode, so the two update names point at the PC. The preparation
starts with a reboot of the Portal, so the revert route makes the guard the Portal's always-on VPN
app beforehand and the guard starts itself again on that reboot. Once the Portal is on the fresh
boot, the preparation applies the two patches and broadcasts the update check. The redirect is still
in place when the Portal asks for the update, and the PC serves the manifest and the firmware file.

The firmware file is not part of the project; the user provides it. The steps for running
the server and the revert are in the readme in the [ota-server](../../ota-server) folder.

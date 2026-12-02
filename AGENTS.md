# OpenPortal project notes

## APK certificate helper

`tools\ExtractApkCert.class` is intentionally committed so the launcher can read APK signing certificates with the bundled JRE. Do not delete it as a build artifact.

If `tools\ExtractApkCert.java` changes, rebuild the class before committing:

    javac --release 8 -cp <apksig jar> -d tools tools\ExtractApkCert.java

Build it for Java 8. The launcher runs the class with whichever Java it finds, and
Java 8 is the oldest it may use, so a class built for a newer Java would fail there.

`deps\` is not committed, so the jar has to come from somewhere already on the machine: `deps\apksig.jar` once the launcher has downloaded it, or an installed Android SDK's `build-tools\<version>\lib\apksigner.jar`.

Rebuilding needs a JDK. The bundled Java is a JRE and cannot compile.

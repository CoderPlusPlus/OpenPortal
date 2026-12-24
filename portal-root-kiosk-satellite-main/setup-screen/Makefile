include ../android-env.mk

BUILD := build
SRC := src/dev/portal/setupscreen/SetupActivity.java \
	src/dev/portal/setupscreen/BootReceiver.java \
	src/dev/portal/setupscreen/SetupApp.java \
	src/dev/portal/setupscreen/BeatReader.java
CLASSES := $(BUILD)/classes
CLASSES_JAR := $(BUILD)/setup-screen-classes.jar
DEX := $(BUILD)/classes.dex
UNSIGNED := $(BUILD)/portal-setup-screen-unsigned.apk
ALIGNED := $(BUILD)/portal-setup-screen-aligned.apk
APK := $(BUILD)/portal-setup-screen.apk

.PHONY: all clean
all: $(APK)

$(APK): $(UNSIGNED) $(KEYSTORE)
	$(BUILD_TOOLS)/zipalign -f 4 $(UNSIGNED) $(ALIGNED)
	$(BUILD_TOOLS)/apksigner sign --ks $(KEYSTORE) --ks-pass pass:android \
		--key-pass pass:android --out $(APK) $(ALIGNED)
	$(BUILD_TOOLS)/apksigner verify --verbose $(APK)

$(UNSIGNED): AndroidManifest.xml $(DEX)
	mkdir -p $(BUILD)
	$(BUILD_TOOLS)/aapt package -f -M AndroidManifest.xml \
		-I $(ANDROID_JAR) -F $(UNSIGNED)
	cd $(BUILD) && $(BUILD_TOOLS)/aapt add \
		portal-setup-screen-unsigned.apk classes.dex

$(DEX): $(SRC)
	rm -rf $(CLASSES)
	mkdir -p $(BUILD) $(CLASSES)
	javac -source 8 -target 8 -cp $(ANDROID_JAR) -d $(CLASSES) $(SRC)
	cd $(CLASSES) && jar cf ../setup-screen-classes.jar .
	$(BUILD_TOOLS)/d8 --min-api 28 --output $(BUILD) $(CLASSES_JAR)

$(KEYSTORE):
	mkdir -p $(dir $(KEYSTORE))
	keytool -genkeypair -keystore $(KEYSTORE) -storepass android \
		-alias androiddebugkey -keypass android \
		-dname "CN=Android Debug,O=Android,C=US" \
		-keyalg RSA -keysize 2048 -validity 10000
	chmod 0600 $(KEYSTORE)

clean:
	rm -rf $(BUILD)

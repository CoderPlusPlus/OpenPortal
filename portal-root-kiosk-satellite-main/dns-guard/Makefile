include ../android-env.mk

BUILD := build
SRC := src/dev/portal/dnsguard/DnsGuardService.java \
	src/dev/portal/dnsguard/MainActivity.java \
	src/dev/portal/dnsguard/BootReceiver.java
CLASSES := $(BUILD)/classes
CLASSES_JAR := $(BUILD)/dns-guard-classes.jar
DEX := $(BUILD)/classes.dex
UNSIGNED := $(BUILD)/portal-dnsguard-unsigned.apk
ALIGNED := $(BUILD)/portal-dnsguard-aligned.apk
APK := $(BUILD)/portal-dnsguard.apk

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
		portal-dnsguard-unsigned.apk classes.dex

$(DEX): $(SRC)
	mkdir -p $(BUILD) $(CLASSES)
	javac -source 8 -target 8 -cp $(ANDROID_JAR) -d $(CLASSES) $(SRC)
	cd $(CLASSES) && jar cf ../dns-guard-classes.jar .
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

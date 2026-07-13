#!/bin/bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$PROJECT_DIR/build"
APP_NAME="QNS"
APP_BUNDLE="$BUILD_DIR/$APP_NAME.app"
EXECUTABLE="$APP_BUNDLE/Contents/MacOS/$APP_NAME"
ENTITLEMENTS="$PROJECT_DIR/QNS/QNS.entitlements"

echo "=== Building $APP_NAME ==="
# Release: bump QNS/Info.plist CFBundleShortVersionString and CFBundleVersion first.
APP_VERSION="$(/usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' "$PROJECT_DIR/QNS/Info.plist" 2>/dev/null || echo '?')"
echo "Version: $APP_VERSION"

if [ -d "/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk" ]; then
    SDK="/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk"
    SWIFTC="/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/swiftc"
else
    SDK="$(xcrun --show-sdk-path)"
    SWIFTC="swiftc"
fi

rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR"

echo "Compiling..."
# utilities → models → services → views → app
SWIFT_FILES=(
    "$PROJECT_DIR/QNS/Utilities/AppLog.swift"
    "$PROJECT_DIR/QNS/Utilities/AppInfo.swift"
    "$PROJECT_DIR/QNS/Utilities/Constants.swift"
    "$PROJECT_DIR/QNS/Utilities/ProcessRunner.swift"
    "$PROJECT_DIR/QNS/Utilities/LocalNetworkInfo.swift"
    "$PROJECT_DIR/QNS/Utilities/ARPTable.swift"
    "$PROJECT_DIR/QNS/Utilities/MACAddressUtils.swift"
    "$PROJECT_DIR/QNS/Utilities/VendorLookup.swift"
    "$PROJECT_DIR/QNS/Utilities/HostnameHelpers.swift"
    "$PROJECT_DIR/QNS/Utilities/LocalizedLabels.swift"
    "$PROJECT_DIR/QNS/Utilities/ConcurrencyHelpers.swift"
    "$PROJECT_DIR/QNS/Models/ScanResult.swift"
    "$PROJECT_DIR/QNS/Models/ScanSession.swift"
    "$PROJECT_DIR/QNS/Services/NetworkScanner.swift"
    "$PROJECT_DIR/QNS/Services/NetworkScanner+Scan.swift"
    "$PROJECT_DIR/QNS/Services/NetworkScanner+HostDiscovery.swift"
    "$PROJECT_DIR/QNS/Services/NetworkScanner+ARP.swift"
    "$PROJECT_DIR/QNS/Services/NetworkScanner+SNMP.swift"
    "$PROJECT_DIR/QNS/Services/NetworkScanner+Hostname.swift"
    "$PROJECT_DIR/QNS/Services/NetworkScanner+HostnameResolve.swift"
    "$PROJECT_DIR/QNS/Services/NetworkScanner+LLMNR.swift"
    "$PROJECT_DIR/QNS/Services/NetworkScanner+Vendor.swift"
    "$PROJECT_DIR/QNS/Services/NetworkScanner+PortScan.swift"
    "$PROJECT_DIR/QNS/Services/NetworkScanner+MDNS.swift"
    "$PROJECT_DIR/QNS/Views/SessionModalStore.swift"
    "$PROJECT_DIR/QNS/Views/ToolbarButtonStyles.swift"
    "$PROJECT_DIR/QNS/Views/SessionInAppModalLayer.swift"
    "$PROJECT_DIR/QNS/Views/AppRootView.swift"
    "$PROJECT_DIR/QNS/Views/SessionSidebar.swift"
    "$PROJECT_DIR/QNS/Views/ContentView.swift"
    "$PROJECT_DIR/QNS/QNSApp.swift"
)

"$SWIFTC" \
    -target arm64-apple-macosx14.0 \
    -sdk "$SDK" \
    -framework SwiftUI \
    -framework AppKit \
    -framework Foundation \
    -framework Network \
    -framework SystemConfiguration \
    -framework UniformTypeIdentifiers \
    -parse-as-library \
    -O \
    -o "$BUILD_DIR/$APP_NAME" \
    "${SWIFT_FILES[@]}"

echo "Creating app bundle..."
mkdir -p "$APP_BUNDLE/Contents/MacOS"
mkdir -p "$APP_BUNDLE/Contents/Resources"

mv "$BUILD_DIR/$APP_NAME" "$EXECUTABLE"
cp "$PROJECT_DIR/QNS/Info.plist" "$APP_BUNDLE/Contents/Info.plist"
cp -R "$PROJECT_DIR/QNS/Assets.xcassets" "$APP_BUNDLE/Contents/Resources/Assets.xcassets"

# OUI vendor database (~1MB, offline-first lookups)
if [ -f "$PROJECT_DIR/QNS/Resources/oui.tsv" ]; then
    cp "$PROJECT_DIR/QNS/Resources/oui.tsv" "$APP_BUNDLE/Contents/Resources/oui.tsv"
    echo "Bundled oui.tsv ($(wc -c < "$PROJECT_DIR/QNS/Resources/oui.tsv") bytes)"
fi

# Localization
for lproj in en.lproj zh-Hans.lproj; do
    if [ -d "$PROJECT_DIR/QNS/$lproj" ]; then
        mkdir -p "$APP_BUNDLE/Contents/Resources/$lproj"
        cp "$PROJECT_DIR/QNS/$lproj/"*.strings "$APP_BUNDLE/Contents/Resources/$lproj/" 2>/dev/null || true
    fi
done

# App icon
echo "Building AppIcon.icns..."
ICONSET_DIR=$(mktemp -d)/AppIcon.iconset
mkdir -p "$ICONSET_DIR"
ICONSET_SRC="$PROJECT_DIR/QNS/Assets.xcassets/AppIcon.appiconset"
MISSING_ICONS=0
for f in icon_16x16.png icon_16x16@2x.png icon_32x32.png icon_32x32@2x.png \
         icon_128x128.png icon_128x128@2x.png icon_256x256.png icon_256x256@2x.png \
         icon_512x512.png icon_512x512@2x.png; do
    if [ -f "$ICONSET_SRC/$f" ]; then
        cp "$ICONSET_SRC/$f" "$ICONSET_DIR/$f"
    else
        echo "warning: missing icon $f" >&2
        MISSING_ICONS=1
    fi
done
if [ "$MISSING_ICONS" -eq 0 ]; then
    if ! iconutil -c icns "$ICONSET_DIR" -o "$APP_BUNDLE/Contents/Resources/AppIcon.icns"; then
        echo "error: iconutil failed to create AppIcon.icns" >&2
        rm -rf "$(dirname "$ICONSET_DIR")"
        exit 1
    fi
    echo "AppIcon.icns ready ($(wc -c < "$APP_BUNDLE/Contents/Resources/AppIcon.icns") bytes)"
else
    echo "error: incomplete AppIcon.appiconset; cannot build AppIcon.icns" >&2
    rm -rf "$(dirname "$ICONSET_DIR")"
    exit 1
fi
rm -rf "$(dirname "$ICONSET_DIR")"

# Ad-hoc sign WITHOUT entitlements.
# Attaching even app-sandbox=false / network entitlements can break Process→arp
# on some macOS builds (empty ARP table). Match PowerTop: plain ad-hoc sign.
if command -v codesign >/dev/null 2>&1; then
    codesign --force --deep --sign - "$APP_BUNDLE"
fi

ZIP_PATH="$BUILD_DIR/$APP_NAME.zip"
ditto -c -k --sequesterRsrc --keepParent "$APP_BUNDLE" "$ZIP_PATH"

echo "=== Build complete ==="
echo "App bundle: $APP_BUNDLE"
echo "Zip archive: $ZIP_PATH"
echo ""
echo "To run: open \"$APP_BUNDLE\""
echo "Or:     \"$EXECUTABLE\""

# Changelog

All notable changes to this project are documented here. This project follows
[Semantic Versioning](https://semver.org/). Releases before 3.0.1 are described in the
[GitHub releases](https://github.com/rushikeshpandit/react-native-root-jail-detect/releases).

## [3.0.2](https://github.com/rushikeshpandit/react-native-root-jail-detect/compare/v3.0.1...v3.0.2) (2026-12-31)

### Bug fixes

- **Android 11+: installed root-management apps were not found.** The system hides other
  packages unless the manifest lists them. The library manifest now declares the known root
  apps under `<queries>`; no extra permission is needed.
- **iOS: the jailbreak URL scheme check silently found nothing** unless the app declared the
  schemes in `LSApplicationQueriesSchemes`. The README now documents them, and an Expo config
  plugin adds them for you.
- **iOS apps running on an Apple silicon Mac could be reported as jailbroken**, because macOS
  ships `/bin/bash` and the SSH tools. The jailbreak file checks are skipped there.
- **iOS: added the missing privacy manifest.** The pod ships `PrivacyInfo.xcprivacy`, which
  declares the system boot time API. The restricted-path check uses `access()` instead of
  `stat()`, which is on Apple's required-reason API list.

### Action needed

- iOS: add the six URL schemes to your `Info.plist`, or add `react-native-root-jail-detect` to
  `plugins` in your Expo config. See
  [Installation](https://github.com/rushikeshpandit/react-native-root-jail-detect#installation).

### Behaviour changes to note

- Devices running Android 11 or later with a known root-management app installed are now
  reported as compromised.

### Build

- CI runs the Android, native C++ and iOS unit tests.
- The iOS example build works with Ruby 3.4, and the iOS watchdog tests no longer depend on a
  background-priority thread.

## [3.0.1](https://github.com/rushikeshpandit/react-native-root-jail-detect/compare/v3.0.0...v3.0.1) (2026-12-22)

### Bug fixes

- **Apps with "friday" in their name were reported as running Frida.** Frida markers were
  matched as plain substrings of whole paths, command lines and thread names, so an app such
  as `com.blackfriday.shop` could be flagged on every device. Markers now match file names
  and whole words only. The same applies to the `magisk` and `xposed` process keywords. A
  Frida gadget bundled inside the app is still detected.
- **iOS debug builds were reported as jailbroken while Xcode was attached.** With the
  watchdog in `TERMINATE` mode, this could kill the app during development.
- **An attached debugger on its own made `isDeviceCompromised()` return `true`** on Android
  and iOS, contrary to the documentation. Debuggers are now reported only by
  `isDebuggerAttached()` and `getDetectionReasons()`, and the watchdog still reacts to them.
- **The watchdog could kill a clean app when its own checks were slow.** The pause detector
  counted check time as a pause at short intervals. Only the sleep is timed now, and a pause
  is reported with its own reason:
  `"Execution paused longer than expected (possible debugger)"`. Before, the reasons list
  was empty.
- **Android: the watchdog spun in a tight loop when a check kept throwing.** It now sleeps
  between iterations and logs the error.

### Behaviour changes to note

- If your app relied on a debugger making `isDeviceCompromised()` return `true`, use
  `isDebuggerAttached()` instead.

### Build

- `yarn.lock` is committed and CI runs on the `master` branch.
- `package-lock.json` was removed (this is a Yarn project).

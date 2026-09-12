# C1 AOSP baseline: same-signer /data install shadows a /system/priv-app package (emulator, 2026-09-12)

Question: on stock AOSP (not GrapheneOS), does `adb install` of a same-package, same-signer APK
shadow a copy baked into /system/priv-app, and does the shadow keep the package's UID and
Android Keystore entries? This is the AOSP half of claim C1. Every command and its output
below is verbatim; nothing is inferred.

## Summary

- Device: AOSP emulator, `Android/sdk_phone64_x86_64/emu64x:14/UE1A.230829.036.A1/11228894:userdebug/test-keys`, `ro.build.type=userdebug`, `ro.debuggable=1`, image `system-images/android-34/default/x86_64` (no Google APIs), host `zed` (KVM).
- Baked: `supervisor.apk` (sha256 `aa603313…`, signer `d623fd46…`) at `/system/priv-app/com.edgetee.supervisor/base.apk` via `adb remount` (overlayfs) plus `privapp-permissions-edgetee.xml`. No boot loop; `PACKAGE_USAGE_STATS: granted=true`. Baseline `codePath=/system/priv-app/com.edgetee.supervisor`, `flags=[ SYSTEM HAS_CODE ALLOW_CLEAR_USER_DATA ]`, `PRIVILEGED`, `appId=10145`.
- Shadow (`shadow.apk`, sha256 `a4791943…`): same package, same signer `d623fd46…`, same `versionCode=0` (NOT higher), differs only by an added `C1_SHADOW_MARKER.txt`. `adb install -r shadow.apk` -> `Success`.
- After: `codePath=/data/app/~~LIsuDerJ5Xw1MeSSa3zokw==/com.edgetee.supervisor-mjBMs3NxJkw4VZ3Pch_RBg==`, `flags=[ SYSTEM HAS_CODE ALLOW_CLEAR_USER_DATA UPDATED_SYSTEM_APP ]`, still `PRIVILEGED`, `appId=10145` unchanged; the /system copy is listed under "Hidden system packages". The running process (`u0_a145`) loads the /data base.apk, whose sha256 equals shadow.apk and contains the marker.
- Control (`shadow-othersigner.apk`, fresh RSA key, signer `8541f1da…`): `INSTALL_FAILED_UPDATE_INCOMPATIBLE: Existing package com.edgetee.supervisor signatures do not match newer version; ignoring!`. codePath unchanged.
- Keystore continuity: the supervisor mints its `edgetee-sup-node` key lazily inside the SIGN path (which fetches the on-chain policy first) with `setIsStrongBoxBacked(true)`; the emulator has no StrongBox feature (`pm list features` shows only `android.hardware.hardware_keystore=300` and `app_attest_key`), and `am start` of MainActivity started SupervisorService without touching the keystore (no crash, no key row). So the app itself created no key. Instead a probe key was generated under the app's uid with `su 10145 keystore_cli_v2 generate --name=c1-probe-baseline` (keystore2 row `domain=0 namespace=10145`). After the shadow install the same row exists, `keystore_cli_v2 list` as uid 10145 still shows it, and `sign-verify` returns `Verify: OK`. Continuity of the app's real node key is therefore shown only via same-UID keystore namespace, not via the app's own StrongBox key.
- Revert: `pm uninstall com.edgetee.supervisor` -> `Success`; `pm path` back to `/system/priv-app/com.edgetee.supervisor/base.apk`, `UPDATED_SYSTEM_APP` cleared, `appId=10145`, keystore row still present, `/data/app` has no supervisor dir. Emulator stopped with `adb emu kill`.
- Not as expected / notes: (1) `adb remount` on first try reported `Failed to allocate scratch on /data, fallback to use free space on super` and required a reboot; second `adb remount` after reboot succeeded cleanly. (2) The same-version (`versionCode=0` == `0`) replace succeeded with `adb install -r`; a higher version was not needed. (3) The emulator's /data already had unrelated `com.edgetee.loader` (uid 10141) and `com.edgetee.secretary` (uid 10142) from prior work on zed; untouched. (4) Timing: emulator boot 48.6 s cold, ~20 s per reboot; the whole run took ~10 min.

## Laptop side: APK inspection and shadow build

Paths: `P=/home/amiller/projects/dstack/edge-tee/pixel-attest`, `BT=$P/app/build-tools/sdk/build-tools/34.0.0`.

```
$ $BT/aapt2 dump badging $P/supervisor/build/supervisor.apk | grep -E "^package|native-code|sdkVersion|launchable|uses-permission"
package: name='com.edgetee.supervisor' versionCode='' versionName='' platformBuildVersionName='14' platformBuildVersionCode='34' compileSdkVersion='34' compileSdkVersionCodename='14'
sdkVersion:'28'
uses-permission: name='android.permission.INTERNET'
uses-permission: name='android.permission.FOREGROUND_SERVICE'
uses-permission: name='android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION'
uses-permission: name='android.permission.POST_NOTIFICATIONS'
uses-permission: name='android.permission.PACKAGE_USAGE_STATS'
uses-permission: name='android.permission.QUERY_ALL_PACKAGES'
launchable-activity: name='com.edgetee.supervisor.MainActivity'  label='' icon=''
$ unzip -l $P/supervisor/build/supervisor.apk | grep -E "lib/|\.so"
(no output: no native libraries)
$ $BT/apksigner verify --print-certs $P/supervisor/build/supervisor.apk
Signer #1 certificate DN: CN=Android Debug, O=Android, C=US
Signer #1 certificate SHA-256 digest: d623fd464d931aa67e9e7af548e17914c189e916a452dce0bf7b26c1a387f224
Signer #1 certificate SHA-1 digest: e19143849f6ec3cbc56982951a4be98402b6bfb7
Signer #1 certificate MD5 digest: 8368a338bc8892464bcec118d152dced

$ cp $P/supervisor/build/supervisor.apk shadow-unsigned.apk
$ echo "C1 shadow marker $(date -u +%FT%TZ)" > C1_SHADOW_MARKER.txt
$ zip -j shadow-unsigned.apk C1_SHADOW_MARKER.txt
  adding: C1_SHADOW_MARKER.txt (stored 0%)
$ zip -d shadow-unsigned.apk 'META-INF/*'
deleting: META-INF/ANDROIDD.SF
deleting: META-INF/ANDROIDD.RSA
deleting: META-INF/MANIFEST.MF
$ $BT/zipalign -f 4 shadow-unsigned.apk shadow-aligned.apk
$ $BT/apksigner sign --ks $P/app/keystore/debug.keystore --ks-pass pass:android --key-pass pass:android --ks-key-alias androiddebugkey --out shadow.apk shadow-aligned.apk
$ $BT/apksigner verify --print-certs shadow.apk
Signer #1 certificate DN: CN=Android Debug, O=Android, C=US
Signer #1 certificate SHA-256 digest: d623fd464d931aa67e9e7af548e17914c189e916a452dce0bf7b26c1a387f224
Signer #1 certificate SHA-1 digest: e19143849f6ec3cbc56982951a4be98402b6bfb7
Signer #1 certificate MD5 digest: 8368a338bc8892464bcec118d152dced
$ keytool -genkeypair -keystore other.keystore -storepass otherpass -keypass otherpass -alias otherkey -keyalg RSA -keysize 2048 -validity 3650 -dname "CN=Other Signer, O=C1 Control, C=US"
Generating 2,048 bit RSA key pair and self-signed certificate (SHA384withRSA) with a validity of 3,650 days
	for: CN=Other Signer, O=C1 Control, C=US
$ $BT/apksigner sign --ks other.keystore --ks-pass pass:otherpass --key-pass pass:otherpass --ks-key-alias otherkey --out shadow-othersigner.apk shadow-aligned.apk
$ $BT/apksigner verify --print-certs shadow-othersigner.apk
Signer #1 certificate DN: CN=Other Signer, O=C1 Control, C=US
Signer #1 certificate SHA-256 digest: 8541f1da97fb2772e2a89622e1d5a05e76426a4840311bb405b6c7f49bd5524f
Signer #1 certificate SHA-1 digest: 65684e1f808b6291ade49941c3256f87151849fb
Signer #1 certificate MD5 digest: dfa94906a5d38898e48e6d75dc7c6222
$ unzip -l shadow.apk | grep -E "MARKER|META-INF"
       38  2026-09-12 16:30   C1_SHADOW_MARKER.txt
      682  2026-09-12 16:30   META-INF/ANDROIDD.SF
     1221  2026-09-12 16:30   META-INF/ANDROIDD.RSA
      555  2026-09-12 16:30   META-INF/MANIFEST.MF
$ scp supervisor.apk debug.keystore privapp-permissions-edgetee.xml shadow.apk shadow-othersigner.apk zed:~/c1-shadow/
$ ssh zed 'sha256sum ~/c1-shadow/*.apk'
a4791943f092a133d510ac8d676dbbaf020614d28edb496359dc9f7ebad568ff  /home/amiller/c1-shadow/shadow.apk
d2e8e5a15a6a86526960430c5b6b3de2d7cc655fbdeeb6d4aaf4ccf417f49f35  /home/amiller/c1-shadow/shadow-othersigner.apk
aa603313e12b56080ae6af3b48e4656498b27981299763f7dda3376e68a57967  /home/amiller/c1-shadow/supervisor.apk
```

## Emulator start (zed)

```
$ cd ~/c1-shadow && nohup ~/Android/Sdk/emulator/emulator -avd headless -no-window -no-audio -writable-system -no-snapshot -gpu swiftshader_indirect > ~/c1-shadow/emu.log 2>&1 &
$ tail -8 ~/c1-shadow/emu.log
INFO         | Successfully initialized netsim WiFi
INFO         | Activated packet streamer for bluetooth emulation
INFO         | Setting display: 0 configuration to: 1080x2400, dpi: 420x420 
INFO         | setDisplayActiveConfig: id:0, 1080x2400
INFO         | emulatorSetupEnvironment: Environment scene is not required
USER_INFO    | Emulator is performing a full startup. This may take upto two minutes, or more.
INFO         | Boot completed in 48621 ms
INFO         | Increasing screen off timeout, logcat buffer size to 2M.
$ adb devices
List of devices attached
emulator-5554	device
```

## Full command log on zed (verbatim, in execution order)

Every command below was run on zed via `~/c1-shadow/run.sh`, which echoes `$ <cmd>`, the combined stdout+stderr, and `[exit N]`. `adb` = `~/Android/Sdk/platform-tools/adb`. Steps in order: 1 build props, 2 root/remount (+reboot), 3 bake + reboot, 4 baseline, 8a start app + keystore probe (before shadow), 6 same-signer install, 7 other-signer control, 8b post-install checks, 9 revert + kill.

```

$ adb wait-for-device
[exit 0]

$ adb shell getprop sys.boot_completed
1
[exit 0]

$ adb shell getprop ro.build.type
userdebug
[exit 0]

$ adb shell getprop ro.debuggable
1
[exit 0]

$ adb shell getprop ro.build.fingerprint
Android/sdk_phone64_x86_64/emu64x:14/UE1A.230829.036.A1/11228894:userdebug/test-keys
[exit 0]

$ adb shell getprop ro.build.version.release
14
[exit 0]

$ adb root
restarting adbd as root
[exit 0]

$ adb wait-for-device
[exit 0]

$ adb remount
Successfully disabled verity
virtual bool android::fiemap::ImageManagerBinder::MapImageDevice(const std::string &, const std::chrono::milliseconds &, std::string *) binder returned: Failed to map
[libfs_mgr] could not map scratch image
Failed to allocate scratch on /data, fallback to use free space on super
Using overlayfs for /system
Using overlayfs for /vendor
Using overlayfs for /product
Using overlayfs for /system_dlkm
Using overlayfs for /system_ext
Verity disabled; overlayfs enabled.
Now reboot your device for settings to take effect
[exit 0]

$ adb reboot
[exit 0]

$ adb wait-for-device
[exit 0]

$ for i in $(seq 1 48); do b=$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d "\r"); [ "$b" = 1 ] && { echo boot_completed after ~$((i*5))s; break; }; sleep 5; done; adb shell getprop sys.boot_completed
boot_completed after ~20s
1
[exit 0]

$ adb root
restarting adbd as root
[exit 0]

$ adb wait-for-device
[exit 0]

$ adb remount
Successfully disabled verity
Remounted /system as RW
Remounted /vendor as RW
Remounted /product as RW
Remounted /system_dlkm as RW
Remounted /system_ext as RW
Remount succeeded
[exit 0]

$ adb shell mount | grep -E " /system "
overlay on /system type overlay (rw,seclabel,noatime,lowerdir=/system,upperdir=/mnt/scratch/overlay/system/upper,workdir=/mnt/scratch/overlay/system/work,userxattr,override_creds=off)
[exit 0]

$ adb shell mkdir -p /system/priv-app/com.edgetee.supervisor
[exit 0]

$ adb push supervisor.apk /system/priv-app/com.edgetee.supervisor/base.apk
supervisor.apk: 1 file pushed, 0 skipped. 150.3 MB/s (725521 bytes in 0.005s)
[exit 0]

$ adb push privapp-permissions-edgetee.xml /system/etc/permissions/
privapp-permissions-edgetee.xml: 1 file pushed, 0 skipped. 5.4 MB/s (461 bytes in 0.000s)
[exit 0]

$ adb shell chmod 644 /system/priv-app/com.edgetee.supervisor/base.apk /system/etc/permissions/privapp-permissions-edgetee.xml
[exit 0]

$ adb shell chmod 755 /system/priv-app/com.edgetee.supervisor
[exit 0]

$ adb shell ls -lZ /system/priv-app/com.edgetee.supervisor/ /system/etc/permissions/privapp-permissions-edgetee.xml
-rw-r--r-- 1 root root u:object_r:system_file:s0   461 2026-09-12 15:30 /system/etc/permissions/privapp-permissions-edgetee.xml

/system/priv-app/com.edgetee.supervisor:
total 712
-rw-r--r-- 1 root root u:object_r:system_file:s0  725521 2026-09-12 15:30 base.apk
[exit 0]

$ adb reboot
[exit 0]

$ adb wait-for-device
[exit 0]

$ for i in $(seq 1 48); do b=$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d "\r"); [ "$b" = 1 ] && { echo boot_completed after ~$((i*5))s; break; }; sleep 5; done; adb shell getprop sys.boot_completed
boot_completed after ~20s
1
[exit 0]

$ adb shell pm path com.edgetee.supervisor
package:/system/priv-app/com.edgetee.supervisor/base.apk
[exit 0]

$ adb shell pm list packages -s | grep edgetee
package:com.edgetee.supervisor
[exit 0]

$ adb shell dumpsys package com.edgetee.supervisor | grep -E "codePath|versionCode|flags=|privateFlags|userId=|signatures|Package \["
  Package [com.edgetee.supervisor] (8d7e603):
    codePath=/system/priv-app/com.edgetee.supervisor
    versionCode=0 minSdk=28 targetSdk=34
    flags=[ SYSTEM HAS_CODE ALLOW_CLEAR_USER_DATA ]
    privateFlags=[ PRIVATE_FLAG_ACTIVITIES_RESIZE_MODE_RESIZEABLE_VIA_SDK_VERSION ALLOW_AUDIO_PLAYBACK_CAPTURE PRIVILEGED PRIVATE_FLAG_ALLOW_NATIVE_HEAP_POINTER_TAGGING ]
    signatures=PackageSignatures{8ad3bb9 version:3, signatures:[69c45331], past signatures:[]}
[exit 0]

$ adb shell ls -lZ /system/priv-app/com.edgetee.supervisor/
total 712
-rw-r--r-- 1 root root u:object_r:system_file:s0  725521 2026-09-12 15:30 base.apk
[exit 0]

$ adb shell pm list packages -U | grep edgetee
package:com.edgetee.loader uid:10141
package:com.edgetee.secretary uid:10142
package:com.edgetee.supervisor uid:10145
[exit 0]

$ adb shell dumpsys package com.edgetee.supervisor | grep -iE "appId|uid=|userId"
    appId=10145
    installerPackageUid=-1
[exit 0]

$ adb shell dumpsys package com.edgetee.supervisor | grep -E -A8 "install permissions|runtime permissions"
    install permissions:
      android.permission.FOREGROUND_SERVICE: granted=true
      android.permission.INTERNET: granted=true
      android.permission.PACKAGE_USAGE_STATS: granted=true
      android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION: granted=true
      android.permission.QUERY_ALL_PACKAGES: granted=true
    User 0: ceDataInode=311907 installed=true hidden=false suspended=false distractionFlags=0 stopped=true notLaunched=false enabled=0 instant=false virtual=false
      installReason=0
      firstInstallTime=2026-09-12 15:30:55
--
      runtime permissions:
        android.permission.POST_NOTIFICATIONS: granted=false

Queries:
  system apps queryable: false
  queries via forceQueryable:
  queries via package name:
  queries via component:
    com.android.settings.intelligence:
[exit 0]

$ adb logcat -c
[exit 0]

$ adb shell am start -n com.edgetee.supervisor/.MainActivity
Starting: Intent { cmp=com.edgetee.supervisor/.MainActivity }
[exit 0]

$ sleep 6; adb shell pidof com.edgetee.supervisor; adb shell dumpsys activity services com.edgetee.supervisor | grep -E "ServiceRecord|app=" 
2051
  * ServiceRecord{555d51d u0 com.edgetee.supervisor/.SupervisorService}
    app=ProcessRecord{20a7471 2051:com.edgetee.supervisor/u0a145}
[exit 0]

$ adb logcat -d | grep -E "edgetee|supervisor|AndroidRuntime|keystore|Keystore" | grep -v -E "^--------" | head -60
09-12 15:35:11.873   525   585 V SplashScreenExceptionList: SplashScreen checking exception for package com.edgetee.supervisor (target sdk:34) -> false
09-12 15:35:11.874   525   585 I ActivityTaskManager: START u0 {flg=0x10000000 cmp=com.edgetee.supervisor/.MainActivity} with LAUNCH_MULTIPLE from uid 2000 (BAL_ALLOW_PERMISSION) result code=0
09-12 15:35:11.875   733   765 V WindowManagerShell: Transition requested: android.os.BinderProxy@eab4312 TransitionRequestInfo { type = OPEN, triggerTask = TaskInfo{userId=0 taskId=42 displayId=0 isRunning=true baseIntent=Intent { flg=0x10000000 cmp=com.edgetee.supervisor/.MainActivity } baseActivity=ComponentInfo{com.edgetee.supervisor/com.edgetee.supervisor.MainActivity} topActivity=ComponentInfo{com.edgetee.supervisor/com.edgetee.supervisor.MainActivity} origActivity=null realActivity=ComponentInfo{com.edgetee.supervisor/com.edgetee.supervisor.MainActivity} numActivities=1 lastActiveTime=43534 supportsMultiWindow=true resizeMode=1 isResizeable=true minWidth=-1 minHeight=-1 defaultMinSize=220 token=WCT{android.window.IWindowContainerToken$Stub$Proxy@528226a} topActivityType=1 pictureInPictureParams=null shouldDockBigOverlays=false launchIntoPipHostTaskId=-1 lastParentTaskIdBeforePip=-1 displayCutoutSafeInsets=Rect(0, 132 - 0, 0) topActivityInfo=ActivityInfo{48f235b com.edgetee.supervisor.MainActivity} launchCookies=[] positionInParent=Point(0, 0) parentTaskId=-1 isFocused=false isVisible=false isVisibleRequested=false isSleeping=false topActivityInSizeCompat=false topActivityEligibleForLetterboxEducation= false topActivityLetterboxed= false isFromDoubleTap= false topActivityLetterboxVerticalPosition= -1 topActivityLetterboxHorizontalPosition= -1 topActivityLetterboxWidth=-1 topActivityLetterboxHeight=-1 locusId=null displayAreaFeatureId=1 cameraCompatControlState=hidden}, remoteTransition = null, displayChange = null }
09-12 15:35:11.917   525   585 D CoreBackPreview: Window{3074c30 u0 Splash Screen com.edgetee.supervisor}: Setting back callback OnBackInvokedCallbackInfo{mCallback=android.window.IOnBackInvokedCallback$Stub$Proxy@a9045cf, mPriority=0, mIsAnimationCallback=false}
09-12 15:35:11.940   525   554 I ActivityManager: Start proc 2051:com.edgetee.supervisor/u0a145 for next-top-activity {com.edgetee.supervisor/com.edgetee.supervisor.MainActivity}
09-12 15:35:11.967  2051  2051 I etee.supervisor: Using CollectorTypeCC GC.
09-12 15:35:11.968  2051  2051 W etee.supervisor: Unexpected CPU variant for x86: x86_64.
09-12 15:35:11.968  2051  2051 W etee.supervisor: Known variants: atom, sandybridge, silvermont, goldmont, goldmont-plus, tremont, kabylake, default
09-12 15:35:11.979  2051  2051 E etee.supervisor: Not starting debugger since process cannot load the jdwp agent.
09-12 15:35:11.992  2051  2051 W ziparchive: Unable to open '/system/priv-app/com.edgetee.supervisor/base.dm': No such file or directory
09-12 15:35:11.992  2051  2051 W ziparchive: Unable to open '/system/priv-app/com.edgetee.supervisor/base.dm': No such file or directory
09-12 15:35:12.000  2051  2051 D nativeloader: Configuring clns-shared-6 for other apk /system/priv-app/com.edgetee.supervisor/base.apk. target_sdk_version=34, uses_libraries=, library_path=/system/priv-app/com.edgetee.supervisor/lib/x86_64:/system/lib64:/system_ext/lib64, permitted_path=/data:/mnt/expand:/data/user/0/com.edgetee.supervisor:/system/priv-app/com.edgetee.supervisor:/system/lib64:/system_ext/lib64
09-12 15:35:12.005  2051  2051 V GraphicsEnvironment: ANGLE GameManagerService for com.edgetee.supervisor: false
09-12 15:35:12.005  2051  2051 V GraphicsEnvironment: com.edgetee.supervisor is not listed in per-application setting
09-12 15:35:12.078   525   542 V WindowManager: Sent Transition #6 createdAt=09-12 15:35:11.870 via request=TransitionRequestInfo { type = OPEN, triggerTask = TaskInfo{userId=0 taskId=42 displayId=0 isRunning=true baseIntent=Intent { flg=0x10000000 cmp=com.edgetee.supervisor/.MainActivity } baseActivity=ComponentInfo{com.edgetee.supervisor/com.edgetee.supervisor.MainActivity} topActivity=ComponentInfo{com.edgetee.supervisor/com.edgetee.supervisor.MainActivity} origActivity=null realActivity=ComponentInfo{com.edgetee.supervisor/com.edgetee.supervisor.MainActivity} numActivities=1 lastActiveTime=43534 supportsMultiWindow=true resizeMode=1 isResizeable=true minWidth=-1 minHeight=-1 defaultMinSize=220 token=WCT{RemoteToken{b73f38c Task{b94a1e7 #42 type=standard A=10145:com.edgetee.supervisor}}} topActivityType=1 pictureInPictureParams=null shouldDockBigOverlays=false launchIntoPipHostTaskId=-1 lastParentTaskIdBeforePip=-1 displayCutoutSafeInsets=Rect(0, 132 - 0, 0) topActivityInfo=ActivityInfo{edb8ad5 com.edgetee.supervisor.MainActivity} launchCookies=[] positionInParent=Point(0, 0) parentTaskId=-1 isFocused=false isVisible=false isVisibleRequested=false isSleeping=false topActivityInSizeCompat=false topActivityEligibleForLetterboxEducation= false topActivityLetterboxed= false isFromDoubleTap= false topActivityLetterboxVerticalPosition= -1 topActivityLetterboxHorizontalPosition= -1 topActivityLetterboxWidth=-1 topActivityLetterboxHeight=-1 locusId=null displayAreaFeatureId=1 cameraCompatControlState=hidden}, remoteTransition = null, displayChange = null }
09-12 15:35:12.081   525   538 W InputManager-JNI: Input channel object '3074c30 Splash Screen com.edgetee.supervisor (client)' was disposed without first being removed with the input manager!
[exit 0]

$ adb shell ls -la /data/misc/keystore/
ls: /data/misc/keystore/: Permission denied
[exit 1]

$ adb shell which sqlite3
/system/bin/sqlite3
[exit 0]

$ adb root
restarting adbd as root
[exit 0]

$ adb wait-for-device
[exit 0]

$ adb shell ls -la /data/misc/keystore/
total 116
drwx------  2 keystore keystore  4096 2026-07-23 09:41 .
drwxrwx--t 67 system   misc      4096 2026-07-22 13:45 ..
-rw-------  1 keystore keystore 86016 2026-07-23 09:41 persistent.sqlite
-rw-------  1 keystore keystore 16384 2026-07-18 18:36 vpnprofilestore.sqlite
[exit 0]

$ adb shell sqlite3 /data/misc/keystore/persistent.sqlite ".tables"
blobentry     grant         keymetadata   version     
blobmetadata  keyentry      keyparameter
[exit 0]

$ adb shell sqlite3 -header /data/misc/keystore/persistent.sqlite "select id,key_type,domain,namespace,alias,state,km_uuid from keyentry where namespace=10145 or alias like \"%edgetee%\";"
Error: in prepare, incomplete input
[exit 1]

$ adb logcat -d | grep -E "^.{19}[0-9 ]+2051 " | grep -vE "GraphicsEnvironment|nativeloader|ziparchive|CollectorType|CPU variant|Known variants|jdwp" | head -40
09-12 15:35:11.989  2051  2051 D CompatibilityChangeReporter: Compat change id reported: 171979766; UID 10145; state: ENABLED
09-12 15:35:11.989  2051  2051 D CompatibilityChangeReporter: Compat change id reported: 242716250; UID 10145; state: ENABLED
09-12 15:35:12.032  2051  2070 D libEGL  : loaded /vendor/lib64/egl/libEGL_emulation.so
09-12 15:35:12.034  2051  2051 D CompatibilityChangeReporter: Compat change id reported: 210923482; UID 10145; state: ENABLED
09-12 15:35:12.034  2051  2070 D libEGL  : loaded /vendor/lib64/egl/libGLESv1_CM_emulation.so
09-12 15:35:12.036  2051  2070 D libEGL  : loaded /vendor/lib64/egl/libGLESv2_emulation.so
[exit 0]

$ adb shell ls -la /data/data/com.edgetee.supervisor/ /data/data/com.edgetee.supervisor/files/ 2>&1
/data/data/com.edgetee.supervisor:
total 48
drwx------   5 u0_a145 u0_a145        4096 2026-09-12 15:35 .
drwxrwx--x 177 system  system        12288 2026-09-12 15:34 ..
drwxrws--x   2 u0_a145 u0_a145_cache  4096 2026-09-12 15:34 cache
drwxrws--x   2 u0_a145 u0_a145_cache  4096 2026-09-12 15:34 code_cache
drwxrwx--x   2 u0_a145 u0_a145        4096 2026-09-12 15:35 files

/data/data/com.edgetee.supervisor/files:
total 16
drwxrwx--x 2 u0_a145 u0_a145 4096 2026-09-12 15:35 .
drwx------ 5 u0_a145 u0_a145 4096 2026-09-12 15:35 ..
[exit 0]

$ adb shell "sqlite3 -header /data/misc/keystore/persistent.sqlite \"select id,key_type,domain,namespace,alias,state,km_uuid from keyentry where namespace=10145 or alias like '%edgetee%';\""
[exit 0]

$ adb shell "sqlite3 -header /data/misc/keystore/persistent.sqlite \"select domain,namespace,alias,state from keyentry where domain=0 order by namespace;\""
domain|namespace|alias|state
0|1001|PinStorage_longTerm_always_key|1
0|1017|boot_level_key|1
0|10141|loader_kdf_root|1
0|10141|wk_fe714b86c4e4f7dd0c9ac4e87e13e0b3ccb7db1ddfdfe5cb1fde25086421aca3|1
0|10144|_androidx_security_master_key_|1
[exit 0]

$ adb shell which keystore_cli_v2 su
/system/bin/keystore_cli_v2
/system/xbin/su
[exit 0]

$ adb shell getprop ro.hardware.keystore ; adb shell getprop ro.hardware.keystore_desede; adb shell pm list features | grep -iE "strongbox|keystore"


feature:android.hardware.hardware_keystore=300
feature:android.hardware.keystore.app_attest_key
[exit 0]

$ adb shell keystore_cli_v2 2>&1 | head -30
Usage: keystore_client_v2 <command> [options]
Commands: brillo-platform-test [--prefix=<test_name_prefix>] [--test_for_0_3]
          list-brillo-tests
          add-entropy --input=<entropy> [--seclevel=software|strongbox|tee(default)]
          generate --name=<key_name> [--seclevel=software|strongbox|tee(default)]
          get-chars --name=<key_name>
          export --name=<key_name>
          delete --name=<key_name>
          delete-all
          exists --name=<key_name>
          list [--prefix=<key_name_prefix>]
          list-apps-with-keys
          sign-verify --name=<key_name>
          [en|de]crypt --name=<key_name> --in=<file> --out=<file>
                       [--seclevel=software|strongbox|tee(default)]
          confirmation --prompt_text=<PromptText> --extra_data=<hex>
                       --locale=<locale> [--ui_options=<list_of_ints>]
                       --cancel_after=<seconds>
[exit 0]

$ adb shell su 10145 keystore_cli_v2 generate --name=c1-probe-baseline --size=2048
GenerateKey: success
Hardware:
Software:
ALGORITHM
KEY_SIZE
RSA_PUBLIC_EXPONENT
PURPOSE
PURPOSE
DIGEST
DIGEST
DIGEST
DIGEST
PADDING
PADDING
NO_AUTH_REQUIRED
ORIGIN
OS_VERSION
OS_PATCHLEVEL
VENDOR_PATCHLEVEL
BOOT_PATCHLEVEL
CREATION_DATETIME
USER_ID
[exit 0]

$ adb shell su 10145 keystore_cli_v2 list
Keys:
  c1-probe-baseline
[exit 0]

$ adb shell "sqlite3 -header /data/misc/keystore/persistent.sqlite \"select id,key_type,domain,namespace,alias,state,km_uuid from keyentry where namespace=10145;\""
id|key_type|domain|namespace|alias|state|km_uuid
9011637298169578978|0|0|10145|c1-probe-baseline|1|
[exit 0]

$ adb unroot
restarting adbd as non root
[exit 0]

$ adb wait-for-device
[exit 0]

$ adb shell id
uid=2000(shell) gid=2000(shell) groups=2000(shell),1004(input),1007(log),1011(adb),1015(sdcard_rw),1028(sdcard_r),1078(ext_data_rw),1079(ext_obb_rw),3001(net_bt_admin),3002(net_bt),3003(inet),3006(net_bw_stats),3009(readproc),3011(uhid),3012(readtracefs) context=u:r:shell:s0
[exit 0]

$ adb install -r shadow.apk
Performing Streamed Install
Success
[exit 0]

$ adb shell pm path com.edgetee.supervisor
package:/data/app/~~LIsuDerJ5Xw1MeSSa3zokw==/com.edgetee.supervisor-mjBMs3NxJkw4VZ3Pch_RBg==/base.apk
[exit 0]

$ adb shell dumpsys package com.edgetee.supervisor | grep -E "Package \[|codePath|resourcePath|versionCode|flags=|privateFlags|appId|updated|signatures|Hidden system packages"
  Package [com.edgetee.supervisor] (e1a6f80):
    appId=10145
    codePath=/data/app/~~LIsuDerJ5Xw1MeSSa3zokw==/com.edgetee.supervisor-mjBMs3NxJkw4VZ3Pch_RBg==
    resourcePath=/data/app/~~LIsuDerJ5Xw1MeSSa3zokw==/com.edgetee.supervisor-mjBMs3NxJkw4VZ3Pch_RBg==
    versionCode=0 minSdk=28 targetSdk=34
    flags=[ SYSTEM HAS_CODE ALLOW_CLEAR_USER_DATA UPDATED_SYSTEM_APP ]
    privateFlags=[ PRIVATE_FLAG_ACTIVITIES_RESIZE_MODE_RESIZEABLE_VIA_SDK_VERSION ALLOW_AUDIO_PLAYBACK_CAPTURE PRIVILEGED PRIVATE_FLAG_ALLOW_NATIVE_HEAP_POINTER_TAGGING ]
    signatures=PackageSignatures{8ad3bb9 version:3, signatures:[69c45331], past signatures:[]}
        android.permission.POST_NOTIFICATIONS: granted=false, flags=[ USER_SENSITIVE_WHEN_GRANTED|USER_SENSITIVE_WHEN_DENIED]
Hidden system packages:
  Package [com.edgetee.supervisor] (2c6d1fe):
    appId=10145
    codePath=/system/priv-app/com.edgetee.supervisor
    resourcePath=/system/priv-app/com.edgetee.supervisor
    versionCode=0 minSdk=28 targetSdk=34
    flags=[ SYSTEM HAS_CODE ALLOW_CLEAR_USER_DATA ]
    privateFlags=[ PRIVATE_FLAG_ACTIVITIES_RESIZE_MODE_RESIZEABLE_VIA_SDK_VERSION ALLOW_AUDIO_PLAYBACK_CAPTURE PRIVILEGED PRIVATE_FLAG_ALLOW_NATIVE_HEAP_POINTER_TAGGING ]
    signatures=PackageSignatures{8ad3bb9 version:3, signatures:[69c45331], past signatures:[]}
        android.permission.POST_NOTIFICATIONS: granted=false, flags=[ USER_SENSITIVE_WHEN_GRANTED|USER_SENSITIVE_WHEN_DENIED]
[exit 0]

$ adb shell dumpsys package com.edgetee.supervisor | sed -n "/Hidden system packages/,/^$/p" | grep -E "Package \[|codePath|flags=|privateFlags|appId"
  Package [com.edgetee.supervisor] (2c6d1fe):
    appId=10145
    codePath=/system/priv-app/com.edgetee.supervisor
    flags=[ SYSTEM HAS_CODE ALLOW_CLEAR_USER_DATA ]
    privateFlags=[ PRIVATE_FLAG_ACTIVITIES_RESIZE_MODE_RESIZEABLE_VIA_SDK_VERSION ALLOW_AUDIO_PLAYBACK_CAPTURE PRIVILEGED PRIVATE_FLAG_ALLOW_NATIVE_HEAP_POINTER_TAGGING ]
        android.permission.POST_NOTIFICATIONS: granted=false, flags=[ USER_SENSITIVE_WHEN_GRANTED|USER_SENSITIVE_WHEN_DENIED]
[exit 0]

$ adb shell pm list packages -U | grep supervisor
package:com.edgetee.supervisor uid:10145
[exit 0]

$ adb shell pm list packages -s | grep supervisor
package:com.edgetee.supervisor
[exit 0]

$ adb install -r shadow-othersigner.apk
Performing Streamed Install
adb: failed to install shadow-othersigner.apk: Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE: Existing package com.edgetee.supervisor signatures do not match newer version; ignoring!]

[exit 1]

$ adb shell pm path com.edgetee.supervisor
package:/data/app/~~LIsuDerJ5Xw1MeSSa3zokw==/com.edgetee.supervisor-mjBMs3NxJkw4VZ3Pch_RBg==/base.apk
[exit 0]

$ adb logcat -c; adb shell am force-stop com.edgetee.supervisor; adb shell am start -n com.edgetee.supervisor/.MainActivity
Starting: Intent { cmp=com.edgetee.supervisor/.MainActivity }
[exit 0]

$ sleep 5; adb shell ps -A | grep edgetee.supervisor
u0_a145       2253   339   13600676 102784 0                   0 S com.edgetee.supervisor
[exit 0]

$ adb logcat -d | grep -E "Start proc .*edgetee.supervisor|nativeloader.*edgetee.supervisor|AndroidRuntime|FATAL" | cut -c1-260
09-12 15:37:01.422   525   554 I ActivityManager: Start proc 2253:com.edgetee.supervisor/u0a145 for next-top-activity {com.edgetee.supervisor/com.edgetee.supervisor.MainActivity}
09-12 15:37:01.844  2253  2253 D nativeloader: Configuring clns-6 for other apk /data/app/~~LIsuDerJ5Xw1MeSSa3zokw==/com.edgetee.supervisor-mjBMs3NxJkw4VZ3Pch_RBg==/base.apk. target_sdk_version=34, uses_libraries=, library_path=/data/app/~~LIsuDerJ5Xw1MeSSa3zo
[exit 0]

$ adb pull $(adb shell pm path com.edgetee.supervisor | sed s/^package://) running-base.apk && sha256sum running-base.apk shadow.apk && unzip -l running-base.apk | grep MARKER
/data/app/~~LIsuDerJ5Xw1MeSSa3zokw==/com.edgetee.supervisor-mjBMs3NxJkw4VZ3Pch_RBg==/base.apk: 1 file pulled, 0 skipped. 35.1 MB/s (725611 bytes in 0.020s)
a4791943f092a133d510ac8d676dbbaf020614d28edb496359dc9f7ebad568ff  running-base.apk
a4791943f092a133d510ac8d676dbbaf020614d28edb496359dc9f7ebad568ff  shadow.apk
       38  2026-09-12 15:30   C1_SHADOW_MARKER.txt
[exit 0]

$ adb root
restarting adbd as root
[exit 0]

$ adb wait-for-device
[exit 0]

$ adb shell su 10145 keystore_cli_v2 list
Keys:
  c1-probe-baseline
[exit 0]

$ adb shell su 10145 keystore_cli_v2 sign-verify --name=c1-probe-baseline
Sign: 256 bytes.
Verify: OK
[exit 0]

$ adb shell "sqlite3 -header /data/misc/keystore/persistent.sqlite \"select id,key_type,domain,namespace,alias,state,km_uuid from keyentry where namespace=10145;\""
id|key_type|domain|namespace|alias|state|km_uuid
9011637298169578978|0|0|10145|c1-probe-baseline|1|
[exit 0]

$ adb shell ls -la /data/data/com.edgetee.supervisor/
total 48
drwx------   5 u0_a145 u0_a145        4096 2026-09-12 15:35 .
drwxrwx--x 177 system  system        12288 2026-09-12 15:34 ..
drwxrws--x   3 u0_a145 u0_a145_cache  4096 2026-09-12 15:37 cache
drwxrws--x   2 u0_a145 u0_a145_cache  4096 2026-09-12 15:34 code_cache
drwxrwx--x   2 u0_a145 u0_a145        4096 2026-09-12 15:35 files
[exit 0]

$ adb unroot
restarting adbd as non root
[exit 0]

$ adb wait-for-device
[exit 0]

$ adb shell pm uninstall com.edgetee.supervisor
Success
[exit 0]

$ adb shell pm path com.edgetee.supervisor
package:/system/priv-app/com.edgetee.supervisor/base.apk
[exit 0]

$ adb shell dumpsys package com.edgetee.supervisor | grep -E "Package \[|codePath|flags=|appId|Hidden system packages"
  Package [com.edgetee.supervisor] (9fc7c76):
    appId=10145
    codePath=/system/priv-app/com.edgetee.supervisor
    flags=[ SYSTEM HAS_CODE ALLOW_CLEAR_USER_DATA ]
        android.permission.POST_NOTIFICATIONS: granted=false, flags=[ USER_SENSITIVE_WHEN_GRANTED|USER_SENSITIVE_WHEN_DENIED]
[exit 0]

$ adb shell pm list packages -U | grep supervisor
package:com.edgetee.supervisor uid:10145
[exit 0]

$ adb root
[exit 0]

$ adb wait-for-device
[exit 0]

$ adb shell su 10145 keystore_cli_v2 list
Keys:
  c1-probe-baseline
[exit 0]

$ adb shell "sqlite3 -header /data/misc/keystore/persistent.sqlite \"select id,domain,namespace,alias,state from keyentry where namespace=10145;\""
id|domain|namespace|alias|state
9011637298169578978|0|10145|c1-probe-baseline|1
[exit 0]

$ adb shell ls /data/app/ | grep -c supervisor; adb shell ls /system/priv-app/com.edgetee.supervisor/
0
base.apk
[exit 0]

$ adb emu kill
OK: killing emulator, bye bye
OK
[exit 0]

$ sleep 8; pgrep -af qemu-system | grep -v pgrep | wc -l; adb devices
0
List of devices attached

[exit 0]
```

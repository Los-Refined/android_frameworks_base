/*
 * Copyright (C) 2025-2026 AxionOS
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.android.server.spoof;

import android.app.ActivityManager;
import android.content.ContentResolver;
import android.content.Context;
import android.database.ContentObserver;
import android.net.Uri;
import android.os.Process;
import android.os.UserHandle;
import android.provider.Settings;
import android.security.trickystore.TrickyStoreService;
import android.text.TextUtils;
import android.util.Slog;

import com.android.internal.os.BackgroundThread;
import com.android.server.SystemService;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public final class AxSpoofManagerService extends SystemService {
    private static final String TAG = "AxSpoofManager";

    private static final String VENDING_PACKAGE = "com.android.vending";
    private static final String DROIDGUARD_PROCESS = "com.google.android.gms.unstable";
    private static final String PHOTOS_PACKAGE = "com.google.android.apps.photos";
    private static final String SNAPCHAT_PACKAGE = "com.snapchat.android";
    private static final String NETFLIX_PACKAGE = "com.netflix.mediaclient";

    private static final String[] PIF_PACKAGES = {
            VENDING_PACKAGE,
            "com.google.android.gms",
            PHOTOS_PACKAGE,
            SNAPCHAT_PACKAGE,
            NETFLIX_PACKAGE,
    };

    private static final String[] WATCHED_KEYS = {
            Settings.Secure.SPOOF_PIF_CONFIG,
            Settings.Secure.SPOOF_PIF_PHOTOS,
            Settings.Secure.SPOOF_PIF_NETFLIX,
            Settings.Secure.SPOOF_PIF_SNAPCHAT,
            Settings.Secure.SPOOF_GAMEPROPS_CONFIG,
            Settings.Secure.SPOOF_TRICKYSTORE_TARGET,
            Settings.Secure.SPOOF_TRICKYSTORE_KEYBOX,
            Settings.Secure.SPOOF_TRICKYSTORE_PATCH,
    };

    private final ContentResolver mResolver;
    private final Map<String, String> mCache = new ConcurrentHashMap<>();
    private final AxSpoofManagerInternal mLocalService = new LocalService();

    private ContentObserver mObserver;
    private volatile boolean mReady;
    private volatile int mUserId = UserHandle.USER_SYSTEM;

    public AxSpoofManagerService(Context context) {
        super(context);
        mResolver = context.getContentResolver();
    }

    @Override
    public void onStart() {
        publishLocalService(AxSpoofManagerInternal.class, mLocalService);
    }

    @Override
    public void onBootPhase(int phase) {
        if (phase == PHASE_ACTIVITY_MANAGER_READY) {
            systemReady();
        }
    }

    @Override
    public void onUserSwitching(TargetUser from, TargetUser to) {
        final int userId = to.getUserIdentifier();
        BackgroundThread.getHandler().post(() -> {
            mUserId = userId;
            String previousGameProps = mCache.get(Settings.Secure.SPOOF_GAMEPROPS_CONFIG);
            refreshAll();
            maybeSeedDefaultTargets(false);
            Slog.i(TAG, "Spoof config reloaded for user " + userId);
            restartPifTargets();
            restartPhotos();
            restartSnapchat();
            restartNetflix();
            restartGameProps(previousGameProps,
                    mCache.get(Settings.Secure.SPOOF_GAMEPROPS_CONFIG));
        });
    }

    private void systemReady() {
        if (mReady) {
            return;
        }
        mUserId = ActivityManager.getCurrentUser();
        refreshAll();
        registerObserver();
        mReady = true;
        maybeSeedDefaultTargets(false);
        Slog.i(TAG, "AxSpoofManager ready");
    }

    private void registerObserver() {
        if (mObserver != null) {
            return;
        }
        mObserver = new ContentObserver(BackgroundThread.getHandler()) {
            @Override
            public void onChange(boolean selfChange, Uri uri, int userId) {
                if (uri == null) {
                    return;
                }
                if (userId != UserHandle.USER_ALL && userId != mUserId) {
                    return;
                }
                String key = uri.getLastPathSegment();
                if (key == null) {
                    return;
                }
                String previous = mCache.get(key);
                refreshKey(key);
                Slog.i(TAG, "Spoof config refreshed: " + key);
                if (Settings.Secure.SPOOF_PIF_CONFIG.equals(key)) {
                    restartPifTargets();
                } else if (Settings.Secure.SPOOF_PIF_PHOTOS.equals(key)) {
                    restartPhotos();
                } else if (Settings.Secure.SPOOF_PIF_SNAPCHAT.equals(key)) {
                    restartSnapchat();
                } else if (Settings.Secure.SPOOF_PIF_NETFLIX.equals(key)) {
                    restartNetflix();
                } else if (Settings.Secure.SPOOF_TRICKYSTORE_KEYBOX.equals(key)) {
                    maybeSeedDefaultTargets(false);
                    // A new keybox must be observed by every already-running target.
                    // EvoX restarts GMS after import; do the same here and also cover
                    // user-configured TrickyStore targets and keybox removal.
                    restartTrickyStoreTargets(previous, mCache.get(key));
                    restartPifTargets();
                } else if (Settings.Secure.SPOOF_TRICKYSTORE_TARGET.equals(key)) {
                    restartTrickyStoreTargets(previous, mCache.get(key));
                    restartPifTargets();
                } else if (Settings.Secure.SPOOF_GAMEPROPS_CONFIG.equals(key)) {
                    restartGameProps(previous, mCache.get(key));
                }
            }
        };
        for (String key : WATCHED_KEYS) {
            mResolver.registerContentObserver(
                    Settings.Secure.getUriFor(key), false, mObserver, UserHandle.USER_ALL);
        }
    }

    private void refreshAll() {
        for (String key : WATCHED_KEYS) {
            refreshKey(key);
        }
    }

    private void refreshKey(String key) {
        String value = readSetting(key);
        if (value == null) {
            mCache.remove(key);
        } else {
            mCache.put(key, value);
        }
    }

    private String getCached(String key) {
        return mReady ? mCache.get(key) : readSetting(key);
    }

    private String readSetting(String key) {
        final int userId = mReady ? mUserId : UserHandle.USER_CURRENT;
        return Settings.Secure.getStringForUser(mResolver, key, userId);
    }

    /**
     * Seeds {@link TrickyStoreService#DEFAULT_TARGET_LIST} into the target setting
     * the first time a keybox is present and the target setting has never been
     * written. This is what makes a freshly loaded keybox attest GMS and the usual
     * targets without the user opening the TrickyStore screen and picking defaults.
     */
    private void maybeSeedDefaultTargets(boolean restartGms) {
        try {
            String keybox = readSetting(Settings.Secure.SPOOF_TRICKYSTORE_KEYBOX);
            if (TextUtils.isEmpty(keybox)) {
                return;
            }
            // Deliberately a null check, not isEmpty(): "" is a user who cleared
            // the list and must be respected; null is "never configured".
            String target = readSetting(Settings.Secure.SPOOF_TRICKYSTORE_TARGET);
            if (target != null) {
                return;
            }

            Settings.Secure.putStringForUser(
                    mResolver,
                    Settings.Secure.SPOOF_TRICKYSTORE_TARGET,
                    TrickyStoreService.DEFAULT_TARGET_LIST,
                    mUserId);
            refreshKey(Settings.Secure.SPOOF_TRICKYSTORE_TARGET);
            Slog.i(TAG, "Seeded default TrickyStore targets after keybox load (user "
                    + mUserId + ")");

            if (restartGms) {
                restartPifTargets();
            }
        } catch (Throwable t) {
            Slog.w(TAG, "Failed to seed default TrickyStore targets", t);
        }
    }

    /** Restarts DroidGuard and Play Store so they pick up a new PIF config. */
    private void restartPifTargets() {
        try {
            ActivityManager am = getContext().getSystemService(ActivityManager.class);
            if (am == null) {
                return;
            }
            am.forceStopPackageAsUser(VENDING_PACKAGE, mUserId);
            killProcesses(am, DROIDGUARD_PROCESS, false);
            killProcesses(am, VENDING_PACKAGE, false);
        } catch (Throwable t) {
            Slog.w(TAG, "Failed to restart PIF target processes", t);
        }
    }

    /** Restarts Google Photos so it picks up a new Photos spoofing state. */
    private void restartPhotos() {
        try {
            ActivityManager am = getContext().getSystemService(ActivityManager.class);
            if (am == null) {
                return;
            }
            killProcesses(am, PHOTOS_PACKAGE, true);
        } catch (Throwable t) {
            Slog.w(TAG, "Failed to restart Photos", t);
        }
    }

    /** Restarts Snapchat so it picks up a new Snapchat spoofing state. */
    private void restartSnapchat() {
        try {
            ActivityManager am = getContext().getSystemService(ActivityManager.class);
            if (am == null) {
                return;
            }
            killProcesses(am, SNAPCHAT_PACKAGE, true);
        } catch (Throwable t) {
            Slog.w(TAG, "Failed to restart Snapchat", t);
        }
    }

    /** Restarts Netflix so it picks up a new Netflix spoofing state. */
    private void restartNetflix() {
        try {
            ActivityManager am = getContext().getSystemService(ActivityManager.class);
            if (am == null) {
                return;
            }
            killProcesses(am, NETFLIX_PACKAGE, true);
        } catch (Throwable t) {
            Slog.w(TAG, "Failed to restart Netflix", t);
        }
    }

    private void restartGameProps(String previous, String current) {
        java.util.Set<String> packages = new java.util.HashSet<>();
        collectGamePackages(previous, packages);
        collectGamePackages(current, packages);
        if (packages.isEmpty()) return;

        try {
            ActivityManager am = getContext().getSystemService(ActivityManager.class);
            if (am == null) return;
            for (String packageName : packages) {
                am.forceStopPackageAsUser(packageName, mUserId);
                Slog.i(TAG, "Restarted Game Props target " + packageName);
            }
        } catch (Throwable t) {
            Slog.w(TAG, "Failed to restart Game Props targets", t);
        }
    }

    private void restartTrickyStoreTargets(String previous, String current) {
        java.util.Set<String> packages = new java.util.HashSet<>();
        collectTrickyStorePackages(previous, packages);
        collectTrickyStorePackages(current, packages);
        try {
            ActivityManager am = getContext().getSystemService(ActivityManager.class);
            if (am == null) return;
            for (String packageName : packages) {
                if ("android".equals(packageName)) continue;
                am.forceStopPackageAsUser(packageName, mUserId);
                Slog.i(TAG, "Restarted TrickyStore target " + packageName);
            }
        } catch (Throwable t) {
            Slog.w(TAG, "Failed to restart TrickyStore targets", t);
        }
    }

    private static void collectTrickyStorePackages(String content,
            java.util.Set<String> packages) {
        if (TextUtils.isEmpty(content)) return;
        if (content.trim().startsWith("[")) {
            try {
                JSONArray targets = new JSONArray(content);
                for (int i = 0; i < targets.length(); i++) {
                    JSONObject target = targets.optJSONObject(i);
                    if (target != null) {
                        String packageName = target.optString("package").trim();
                        if (!packageName.isEmpty()) packages.add(packageName);
                    }
                }
            } catch (Exception e) {
                Slog.w(TAG, "Ignoring invalid TrickyStore target list", e);
            }
            return;
        }
        for (String raw : content.split("\\n")) {
            String packageName = raw.trim();
            if (packageName.isEmpty() || packageName.startsWith("#")) continue;
            char suffix = packageName.charAt(packageName.length() - 1);
            if (suffix == '!' || suffix == '?' || suffix == '-') {
                packageName = packageName.substring(0, packageName.length() - 1).trim();
            }
            if (!packageName.isEmpty()) packages.add(packageName);
        }
    }

    private static void collectGamePackages(String content, java.util.Set<String> packages) {
        if (TextUtils.isEmpty(content)) return;
        try {
            JSONObject games = new JSONObject(content).optJSONObject("games");
            if (games == null) return;
            java.util.Iterator<String> keys = games.keys();
            while (keys.hasNext()) {
                String packageName = keys.next();
                if (!TextUtils.isEmpty(packageName)) packages.add(packageName);
            }
        } catch (Exception e) {
            Slog.w(TAG, "Ignoring invalid Game Props config while restarting targets", e);
        }
    }

    private boolean isKnownPifPackage(String packageName) {
        for (String known : PIF_PACKAGES) {
            if (known.equals(packageName)) return true;
        }
        return false;
    }

    private boolean isGamePropsPackage(String packageName) {
        String content = getCached(Settings.Secure.SPOOF_GAMEPROPS_CONFIG);
        if (TextUtils.isEmpty(content)) return false;
        try {
            JSONObject games = new JSONObject(content).optJSONObject("games");
            return games != null && games.has(packageName);
        } catch (Exception e) {
            return false;
        }
    }

    private boolean isTrickyStorePackage(String packageName) {
        String content = getCached(Settings.Secure.SPOOF_TRICKYSTORE_TARGET);
        if (content == null) content = TrickyStoreService.DEFAULT_TARGET_LIST;
        if (content.trim().startsWith("[")) {
            try {
                JSONArray targets = new JSONArray(content);
                for (int i = 0; i < targets.length(); i++) {
                    JSONObject target = targets.optJSONObject(i);
                    if (target == null || !packageName.equals(target.optString("package"))) {
                        continue;
                    }
                    return true;
                }
            } catch (Exception e) {
                return false;
            }
            return false;
        }
        for (String raw : content.split("\\n")) {
            String target = raw.trim();
            if (target.isEmpty() || target.startsWith("#")) continue;
            char suffix = target.charAt(target.length() - 1);
            if (suffix == '!' || suffix == '?' || suffix == '-') {
                target = target.substring(0, target.length() - 1).trim();
            }
            if (packageName.equals(target)) return true;
        }
        return false;
    }

    private boolean isKeyboxPackage(String packageName) {
        String content = getCached(Settings.Secure.SPOOF_TRICKYSTORE_TARGET);
        if (content == null) content = TrickyStoreService.DEFAULT_TARGET_LIST;
        if (content.trim().startsWith("[")) {
            try {
                JSONArray targets = new JSONArray(content);
                for (int i = 0; i < targets.length(); i++) {
                    JSONObject target = targets.optJSONObject(i);
                    if (target != null && packageName.equals(target.optString("package"))) {
                        return !"SKIP".equalsIgnoreCase(target.optString("mode"));
                    }
                }
            } catch (Exception e) {
                return false;
            }
            return false;
        }
        for (String raw : content.split("\\n")) {
            String target = raw.trim();
            if (target.isEmpty() || target.startsWith("#")) continue;
            if (target.endsWith("-")) continue;
            if (target.endsWith("!") || target.endsWith("?")) {
                target = target.substring(0, target.length() - 1).trim();
            }
            if (packageName.equals(target)) return true;
        }
        return false;
    }

    /**
     * Kills processes of the current user whose name equals {@code name} or, when
     * {@code includeSubProcesses} is set, starts with {@code name + ":"}.
     */
    private void killProcesses(ActivityManager am, String name, boolean includeSubProcesses) {
        List<ActivityManager.RunningAppProcessInfo> procs = am.getRunningAppProcesses();
        if (procs == null) {
            return;
        }
        for (ActivityManager.RunningAppProcessInfo proc : procs) {
            if (proc.processName == null) {
                continue;
            }
            boolean matches = name.equals(proc.processName)
                    || (includeSubProcesses && proc.processName.startsWith(name + ":"));
            if (!matches || UserHandle.getUserId(proc.uid) != mUserId) {
                continue;
            }
            Slog.i(TAG, "Killing spoof target process " + proc.processName
                    + " (pid=" + proc.pid + ")");
            Process.killProcess(proc.pid);
        }
    }

    private final class LocalService implements AxSpoofManagerInternal {
        @Override
        public String getPifConfig() {
            return getCached(Settings.Secure.SPOOF_PIF_CONFIG);
        }

        @Override
        public String getPifSpoofPhotos() {
            return getCached(Settings.Secure.SPOOF_PIF_PHOTOS);
        }

        @Override
        public String getPifSpoofNetflix() {
            return getCached(Settings.Secure.SPOOF_PIF_NETFLIX);
        }

        @Override
        public String getPifSpoofSnapchat() {
            return getCached(Settings.Secure.SPOOF_PIF_SNAPCHAT);
        }

        @Override
        public String getGamePropsConfig() {
            return getCached(Settings.Secure.SPOOF_GAMEPROPS_CONFIG);
        }

        @Override
        public String getTrickyStoreTarget() {
            return getCached(Settings.Secure.SPOOF_TRICKYSTORE_TARGET);
        }

        @Override
        public String getTrickyStoreKeyBox() {
            return getCached(Settings.Secure.SPOOF_TRICKYSTORE_KEYBOX);
        }

        @Override
        public String getTrickyStorePatch() {
            return getCached(Settings.Secure.SPOOF_TRICKYSTORE_PATCH);
        }

        @Override
        public boolean isAuthorizedCaller(String[] packages) {
            if (packages == null) return false;
            for (String packageName : packages) {
                if (isKnownPifPackage(packageName)
                        || isGamePropsPackage(packageName)
                        || isTrickyStorePackage(packageName)) {
                    return true;
                }
            }
            return false;
        }

        @Override
        public boolean isKeyboxCaller(String[] packages) {
            if (packages == null) return false;
            for (String packageName : packages) {
                if (isKeyboxPackage(packageName)) return true;
            }
            return false;
        }
    }
}

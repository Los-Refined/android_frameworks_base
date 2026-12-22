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
import android.app.ActivityTaskManager;
import android.app.TaskStackListener;
import android.content.BroadcastReceiver;
import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.database.ContentObserver;
import android.net.Uri;
import android.os.Process;
import android.os.SystemProperties;
import android.os.UserHandle;
import android.provider.Settings;
import android.security.pif.PlayIntegritySpoofService;
import android.security.trickystore.KeyBoxManager;
import android.security.trickystore.TrickyStoreService;
import android.text.TextUtils;
import android.util.Base64;
import android.util.Slog;

import com.android.internal.os.BackgroundThread;
import com.android.server.SystemService;
import com.android.server.security.rkp.DuckRkpManager;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import java.util.HashMap;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

public final class AxSpoofManagerService extends SystemService implements IAxSpoofManager {
    private static final String TAG = "AxSpoofManager";

    private static final String VENDING_PACKAGE = "com.android.vending";
    private static final String DROIDGUARD_PROCESS = "com.google.android.gms.unstable";
    private static final String PHOTOS_PACKAGE = "com.google.android.apps.photos";
    private static final String SNAPCHAT_PACKAGE = "com.snapchat.android";
    private static final String NETFLIX_PACKAGE = "com.netflix.mediaclient";
    private static final String PIF_ENABLED_KEY = "spoof_pif_enabled";
    private static final String TRICKYSTORE_ENABLED_KEY = "spoof_trickystore_enabled";
    private static final String PIF_DEFAULT_PROP = "ro.losrefined.spoof.pif";
    private static final String PIF_LEGACY_DEFAULT_PROP = "ro.evolution.spoof.pif";
    private static final String TRICKYSTORE_DEFAULT_PROP = "ro.losrefined.spoof.trickystore";
    private static final String TRICKYSTORE_LEGACY_DEFAULT_PROP =
            "ro.evolution.spoof.trickystore";
    private static final String AUTO_TARGET_KEY = "spoof_trickystore_auto_target";
    private static final String ACTIVATED_KEY = "spoof_activated";
    private static final String TENSOR_SPOOF_KEY = Settings.Secure.PI_TENSOR_SPOOF;
    private static final String TENSOR_SPOOF_EXPIRES_KEY =
            Settings.Secure.PI_TENSOR_SPOOF_EXPIRES_AT;
    private static final String TENSOR_TARGETS_KEY = Settings.Secure.PI_TENSOR_TARGETS;
    private static final String SETTINGS_PACKAGE = "com.android.settings";
    private static final String REVOCATION_CHECK_KEY = "spoof_trickystore_last_revocation_check";
    private static final String REVOCATION_STATUS_KEY = "spoof_trickystore_last_revocation_status";
    private static final String REVOCATION_REASON_KEY = "spoof_trickystore_last_revocation_reason";
    private static final String KEYBOX_SOURCE_KEY = Settings.Secure.SPOOF_TRICKYSTORE_KEYBOX_SOURCE;
    private static final String KEYBOX_SOURCE_OFFICIAL = "official";
    private static final String KEYBOX_SOURCE_USER = "user";
    private static final String KEYBOX_MANAGED_KEY = "losrefined_trickystore_keybox_managed";
    private static final String KEYBOX_MANAGED_HASH_KEY =
            "losrefined_trickystore_keybox_managed_hash";
    private static final String LAST_FETCHED_KEY = "spoof_trickystore_last_fetched";
    private static final String OFFICIAL_KEYBOX_URL =
            "https://gitea.com/Evolution-X/keybox/raw/branch/main/keybox.xml";
    private static final int MAX_KEYBOX_BYTES = 1024 * 1024;
    private static final int MAX_KEYBOX_REDIRECTS = 5;
    private static final long REFRESH_INTERVAL_MS = TimeUnit.HOURS.toMillis(1);
    private static final long BOOTSTRAP_INITIAL_DELAY_MS = TimeUnit.MINUTES.toMillis(2);
    private static final long BOOTSTRAP_RETRY_MS = TimeUnit.MINUTES.toMillis(10);
    private static final int BOOTSTRAP_MAX_RETRIES = 6;
    private static final long REFRESH_STEP_DEADLINE_MS = TimeUnit.SECONDS.toMillis(20);

    private static final String PIF_PRODUCT_PROP_PREFIX = "persist.sys.pif.product.";
    private static final String PIF_BUILD_ID_PROP = "persist.sys.pif.build.id";
    private static final String PIF_SECURITY_PATCH_PROP = "persist.sys.pif.security_patch";
    private static final String PIF_API_LEVEL_PROP = "persist.sys.pif.api_level";
    private static final String PIF_BUILD_TYPE_PROP = "persist.sys.pif.build.type";
    private static final String PIF_BUILD_TAGS_PROP = "persist.sys.pif.build.tags";
    private static final String PIF_BUILD_DESCRIPTION_PROP = "persist.sys.pif.build.description";
    private static final String PIF_BUILD_FLAVOR_PROP = "persist.sys.pif.build.flavor";
    private static final String PIF_CUSTOM_COUNT_PROP = "persist.sys.pif.x.count";
    private static final String PIF_CUSTOM_SLOT_PREFIX = "persist.sys.pif.x.";
    private static final int PIF_CUSTOM_SLOT_MAX = 32;
    private static final int PROP_VALUE_MAX_CHARS = 91;
    private static final long REVOCATION_INTERVAL_MS = 24L * 60 * 60 * 1000L;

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
            Settings.Secure.SPOOF_TRICKYSTORE_KEYBOX_SOURCE,
            Settings.Secure.SPOOF_TRICKYSTORE_PATCH,
    };

    private static final String[] GMS_FAMILY = {
            VENDING_PACKAGE,
            "com.google.android.gms.unstable",
            "com.google.android.gms",
            "com.google.android.gms.persistent",
            "com.google.android.rkpdapp",
            "com.google.android.gsf",
            "com.google.android.contactkeys",
            "com.google.android.safetycore",
            "com.google.android.googlequicksearchbox",
    };

    private final ContentResolver mResolver;
    private final Map<String, String> mCache = new ConcurrentHashMap<>();
    private final Object mCacheLock = new Object();
    private final AxSpoofManagerInternal mLocalService = new LocalService();
    private final ExecutorService mNetworkExecutor = Executors.newSingleThreadExecutor();

    private ContentObserver mObserver;
    private BroadcastReceiver mPackageAddedReceiver;
    private TaskStackListener mTaskListener;
    private final KeyboxAlerts mKeyboxAlerts;
    private final DuckRkpManager mDuckRkpManager;
    private final Runnable mRevocationCheck = this::runRevocationCheck;
    private final Runnable mTensorSpoofExpiry = this::enforceTensorSpoofExpiry;
    private int mBootstrapRetries;
    private volatile boolean mReady;
    private volatile boolean mActivated;
    private volatile int mUserId = UserHandle.USER_SYSTEM;
    private volatile int mCacheUserId = UserHandle.USER_NULL;
    private volatile boolean mPifOn = true;
    private volatile boolean mTrickyStoreOn = true;

    public AxSpoofManagerService(Context context) {
        super(context);
        mResolver = context.getContentResolver();
        mKeyboxAlerts = new KeyboxAlerts(context);
        mDuckRkpManager = new DuckRkpManager(context, BackgroundThread.getHandler(), () -> { });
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
        final String previousGameProps;
        synchronized (mCacheLock) {
            previousGameProps = mCache.get(Settings.Secure.SPOOF_GAMEPROPS_CONFIG);
            mUserId = userId;
            mCache.clear();
            mCacheUserId = UserHandle.USER_NULL;
        }
        BackgroundThread.getHandler().post(() -> {
            refreshAll();
            if (mActivated) {
                maybeSeedDefaultTargets(false);
                if (mPifOn) {
                    PlayIntegritySpoofService.getInstance().loadConfig();
                    stagePifPropOverrides(getCached(Settings.Secure.SPOOF_PIF_CONFIG));
                }
            } else {
                clearPifPropOverrides();
            }
            syncKeyboxAlerts();
            Slog.i(TAG, "Spoof config reloaded for user " + userId);
            if (mActivated) {
                restartPifTargets();
                restartPhotos();
                restartSnapchat();
                restartNetflix();
            }
            restartGameProps(previousGameProps,
                    mCache.get(Settings.Secure.SPOOF_GAMEPROPS_CONFIG));
        });
    }

    @Override
    public void systemReady() {
        if (mReady) {
            return;
        }
        mUserId = ActivityManager.getCurrentUser();
        mPifOn = readPifOn();
        mTrickyStoreOn = readTrickyStoreOn();
        mActivated = Settings.Secure.getIntForUser(
                mResolver, ACTIVATED_KEY, 0, UserHandle.USER_SYSTEM) != 0;
        refreshAll();
        registerObserver();
        mReady = true;
        TrickyStoreService.getInstance().setRevocationListener((xml, status, reason) ->
                BackgroundThread.getHandler().post(() -> onRevocationChecked(xml, status, reason)));
        noteKeyboxProvenance(getCached(Settings.Secure.SPOOF_TRICKYSTORE_KEYBOX));
        if (mActivated) {
            PlayIntegritySpoofService.getInstance().loadConfig();
            TrickyStoreService.getInstance().initialize();
            maybeSeedDefaultTargets(false);
            if (mPifOn) {
                stagePifPropOverrides(getCached(Settings.Secure.SPOOF_PIF_CONFIG));
            } else {
                clearPifPropOverrides();
            }
            scheduleFirstRefresh();
        } else {
            clearPifPropOverrides();
            registerSettingsWatcher();
        }
        registerPackageReceiver();
        syncKeyboxAlerts();
        scheduleTensorSpoofExpiry();
        BackgroundThread.getHandler().post(mRevocationCheck);
        Slog.i(TAG, "AxSpoofManager ready (activated=" + mActivated + ")");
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
                if (TENSOR_SPOOF_KEY.equals(key) || TENSOR_SPOOF_EXPIRES_KEY.equals(key)
                        || TENSOR_TARGETS_KEY.equals(key)) {
                    scheduleTensorSpoofExpiry();
                    return;
                }
                if (PIF_ENABLED_KEY.equals(key)) {
                    mPifOn = readPifOn();
                    if (mActivated && mPifOn) {
                        stagePifPropOverrides(getCached(Settings.Secure.SPOOF_PIF_CONFIG));
                    } else {
                        clearPifPropOverrides();
                    }
                    if (mActivated) restartPifTargets();
                    return;
                }
                if (TRICKYSTORE_ENABLED_KEY.equals(key)) {
                    mTrickyStoreOn = readTrickyStoreOn();
                    syncKeyboxAlerts();
                    if (mActivated) restartPifTargets();
                    return;
                }
                if (AUTO_TARGET_KEY.equals(key) || KeyboxAlerts.ENABLED_KEY.equals(key)) {
                    if (KeyboxAlerts.ENABLED_KEY.equals(key)) syncKeyboxAlerts();
                    return;
                }
                String previous = mCache.get(key);
                refreshKey(key);
                Slog.i(TAG, "Spoof config refreshed: " + key);
                if (KEYBOX_SOURCE_KEY.equals(key)) {
                    syncKeyboxAlerts();
                } else if (Settings.Secure.SPOOF_PIF_CONFIG.equals(key)) {
                    if (mPifOn) {
                        if (mActivated) stagePifPropOverrides(mCache.get(key));
                    } else {
                        clearPifPropOverrides();
                    }
                    if (mActivated) {
                        onPifConfigChanged();
                        restartPifTargets();
                    }
                } else if (Settings.Secure.SPOOF_PIF_PHOTOS.equals(key)) {
                    if (mActivated) restartPhotos();
                } else if (Settings.Secure.SPOOF_PIF_SNAPCHAT.equals(key)) {
                    if (mActivated) restartSnapchat();
                } else if (Settings.Secure.SPOOF_PIF_NETFLIX.equals(key)) {
                    if (mActivated) restartNetflix();
                } else if (Settings.Secure.SPOOF_TRICKYSTORE_KEYBOX.equals(key)) {
                    noteKeyboxProvenance(mCache.get(key));
                    if (!mActivated) return;
                    maybeSeedDefaultTargets(false);
                    // A new keybox must be observed by every already-running target.
                    // EvoX restarts GMS after import; do the same here and also cover
                    // user-configured TrickyStore targets and keybox removal.
                    restartTrickyStoreTargets(previous, mCache.get(key));
                    restartPifTargets();
                    TrickyStoreService.getInstance().resetRevocationCooldown();
                    syncKeyboxAlerts();
                } else if (Settings.Secure.SPOOF_TRICKYSTORE_TARGET.equals(key)) {
                    if (mActivated) {
                        restartTrickyStoreTargets(previous, mCache.get(key));
                        restartPifTargets();
                    }
                } else if (Settings.Secure.SPOOF_GAMEPROPS_CONFIG.equals(key)) {
                    if (mActivated) restartGameProps(previous, mCache.get(key));
                }
            }
        };
        for (String key : WATCHED_KEYS) {
            mResolver.registerContentObserver(
                    Settings.Secure.getUriFor(key), false, mObserver, UserHandle.USER_ALL);
        }
        mResolver.registerContentObserver(Settings.System.getUriFor(PIF_ENABLED_KEY),
                false, mObserver, UserHandle.USER_SYSTEM);
        mResolver.registerContentObserver(Settings.System.getUriFor(TRICKYSTORE_ENABLED_KEY),
                false, mObserver, UserHandle.USER_SYSTEM);
        mResolver.registerContentObserver(Settings.System.getUriFor(AUTO_TARGET_KEY),
                false, mObserver, UserHandle.USER_SYSTEM);
        mResolver.registerContentObserver(Settings.Secure.getUriFor(KeyboxAlerts.ENABLED_KEY),
                false, mObserver, UserHandle.USER_SYSTEM);
        mResolver.registerContentObserver(Settings.Secure.getUriFor(TENSOR_SPOOF_KEY),
                false, mObserver, UserHandle.USER_ALL);
        mResolver.registerContentObserver(Settings.Secure.getUriFor(TENSOR_SPOOF_EXPIRES_KEY),
                false, mObserver, UserHandle.USER_ALL);
        mResolver.registerContentObserver(Settings.Secure.getUriFor(TENSOR_TARGETS_KEY),
                false, mObserver, UserHandle.USER_ALL);
    }

    private void registerPackageReceiver() {
        if (mPackageAddedReceiver != null) return;
        mPackageAddedReceiver = new BroadcastReceiver() {
            @Override
            public void onReceive(Context context, Intent intent) {
                if (intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return;
                Uri data = intent.getData();
                String packageName = data == null ? null : data.getSchemeSpecificPart();
                if (packageName == null) return;
                BackgroundThread.getHandler().post(() -> autoTargetPackage(packageName));
            }
        };
        IntentFilter filter = new IntentFilter(Intent.ACTION_PACKAGE_ADDED);
        filter.addDataScheme("package");
        getContext().registerReceiverAsUser(mPackageAddedReceiver, UserHandle.ALL, filter,
                null, BackgroundThread.getHandler());
    }

    private void scheduleFirstRefresh() {
        BackgroundThread.getHandler().postDelayed(this::performScheduledRefresh,
                isBootstrapPending() ? BOOTSTRAP_INITIAL_DELAY_MS : REFRESH_INTERVAL_MS);
    }

    /** Keep spoofing disabled during Setup Wizard until the user first opens Settings. */
    private void registerSettingsWatcher() {
        if (mTaskListener != null) return;
        mTaskListener = new TaskStackListener() {
            @Override
            public void onTaskMovedToFront(ActivityManager.RunningTaskInfo taskInfo) {
                if (mActivated || taskInfo == null) return;
                String packageName = taskInfo.topActivity != null
                        ? taskInfo.topActivity.getPackageName()
                        : taskInfo.baseActivity != null
                                ? taskInfo.baseActivity.getPackageName() : null;
                if (!SETTINGS_PACKAGE.equals(packageName)) return;
                BackgroundThread.getHandler().post(() -> {
                    if (!mActivated && isDeviceProvisioned()) enableSpoofing();
                });
            }
        };
        try {
            ActivityTaskManager.getService().registerTaskStackListener(mTaskListener);
        } catch (Exception e) {
            Slog.e(TAG, "Unable to watch for the first Settings launch", e);
            mTaskListener = null;
        }
    }

    private void unregisterSettingsWatcher() {
        if (mTaskListener == null) return;
        try {
            ActivityTaskManager.getService().unregisterTaskStackListener(mTaskListener);
        } catch (Exception e) {
            Slog.w(TAG, "Unable to unregister the Settings watcher", e);
        }
        mTaskListener = null;
    }

    private void enableSpoofing() {
        if (mActivated) return;
        mActivated = true;
        Settings.Secure.putIntForUser(mResolver, ACTIVATED_KEY, 1, UserHandle.USER_SYSTEM);
        unregisterSettingsWatcher();
        PlayIntegritySpoofService.getInstance().loadConfig();
        TrickyStoreService.getInstance().initialize();
        mPifOn = readPifOn();
        mTrickyStoreOn = readTrickyStoreOn();
        maybeSeedDefaultTargets(false);
        if (mPifOn) {
            stagePifPropOverrides(getCached(Settings.Secure.SPOOF_PIF_CONFIG));
        } else {
            clearPifPropOverrides();
        }
        scheduleFirstRefresh();
        killGmsFamily();
        Slog.i(TAG, "Spoofing activated after the first Settings launch");
    }

    private boolean isDeviceProvisioned() {
        return Settings.Global.getInt(mResolver, Settings.Global.DEVICE_PROVISIONED, 0) != 0
                && Settings.Secure.getIntForUser(mResolver,
                        Settings.Secure.USER_SETUP_COMPLETE, 0, UserHandle.USER_SYSTEM) != 0;
    }

    private boolean autoTargetEnabled() {
        return Settings.System.getIntForUser(
                mResolver, AUTO_TARGET_KEY, 0, UserHandle.USER_SYSTEM) != 0;
    }

    private void autoTargetPackage(String packageName) {
        if (!mActivated || !mTrickyStoreOn || !autoTargetEnabled()
                || TrickyStoreService.isAutoTargetExcluded(packageName)) return;
        String current = readSetting(Settings.Secure.SPOOF_TRICKYSTORE_TARGET);
        if (TextUtils.isEmpty(current)) current = TrickyStoreService.DEFAULT_TARGET_LIST;
        if (targetListContains(current, packageName)) return;
        String updated = appendTarget(current, packageName);
        Settings.Secure.putStringForUser(mResolver,
                Settings.Secure.SPOOF_TRICKYSTORE_TARGET, updated, mUserId);
        refreshKey(Settings.Secure.SPOOF_TRICKYSTORE_TARGET);
        Slog.i(TAG, "Auto-targeted newly installed package " + packageName);
    }

    private static boolean targetListContains(String content, String packageName) {
        if (content == null) return false;
        if (content.trim().startsWith("[")) {
            try {
                JSONArray entries = new JSONArray(content);
                for (int i = 0; i < entries.length(); i++) {
                    JSONObject entry = entries.optJSONObject(i);
                    if (entry != null && packageName.equals(entry.optString("package"))) {
                        return true;
                    }
                }
            } catch (Exception ignored) {
            }
            return false;
        }
        for (String raw : content.split("\\r?\\n")) {
            String target = raw.trim();
            if (target.endsWith("!") || target.endsWith("?") || target.endsWith("-")) {
                target = target.substring(0, target.length() - 1).trim();
            }
            if (packageName.equals(target)) return true;
        }
        return false;
    }

    private static String appendTarget(String content, String packageName) {
        if (content.trim().startsWith("[")) {
            try {
                JSONArray entries = new JSONArray(content);
                entries.put(new JSONObject().put("package", packageName).put("mode", "AUTO"));
                return entries.toString();
            } catch (Exception ignored) {
            }
        }
        return content + (content.endsWith("\n") ? "" : "\n") + packageName;
    }

    private void refreshAll() {
        final int userId = mUserId;
        synchronized (mCacheLock) {
            mCache.clear();
            mCacheUserId = UserHandle.USER_NULL;
            for (String key : WATCHED_KEYS) {
                String value = readSetting(key);
                if (value == null) {
                    mCache.remove(key);
                } else {
                    mCache.put(key, value);
                }
            }
            if (mUserId == userId) {
                mCacheUserId = userId;
            }
        }
    }

    private void refreshKey(String key) {
        synchronized (mCacheLock) {
            if (mCacheUserId != mUserId) {
                mCache.clear();
                // A single observer callback must not turn an incomplete refresh into
                // the current-user snapshot. refreshAll() will publish it atomically.
                return;
            }
            String value = readSetting(key);
            if (value == null) {
                mCache.remove(key);
            } else {
                mCache.put(key, value);
            }
            if (mCacheUserId == UserHandle.USER_NULL) {
                mCacheUserId = mUserId;
            }
        }
    }

    private String getCached(String key) {
        synchronized (mCacheLock) {
            if (mReady && mCacheUserId == mUserId) {
                return mCache.get(key);
            }
        }
        // Never serve the previous user's keybox during the asynchronous user-switch
        // refresh. A direct read is preferable to crossing the user boundary.
        return readSetting(key);
    }

    private String readSetting(String key) {
        final int userId = mReady ? mUserId : UserHandle.USER_CURRENT;
        return Settings.Secure.getStringForUser(mResolver, key, userId);
    }

    private boolean readPifOn() {
        final boolean defaultValue = readBooleanProperty(
                PIF_DEFAULT_PROP, PIF_LEGACY_DEFAULT_PROP, true);
        return Settings.System.getIntForUser(mResolver, PIF_ENABLED_KEY,
                defaultValue ? 1 : 0, UserHandle.USER_SYSTEM) != 0;
    }

    private boolean readTrickyStoreOn() {
        final boolean defaultValue = readBooleanProperty(
                TRICKYSTORE_DEFAULT_PROP, TRICKYSTORE_LEGACY_DEFAULT_PROP, true);
        return Settings.System.getIntForUser(mResolver, TRICKYSTORE_ENABLED_KEY,
                defaultValue ? 1 : 0, UserHandle.USER_SYSTEM) != 0;
    }

    /** Los-Refined properties win; the EvoX names remain a migration fallback. */
    private static boolean readBooleanProperty(String preferred, String fallback,
            boolean defaultValue) {
        String value = SystemProperties.get(preferred, "");
        if (value == null || value.isEmpty()) value = SystemProperties.get(fallback, "");
        if (value == null || value.isEmpty()) return defaultValue;
        if ("1".equals(value) || "true".equalsIgnoreCase(value)) return true;
        if ("0".equals(value) || "false".equalsIgnoreCase(value)) return false;
        return defaultValue;
    }

    /** Stages PIF's mutable handoff properties for bionic-capable DroidGuard builds. */
    private void stagePifPropOverrides(String config) {
        Map<String, String> fields = parsePifConfig(config);
        String spoofProps = fields.get("spoofProps");
        if (spoofProps != null && !("1".equals(spoofProps)
                || "true".equalsIgnoreCase(spoofProps))) {
            clearPifPropOverrides();
            return;
        }
        String[] head = fingerprintHead(fields.get("FINGERPRINT"));
        String[] tail = fingerprintTail(fields.get("FINGERPRINT"));
        setStagedProp(PIF_PRODUCT_PROP_PREFIX + "manufacturer", fields.get("MANUFACTURER"));
        setStagedProp(PIF_PRODUCT_PROP_PREFIX + "brand", firstNonEmpty(
                fields.get("BRAND"), head == null ? null : head[0]));
        setStagedProp(PIF_PRODUCT_PROP_PREFIX + "model", fields.get("MODEL"));
        setStagedProp(PIF_PRODUCT_PROP_PREFIX + "device", firstNonEmpty(
                fields.get("DEVICE"), head == null ? null : head[2]));
        setStagedProp(PIF_PRODUCT_PROP_PREFIX + "name", firstNonEmpty(
                fields.get("PRODUCT"), head == null ? null : head[1]));

        String buildId = firstNonEmpty(fields.get("*.build.id"), fields.get("ID"),
                fingerprintBuildId(fields.get("FINGERPRINT")));
        setStagedProp(PIF_BUILD_ID_PROP, buildId);
        setStagedProp(PIF_SECURITY_PATCH_PROP, firstNonEmpty(
                fields.get("*.security_patch"), fields.get("SECURITY_PATCH")));
        setStagedProp(PIF_API_LEVEL_PROP, firstNonEmpty(
                fields.get("*api_level"), fields.get("DEVICE_INITIAL_SDK_INT")));
        String type = firstNonEmpty(fields.get("*.build.type"), fields.get("TYPE"),
                tail == null ? null : tail[3]);
        String tags = firstNonEmpty(fields.get("*.build.tags"), fields.get("TAGS"),
                tail == null ? null : tail[4]);
        setStagedProp(PIF_BUILD_TYPE_PROP, type);
        setStagedProp(PIF_BUILD_TAGS_PROP, tags);
        String product = firstNonEmpty(fields.get("PRODUCT"), head == null ? null : head[1]);
        String release = firstNonEmpty(fields.get("RELEASE"),
                fingerprintRelease(fields.get("FINGERPRINT")));
        String incremental = firstNonEmpty(fields.get("INCREMENTAL"), tail == null ? null : tail[2]);
        setStagedProp(PIF_BUILD_DESCRIPTION_PROP,
                product != null && type != null && release != null && buildId != null
                        && incremental != null && tags != null
                        ? product + "-" + type + " " + release + " " + buildId + " "
                                + incremental + " " + tags : null);
        setStagedProp(PIF_BUILD_FLAVOR_PROP,
                product != null && type != null ? product + "-" + type : null);
        stageCustomProps(fields);
    }

    private void clearPifPropOverrides() {
        setStagedProp(PIF_PRODUCT_PROP_PREFIX + "manufacturer", null);
        setStagedProp(PIF_PRODUCT_PROP_PREFIX + "brand", null);
        setStagedProp(PIF_PRODUCT_PROP_PREFIX + "model", null);
        setStagedProp(PIF_PRODUCT_PROP_PREFIX + "device", null);
        setStagedProp(PIF_PRODUCT_PROP_PREFIX + "name", null);
        setStagedProp(PIF_BUILD_ID_PROP, null);
        setStagedProp(PIF_SECURITY_PATCH_PROP, null);
        setStagedProp(PIF_API_LEVEL_PROP, null);
        setStagedProp(PIF_BUILD_TYPE_PROP, null);
        setStagedProp(PIF_BUILD_TAGS_PROP, null);
        setStagedProp(PIF_BUILD_DESCRIPTION_PROP, null);
        setStagedProp(PIF_BUILD_FLAVOR_PROP, null);
        int previous = Math.min(SystemProperties.getInt(PIF_CUSTOM_COUNT_PROP, 0),
                PIF_CUSTOM_SLOT_MAX);
        setStagedProp(PIF_CUSTOM_COUNT_PROP, null);
        for (int i = 0; i < previous; i++) setStagedProp(PIF_CUSTOM_SLOT_PREFIX + i, null);
    }

    private void stageCustomProps(Map<String, String> fields) {
        TreeMap<String, String> entries = new TreeMap<>();
        for (Map.Entry<String, String> entry : fields.entrySet()) {
            String key = entry.getKey();
            String value = entry.getValue();
            if (key.indexOf('.') < 0 && key.indexOf('*') < 0) continue;
            if (key.startsWith("persist.sys.pif.") || "*".equals(key)
                    || "*.build.id".equals(key) || "*.security_patch".equals(key)
                    || "*api_level".equals(key) || "*.build.type".equals(key)
                    || "*.build.tags".equals(key)) continue;
            if (value == null || value.isEmpty()) continue;
            String staged = key + "=" + value;
            if (staged.length() <= PROP_VALUE_MAX_CHARS) entries.put(key, staged);
        }
        int previous = Math.min(SystemProperties.getInt(PIF_CUSTOM_COUNT_PROP, 0),
                PIF_CUSTOM_SLOT_MAX);
        int count = 0;
        for (String value : entries.values()) {
            if (count >= PIF_CUSTOM_SLOT_MAX) break;
            setStagedProp(PIF_CUSTOM_SLOT_PREFIX + count, value);
            count++;
        }
        setStagedProp(PIF_CUSTOM_COUNT_PROP, count == 0 ? null : Integer.toString(count));
        for (int i = count; i < previous; i++) setStagedProp(PIF_CUSTOM_SLOT_PREFIX + i, null);
    }

    private static Map<String, String> parsePifConfig(String config) {
        Map<String, String> fields = new HashMap<>();
        if (config == null || config.trim().isEmpty()) return fields;
        try {
            if (config.trim().startsWith("{")) {
                JSONObject object = new JSONObject(config);
                java.util.Iterator<String> keys = object.keys();
                while (keys.hasNext()) {
                    String key = keys.next();
                    if (!object.isNull(key)) fields.put(key, object.get(key).toString());
                }
            } else {
                for (String raw : config.split("\\n")) {
                    String line = raw.trim();
                    if (line.isEmpty() || line.startsWith("#")) continue;
                    int equals = line.indexOf('=');
                    if (equals <= 0) continue;
                    String value = line.substring(equals + 1);
                    int comment = value.indexOf('#');
                    if (comment >= 0) value = value.substring(0, comment);
                    if (!value.trim().isEmpty()) fields.put(line.substring(0, equals).trim(),
                            value.trim());
                }
            }
        } catch (Exception e) {
            Slog.w(TAG, "Unable to parse PIF config for property staging", e);
        }
        return fields;
    }

    private static void setStagedProp(String name, String value) {
        String target = value == null ? "" : value;
        try {
            if (!target.equals(SystemProperties.get(name, ""))) SystemProperties.set(name, target);
        } catch (Exception e) {
            Slog.w(TAG, "Unable to stage " + name, e);
        }
    }

    private static String firstNonEmpty(String... values) {
        for (String value : values) {
            if (value != null && !value.trim().isEmpty()) return value.trim();
        }
        return null;
    }

    private static String[] fingerprintHead(String fingerprint) {
        if (fingerprint == null) return null;
        int colon = fingerprint.indexOf(':');
        if (colon < 0) return null;
        String[] parts = fingerprint.substring(0, colon).split("/");
        return parts.length == 3 ? parts : null;
    }

    private static String[] fingerprintTail(String fingerprint) {
        if (fingerprint == null) return null;
        int first = fingerprint.indexOf(':');
        int second = first < 0 ? -1 : fingerprint.indexOf(':', first + 1);
        if (second < 0) return null;
        String[] middle = fingerprint.substring(first + 1, second).split("/");
        String[] end = fingerprint.substring(second + 1).split("/");
        if (middle.length != 3 || end.length != 2) return null;
        return new String[] {middle[0], middle[1], middle[2], end[0], end[1]};
    }

    private static String fingerprintBuildId(String fingerprint) {
        String[] tail = fingerprintTail(fingerprint);
        return tail == null ? null : tail[1];
    }

    private static String fingerprintRelease(String fingerprint) {
        String[] tail = fingerprintTail(fingerprint);
        return tail == null ? null : tail[0];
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

    private void runRevocationCheck() {
        if (mReady && mActivated && mTrickyStoreOn) {
            TrickyStoreService.getInstance().checkRevocationIfDue();
        }
        if (mReady) BackgroundThread.getHandler().postDelayed(mRevocationCheck,
                REVOCATION_INTERVAL_MS);
    }

    private void onPifConfigChanged() {
        if (!mActivated) return;
        String config = getCached(Settings.Secure.SPOOF_PIF_CONFIG);
        if (config != null && !config.trim().isEmpty()) return;

        clearPifPropOverrides();
        killGmsFamily();
        Slog.i(TAG, "PIF config cleared; dropped staged property overrides");
    }

    /** The portable scheduled part of EvoX: revocation and official keybox refresh. */
    private void performScheduledRefresh() {
        enforceTensorSpoofExpiry();
        if (!mActivated) return;
        refreshNow();
        long delay = REFRESH_INTERVAL_MS;
        if (isBootstrapPending() && mBootstrapRetries < BOOTSTRAP_MAX_RETRIES) {
            mBootstrapRetries++;
            delay = BOOTSTRAP_RETRY_MS;
        }
        BackgroundThread.getHandler().postDelayed(this::performScheduledRefresh, delay);
    }

    private boolean isBootstrapPending() {
        if (!mTrickyStoreOn || !canRefreshOfficialKeybox()) return false;
        return TextUtils.isEmpty(readSetting(Settings.Secure.SPOOF_TRICKYSTORE_KEYBOX));
    }

    private void refreshNow() {
        if (!mActivated) return;
        try {
            refreshKeyboxIfStale();
        } catch (Exception e) {
            Slog.w(TAG, "Official keybox refresh failed", e);
        }
        if (mTrickyStoreOn) {
            TrickyStoreService.getInstance().checkRevocationIfDue();
        }
        syncKeyboxAlerts();
    }

    private boolean isDuckRkpEnabled() {
        try {
            return mDuckRkpManager.getState().getBoolean("active", false);
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * The Refined Settings screen stores a URL in the source setting, while EvoX stores
     * "official"/"user" there. Support both formats without ever replacing an untracked
     * user keybox. The separate provenance keys are framework-owned and invisible to the UI.
     */
    private boolean canRefreshOfficialKeybox() {
        if (!mActivated || !mTrickyStoreOn || isDuckRkpEnabled()) return false;
        String source = readSecure(KEYBOX_SOURCE_KEY);
        if (KEYBOX_SOURCE_USER.equalsIgnoreCase(source)) return false;
        if (KEYBOX_SOURCE_OFFICIAL.equalsIgnoreCase(source)) return true;
        if (!source.isEmpty()) return false;

        String raw = readSetting(Settings.Secure.SPOOF_TRICKYSTORE_KEYBOX);
        if (TextUtils.isEmpty(raw)) return true;
        String xml = TrickyStoreService.decodeKeybox(raw);
        String managedHash = readSecure(KEYBOX_MANAGED_HASH_KEY);
        return KEYBOX_SOURCE_OFFICIAL.equals(readSecure(KEYBOX_MANAGED_KEY))
                && xml != null && sha256(xml).equals(managedHash);
    }

    private void refreshKeyboxIfStale() throws Exception {
        if (!canRefreshOfficialKeybox()) return;

        String xml = runBounded(() -> fetchOfficialKeybox());
        if (TextUtils.isEmpty(xml) || !looksLikeKeybox(xml)) {
            Slog.w(TAG, "Official keybox source did not return AndroidAttestation XML");
            return;
        }
        String currentXml = TrickyStoreService.decodeKeybox(
                readSetting(Settings.Secure.SPOOF_TRICKYSTORE_KEYBOX));
        if (currentXml != null && sha256(currentXml).equals(sha256(xml))) return;

        String problem = KeyBoxManager.validate(xml);
        if (problem != null) {
            Slog.w(TAG, "Official keybox rejected by framework validation: " + problem);
            return;
        }

        final int userId = mUserId;
        final String hash = sha256(xml);
        // Publish provenance before the keybox so the observer cannot classify our own write
        // as a user import. Do not store the downloaded keybox in source control or logs.
        Settings.Secure.putStringForUser(mResolver, KEYBOX_MANAGED_KEY,
                KEYBOX_SOURCE_OFFICIAL, userId);
        Settings.Secure.putStringForUser(mResolver, KEYBOX_MANAGED_HASH_KEY, hash, userId);
        Settings.Secure.putStringForUser(mResolver, Settings.Secure.SPOOF_TRICKYSTORE_KEYBOX,
                Base64.encodeToString(xml.getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP), userId);
        Settings.Secure.putLongForUser(mResolver, LAST_FETCHED_KEY,
                System.currentTimeMillis(), userId);
        Settings.Secure.putLongForUser(mResolver, REVOCATION_CHECK_KEY, 0L, userId);
        Settings.Secure.putStringForUser(mResolver, REVOCATION_STATUS_KEY, "", userId);
        Settings.Secure.putStringForUser(mResolver, REVOCATION_REASON_KEY, "", userId);
        refreshKey(Settings.Secure.SPOOF_TRICKYSTORE_KEYBOX);
        killGmsFamily();
        syncKeyboxAlerts();
        Slog.i(TAG, "Auto-refreshed the official keybox");
    }

    private String fetchOfficialKeybox() throws IOException {
        URL url = new URL(OFFICIAL_KEYBOX_URL);
        for (int redirect = 0; ; redirect++) {
            if (!"https".equalsIgnoreCase(url.getProtocol()) || url.getHost().isEmpty()) {
                throw new IOException("Official keybox URL is not HTTPS");
            }
            HttpURLConnection connection = (HttpURLConnection) url.openConnection();
            connection.setInstanceFollowRedirects(false);
            connection.setConnectTimeout(10_000);
            connection.setReadTimeout(10_000);
            connection.setUseCaches(false);
            try {
                int response = connection.getResponseCode();
                if (response >= 300 && response < 400) {
                    if (redirect >= MAX_KEYBOX_REDIRECTS) {
                        throw new IOException("Too many keybox redirects");
                    }
                    String location = connection.getHeaderField("Location");
                    if (location == null || location.trim().isEmpty()) {
                        throw new IOException("Keybox redirect has no location");
                    }
                    url = new URL(url, location.trim());
                    continue;
                }
                if (response < 200 || response >= 300) {
                    throw new IOException("Keybox HTTP " + response);
                }
                return readLimitedUtf8(connection.getInputStream(), MAX_KEYBOX_BYTES).trim();
            } finally {
                connection.disconnect();
            }
        }
    }

    private static String readLimitedUtf8(InputStream input, int maxBytes) throws IOException {
        try (InputStream stream = input) {
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            int total = 0;
            int count;
            while ((count = stream.read(buffer)) != -1) {
                if (count > maxBytes - total) throw new IOException("Response is too large");
                output.write(buffer, 0, count);
                total += count;
            }
            return new String(output.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    private <T> T runBounded(Callable<T> task) throws Exception {
        Future<T> future = mNetworkExecutor.submit(task);
        try {
            return future.get(REFRESH_STEP_DEADLINE_MS, TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            future.cancel(true);
            throw e;
        }
    }

    private static boolean looksLikeKeybox(String xml) {
        if (xml == null || !xml.trim().startsWith("<")) return false;
        String head = xml.substring(0, Math.min(xml.length(), 4096));
        return head.contains("AndroidAttestation") || head.contains("Keybox");
    }

    private void noteKeyboxProvenance(String raw) {
        String source = readSecure(KEYBOX_SOURCE_KEY);
        String xml = TrickyStoreService.decodeKeybox(raw);
        if (xml == null) {
            Settings.Secure.putStringForUser(mResolver, KEYBOX_MANAGED_KEY, "", mUserId);
            Settings.Secure.putStringForUser(mResolver, KEYBOX_MANAGED_HASH_KEY, "", mUserId);
            return;
        }
        String hash = sha256(xml);
        if (KEYBOX_SOURCE_OFFICIAL.equalsIgnoreCase(source)
                || (KEYBOX_SOURCE_OFFICIAL.equals(readSecure(KEYBOX_MANAGED_KEY))
                && hash.equals(readSecure(KEYBOX_MANAGED_HASH_KEY)))) {
            return;
        }
        Settings.Secure.putStringForUser(mResolver, KEYBOX_MANAGED_KEY, KEYBOX_SOURCE_USER, mUserId);
        Settings.Secure.putStringForUser(mResolver, KEYBOX_MANAGED_HASH_KEY, hash, mUserId);
    }

    private String readSecure(String key) {
        String value = Settings.Secure.getStringForUser(mResolver, key, mUserId);
        return value == null ? "" : value.trim();
    }

    private static String sha256(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(value.trim().getBytes(StandardCharsets.UTF_8));
            StringBuilder result = new StringBuilder(digest.length * 2);
            for (byte b : digest) result.append(String.format("%02x", b));
            return result.toString();
        } catch (Exception e) {
            return value == null ? "" : value.trim();
        }
    }

    private String alertKeyboxXml() {
        if (!mActivated || !mTrickyStoreOn || isDuckRkpEnabled()) return null;
        String raw = getCached(Settings.Secure.SPOOF_TRICKYSTORE_KEYBOX);
        return raw == null ? null : TrickyStoreService.decodeKeybox(raw);
    }

    private boolean isUserKeybox() {
        String source = readSecure(KEYBOX_SOURCE_KEY);
        if (KEYBOX_SOURCE_USER.equalsIgnoreCase(source) || !source.isEmpty()
                && !KEYBOX_SOURCE_OFFICIAL.equalsIgnoreCase(source)) return true;
        if (KEYBOX_SOURCE_USER.equals(readSecure(KEYBOX_MANAGED_KEY))) return true;
        String raw = getCached(Settings.Secure.SPOOF_TRICKYSTORE_KEYBOX);
        return !TextUtils.isEmpty(raw) && !canRefreshOfficialKeybox();
    }

    private void syncKeyboxAlerts() {
        mKeyboxAlerts.sync(alertKeyboxXml(), isUserKeybox());
    }

    private void onRevocationChecked(String xml, String status, String reason) {
        Settings.Secure.putLongForUser(mResolver, REVOCATION_CHECK_KEY,
                System.currentTimeMillis(), UserHandle.USER_SYSTEM);
        Settings.Secure.putStringForUser(mResolver, REVOCATION_STATUS_KEY, status,
                UserHandle.USER_SYSTEM);
        Settings.Secure.putStringForUser(mResolver, REVOCATION_REASON_KEY, reason,
                UserHandle.USER_SYSTEM);
        mKeyboxAlerts.onRevocationChecked(xml, alertKeyboxXml(), isUserKeybox(), status, reason);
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

    private void killGmsFamily() {
        if (!mActivated) return;
        try {
            ActivityManager am = getContext().getSystemService(ActivityManager.class);
            if (am == null) return;
            for (String packageName : GMS_FAMILY) {
                am.forceStopPackageAsUser(packageName, mUserId);
            }
        } catch (Throwable t) {
            Slog.w(TAG, "Failed to restart the GMS family", t);
        }
    }

    private void scheduleTensorSpoofExpiry() {
        BackgroundThread.getHandler().removeCallbacks(mTensorSpoofExpiry);
        long expiresAt = Settings.Secure.getLongForUser(
                mResolver, TENSOR_SPOOF_EXPIRES_KEY, 0L, UserHandle.USER_SYSTEM);
        if (expiresAt <= 0L) return;
        BackgroundThread.getHandler().postDelayed(mTensorSpoofExpiry,
                Math.max(0L, expiresAt - System.currentTimeMillis()));
    }

    private void enforceTensorSpoofExpiry() {
        long expiresAt = Settings.Secure.getLongForUser(
                mResolver, TENSOR_SPOOF_EXPIRES_KEY, 0L, UserHandle.USER_SYSTEM);
        if (expiresAt <= 0L) return;
        if (System.currentTimeMillis() < expiresAt) {
            scheduleTensorSpoofExpiry();
            return;
        }
        Settings.Secure.putLongForUser(mResolver, TENSOR_SPOOF_EXPIRES_KEY, 0L,
                UserHandle.USER_SYSTEM);
        if (Settings.Secure.getIntForUser(mResolver, TENSOR_SPOOF_KEY, 0,
                UserHandle.USER_SYSTEM) == 0) return;
        Settings.Secure.putIntForUser(mResolver, TENSOR_SPOOF_KEY, 0, UserHandle.USER_SYSTEM);
        forceStopTensorTargets();
        Slog.i(TAG, "Timed Tensor spoof session expired");
    }

    private void forceStopTensorTargets() {
        if (!mActivated) return;
        String raw = Settings.Secure.getStringForUser(
                mResolver, TENSOR_TARGETS_KEY, UserHandle.USER_SYSTEM);
        if (TextUtils.isEmpty(raw)) return;
        try {
            ActivityManager am = getContext().getSystemService(ActivityManager.class);
            if (am == null) return;
            for (String packageName : raw.split(",")) {
                if (!TextUtils.isEmpty(packageName.trim())) {
                    am.forceStopPackageAsUser(packageName.trim(), mUserId);
                }
            }
        } catch (Throwable t) {
            Slog.w(TAG, "Failed to restart Tensor spoof targets", t);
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
        TrickyStoreService.Mode mode = getTrickyStoreMode(packageName);
        return mode != null && mode != TrickyStoreService.Mode.SKIP;
    }

    private boolean isKeyboxPackage(String packageName) {
        TrickyStoreService.Mode mode = getTrickyStoreMode(packageName);
        return mode != null && mode != TrickyStoreService.Mode.SKIP;
    }

    /** Parses the exact target policy used by TrickyStoreService for Binder authorization. */
    private TrickyStoreService.Mode getTrickyStoreMode(String packageName) {
        if (packageName == null || packageName.isEmpty()) return null;
        String content = getCached(Settings.Secure.SPOOF_TRICKYSTORE_TARGET);
        if (content == null) content = TrickyStoreService.DEFAULT_TARGET_LIST;
        content = content.trim();
        if (content.isEmpty()) return null;
        if (content.startsWith("[")) {
            try {
                JSONArray targets = new JSONArray(content);
                for (int i = 0; i < targets.length(); i++) {
                    JSONObject target = targets.optJSONObject(i);
                    if (target == null
                            || !packageName.equals(target.optString("package", "").trim())) {
                        continue;
                    }
                    try {
                        return TrickyStoreService.Mode.valueOf(
                                target.optString("mode", "AUTO").trim()
                                        .toUpperCase(java.util.Locale.ROOT));
                    } catch (IllegalArgumentException e) {
                        return TrickyStoreService.Mode.AUTO;
                    }
                }
            } catch (Exception e) {
                Slog.w(TAG, "Ignoring invalid TrickyStore target JSON for Binder authorization", e);
            }
            return null;
        }
        for (String raw : content.split("\\r?\\n")) {
            String target = raw.trim();
            if (target.isEmpty() || target.startsWith("#")) continue;
            TrickyStoreService.Mode mode = TrickyStoreService.Mode.AUTO;
            char suffix = target.charAt(target.length() - 1);
            if (suffix == '!') {
                mode = TrickyStoreService.Mode.GENERATE;
                target = target.substring(0, target.length() - 1).trim();
            } else if (suffix == '?') {
                mode = TrickyStoreService.Mode.LEAF_HACK;
                target = target.substring(0, target.length() - 1).trim();
            } else if (suffix == '-') {
                mode = TrickyStoreService.Mode.SKIP;
                target = target.substring(0, target.length() - 1).trim();
            }
            if (packageName.equals(target)) return mode;
        }
        return null;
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

    @Override
    public String getPifConfig() {
        return mLocalService.getPifConfig();
    }

    @Override
    public String getGamePropsConfig() {
        return mLocalService.getGamePropsConfig();
    }

    @Override
    public String getTrickyStoreTarget() {
        return mLocalService.getTrickyStoreTarget();
    }

    @Override
    public String getTrickyStoreKeyBox() {
        return mLocalService.getTrickyStoreKeyBox();
    }

    @Override
    public String getTrickyStorePatch() {
        return mLocalService.getTrickyStorePatch();
    }

    @Override
    public DuckRkpManager getDuckRkpManager() {
        return mDuckRkpManager;
    }

    private final class LocalService implements AxSpoofManagerInternal {
        @Override
        public String getPifConfig() {
            return mActivated && mPifOn ? getCached(Settings.Secure.SPOOF_PIF_CONFIG) : null;
        }

        @Override
        public String getPifSpoofPhotos() {
            return mActivated && mPifOn ? getCached(Settings.Secure.SPOOF_PIF_PHOTOS) : null;
        }

        @Override
        public String getPifSpoofNetflix() {
            return mActivated && mPifOn ? getCached(Settings.Secure.SPOOF_PIF_NETFLIX) : null;
        }

        @Override
        public String getPifSpoofSnapchat() {
            return mActivated && mPifOn ? getCached(Settings.Secure.SPOOF_PIF_SNAPCHAT) : null;
        }

        @Override
        public String getGamePropsConfig() {
            return mActivated ? getCached(Settings.Secure.SPOOF_GAMEPROPS_CONFIG) : null;
        }

        @Override
        public String getTrickyStoreTarget() {
            return mActivated && mTrickyStoreOn
                    ? getCached(Settings.Secure.SPOOF_TRICKYSTORE_TARGET) : null;
        }

        @Override
        public String getTrickyStoreKeyBox() {
            return mActivated && mTrickyStoreOn
                    ? getCached(Settings.Secure.SPOOF_TRICKYSTORE_KEYBOX) : null;
        }

        @Override
        public String getTrickyStorePatch() {
            return mActivated && mTrickyStoreOn
                    ? getCached(Settings.Secure.SPOOF_TRICKYSTORE_PATCH) : null;
        }

        @Override
        public boolean isAuthorizedCaller(String[] packages) {
            if (!mActivated || packages == null) return false;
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
            if (!mActivated || packages == null) return false;
            for (String packageName : packages) {
                if (isKeyboxPackage(packageName)) return true;
            }
            return false;
        }
    }
}

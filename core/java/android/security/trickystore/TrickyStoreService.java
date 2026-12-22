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

package android.security.trickystore;

import android.app.ActivityManager;
import android.app.IActivityManager;
import android.os.RemoteException;
import android.os.Process;
import android.os.SystemClock;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.JsonReader;
import android.util.Log;

import java.io.IOException;
import java.io.StringReader;
import java.security.MessageDigest;
import java.util.Collections;
import java.util.HashMap;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/**
 * @hide
 */
public class TrickyStoreService {
    private static final String TAG = "TrickyStoreService";

    private static TrickyStoreService sInstance;

    private static final class FetchResult {
        final boolean success;
        final String value;

        FetchResult(boolean success, String value) {
            this.success = success;
            this.value = value;
        }
    }

    private static final class PatchConfig {
        final CustomPatchLevel global;
        final Map<String, CustomPatchLevel> byPackage;

        PatchConfig(CustomPatchLevel global, Map<String, CustomPatchLevel> byPackage) {
            this.global = global;
            this.byPackage = Collections.unmodifiableMap(new HashMap<>(byPackage));
        }
    }

    private static final class PatchConfigBuilder {
        CustomPatchLevel global;
        final Map<String, CustomPatchLevel> byPackage = new HashMap<>();

        PatchConfig build() {
            return new PatchConfig(global, byPackage);
        }
    }

    // Revocation is checked asynchronously so attestation never blocks on the network.
    // Results are logging-only; neither a live nor an offline result changes keybox state.
    private static final boolean ENABLE_REVOCATION_CHECK = true;

    // Publish package policy atomically. An attestation cannot see half a refresh.
    private volatile Map<String, Mode> mPackageModes = Collections.emptyMap();

    private volatile Boolean mTeeBroken = null;
    // A "healthy" result is cached for the process lifetime; a "broken" one is
    // re-checked after this long, so one transient keystore failure (early boot,
    // exhausted RKP key pool) doesn't force GENERATE mode until the next reboot.
    private static final long TEE_RECHECK_COOLDOWN_MS = 5L * 60 * 1000L;
    private volatile long mTeeCheckedAtMs = 0L;
    private volatile long mLastRevocationAttemptMs = 0L;
    private volatile long mLastTargetsRefreshMs = 0L;
    private static final long TARGETS_REFRESH_COOLDOWN_MS = 5_000L;
    // Most attestations call into keybox and patch configuration repeatedly. These
    // cooldowns avoid synchronous ActivityManager Binder calls on every request.
    // Explicit refreshKeyBox()/refreshPatchLevel() still bypass the cooldown.
    private static final long CONFIG_REFRESH_COOLDOWN_MS = 5_000L;
    private final Object mKeyboxRefreshLock = new Object();
    private final Object mPatchRefreshLock = new Object();
    private final Object mRevocationLock = new Object();
    private volatile long mLastKeyboxRefreshElapsedMs = 0L;
    private volatile long mLastPatchRefreshElapsedMs = 0L;
    private static final long REVOCATION_CHECK_COOLDOWN_MS = 24 * 60 * 60 * 1000L;
    private static final long REVOCATION_RETRY_MS = 60 * 60 * 1000L;
    private static final long CACHE_TRUST_WINDOW_MS = 7L * 24 * 60 * 60 * 1000L;
    private static final int MAX_KEYBOX_PAYLOAD_CHARS = 2 * 1024 * 1024;
    private static final java.io.File REVOCATION_CACHE_FILE =
        new java.io.File("/data/system/trickystore/revocation_cache.json");
    private static final java.io.File REVOCATION_CHECKED_FILE =
        new java.io.File("/data/system/trickystore/revocation_checked_at");
    private static final int MAX_REVOCATION_RESPONSE_BYTES = 2 * 1024 * 1024;
    private volatile boolean mRevocationCacheLoaded;
    private volatile Map<String, CachedRevocation> mCachedRevocations =
            Collections.emptyMap();

    /** Revocation status reported to the system-server integration. */
    public static final String REVOCATION_OK = "OK";
    public static final String REVOCATION_REVOKED = "REVOKED";
    public static final String REVOCATION_SUSPENDED = "SUSPENDED";

    public interface RevocationListener {
        void onRevocationChecked(String keyboxXml, String status, String reason);
    }

    private volatile RevocationListener mRevocationListener;
    private volatile PatchConfig mPatchConfig =
            new PatchConfig(null, Collections.emptyMap());
    // Attesting through a hooked process breaks STRONG — always skipped
    // regardless of what mode the target list has for them, and never
    // auto-targeted by AxSpoofManager. Shared so the two can't drift apart.
    public static final java.util.Set<String> XPOSED_PACKAGES = java.util.Set.of(
            "org.lsposed.manager",
            "io.github.lsposed.manager",
            "de.robv.android.xposed.installer",
            "org.meowcat.edxposed.manager",
            "com.solohsu.android.edxp.manager",
            "io.va.exposed",
            "com.topjohnwu.lsplant.manager",
            "me.weishu.exposed"
    );
    public static final java.util.Set<String> UNNECESSARY_PACKAGES = java.util.Set.of(
            "com.topjohnwu.magisk", "io.github.vvb2060.magisk", "io.github.huskydg.magisk",
            "me.weishu.kernelsu", "com.rifsxd.ksunext", "com.sukisu.ultra",
            "me.bmax.apatch", "me.garfieldhan.apatch.next", "com.termux",
            "bin.mt.plus", "bin.mt.plus.canary", "xzr.konabess",
            "io.github.a13e300.ksuwebui", "moe.shizuku.privileged.api",
            "com.dergoogler.mmrl", "com.dergoogler.mmrl.wx", "org.swiftapps.swiftbackup",
            "com.google.android.apps.docs.editors.docs", "com.google.android.apps.docs.editors.sheets",
            "com.google.android.apps.docs.editors.slides", "com.google.android.keep",
            "com.google.android.apps.maps", "com.google.earth", "com.google.android.apps.translate",
            "com.android.chrome", "com.google.android.youtube", "com.google.android.apps.youtube.music",
            "org.zwanoo.android.speedtest"
    );
    public static final java.util.Set<String> AUTO_TARGET_EXCLUDED_PACKAGES = java.util.Set.of(
            "com.looker.droidify", "com.aurora.store", "io.github.muntashirakon.AppManager",
            "io.github.muntashirakon.AppManager.debug", "com.tsng.hidemyapplist",
            "org.frknkrc44.hma_oss", "eu.darken.sdmse", "me.gm.cleaner",
            "com.speedsoftware.rootexplorer", "com.mixplorer", "com.merxury.blocker",
            "rikka.appops", "com.piriform.ccleaner", "io.github.vvb2060.magisk.lite",
            "com.resukisu.resukisu", "com.v2ray.ang", "com.github.shadowsocks",
            "com.github.metacubex.clash.meta", "com.github.kr328.clash.monet"
    );
    private static final String[] AUTO_TARGET_EXCLUDED_PREFIXES = {
            "org.fdroid.", "org.lsposed.", "io.github.lsposed."
    };

    public static boolean isAutoTargetExcluded(String pkg) {
        if (pkg == null || XPOSED_PACKAGES.contains(pkg)
                || UNNECESSARY_PACKAGES.contains(pkg)
                || AUTO_TARGET_EXCLUDED_PACKAGES.contains(pkg)) {
            return true;
        }
        for (String prefix : AUTO_TARGET_EXCLUDED_PREFIXES) {
            if (pkg.startsWith(prefix)) return true;
        }
        return false;
    }
    // Default TrickyStore targets, in the same syntax as SPOOF_TRICKYSTORE_TARGET:
    // "pkg" is AUTO, "pkg?" leaf hack, "pkg!" cert generation, "pkg-" skip.
    // AxSpoofManager writes this into a target setting that was never set, so a
    // fresh install attests GMS and friends by default.
    public static final String DEFAULT_TARGET_LIST = String.join("\n",
            "android",
            // GMS and friends, AUTO mode
            "com.android.vending",
            "com.google.android.gsf",
            "com.google.android.gms",
            "com.google.android.contactkeys",
            "com.google.android.ims",
            "com.google.android.safetycore",
            "com.google.android.apps.walletnfcrel",
            "com.google.android.apps.nbu.paisa.user",
            // Cert generation
            "com.revolut.revolut!",
            // Key attestation checkers, leaf hack
            "io.github.qwq233.keyattestation?",
            "io.github.vvb2060.keyattestation?",
            "io.github.vvb2060.mahoshojo?",
            "icu.nullptr.nativetest?",
            "com.reveny.nativecheck?",
            "com.zhenxi.hunter?",
            "com.android.nativetest?",
            "io.liankong.riskdetector?",
            "luna.safe.luna?",
            "com.eltavine.duckdetector?",
            "com.rem01gaming.disclosure?",
            "wu.keyChain.test?",
            "com.kikyps.crackme?",
            "com.chunqiunativecheck?"
    );
    private volatile String mLastKeyboxFingerprint = null;

    private static final class CachedRevocation {
        final String status;
        final long checkedAtMs;

        CachedRevocation(String status, long checkedAtMs) {
            this.status = status;
            this.checkedAtMs = checkedAtMs;
        }
    }

    private final KeyBoxManager mKeyBoxManager;

    /** @hide */
    public enum Mode {
        AUTO, LEAF_HACK, GENERATE, SKIP
    }

    /** @hide */
    public static class CustomPatchLevel {
        public final String system;
        public final String vendor;
        public final String boot;
        public final String all;

        public CustomPatchLevel(String system, String vendor, String boot, String all) {
            this.system = system;
            this.vendor = vendor;
            this.boot = boot;
            this.all = all;
        }
    }

    private TrickyStoreService() {
        mKeyBoxManager = new KeyBoxManager();
    }

    public static synchronized TrickyStoreService getInstance() {
        if (sInstance == null) {
            sInstance = new TrickyStoreService();
            sInstance.initialize();
        }
        return sInstance;
    }

    public void initialize() {
        refreshTargets();
        refreshKeyBox();
        refreshPatchLevel();
        Log.i(TAG, "TrickyStoreService initialized");
    }

    private FetchResult fetchFromAms(Fetcher fetcher) {
        try {
            IActivityManager am = ActivityManager.getService();
            if (am == null) {
                Log.w(TAG, "ActivityManager not ready, retaining last trickystore configuration");
                return new FetchResult(false, null);
            }
            return new FetchResult(true, fetcher.fetch(am));
        } catch (Exception e) {
            Log.e(TAG, "Failed to fetch trickystore config; retaining existing values", e);
            return new FetchResult(false, null);
        }
    }

    private interface Fetcher {
        String fetch(IActivityManager am) throws RemoteException;
    }

    public synchronized void refreshTargets() {
        FetchResult fetched = fetchFromAms(am -> am.getSpoofTrickyStoreTarget());
        if (!fetched.success) return;
        if (fetched.value == null || fetched.value.trim().isEmpty()) {
            mPackageModes = Collections.emptyMap();
            return;
        }
        String content = fetched.value.trim();
        try {
            Map<String, Mode> parsed = content.startsWith("[")
                    ? parseTargetsJson(content) : parseTargetsText(content);
            mPackageModes = Collections.unmodifiableMap(parsed);
            Log.i(TAG, "Updated target policies: " + parsed.size());
        } catch (Exception e) {
            Log.e(TAG, "Invalid target policies; retaining previous configuration", e);
        }
    }

    private Map<String, Mode> parseTargetsText(String content) {
        Map<String, Mode> parsed = new HashMap<>();
        for (String raw : content.split("\n")) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }

            if (line.endsWith("!")) {
                String pkg = line.substring(0, line.length() - 1).trim();
                if (!pkg.isEmpty()) parsed.put(pkg, Mode.GENERATE);
            } else if (line.endsWith("?")) {
                String pkg = line.substring(0, line.length() - 1).trim();
                if (!pkg.isEmpty()) parsed.put(pkg, Mode.LEAF_HACK);
            } else if (line.endsWith("-")) {
                String pkg = line.substring(0, line.length() - 1).trim();
                if (!pkg.isEmpty()) parsed.put(pkg, Mode.SKIP);
            } else {
                parsed.put(line, Mode.AUTO);
            }
        }
        return parsed;
    }

    private Map<String, Mode> parseTargetsJson(String content) throws IOException {
        Map<String, Mode> parsed = new HashMap<>();
        try (JsonReader reader = new JsonReader(new StringReader(content))) {
            reader.beginArray();
            while (reader.hasNext()) {
                reader.beginObject();
                String pkg = null;
                String modeStr = "AUTO";
                while (reader.hasNext()) {
                    String key = reader.nextName();
                    if ("package".equals(key)) {
                        pkg = reader.nextString();
                    } else if ("mode".equals(key)) {
                        modeStr = reader.nextString();
                    } else {
                        reader.skipValue();
                    }
                }
                reader.endObject();
                if (pkg == null) continue;
                Mode mode;
                try {
                    mode = Mode.valueOf(modeStr.toUpperCase());
                } catch (IllegalArgumentException e) {
                    mode = Mode.AUTO;
                }
                if (!pkg.trim().isEmpty()) parsed.put(pkg.trim(), mode);
            }
            reader.endArray();
        }
        return parsed;
    }

    public void refreshKeyBox() {
        synchronized (mKeyboxRefreshLock) {
            mLastKeyboxRefreshElapsedMs = SystemClock.elapsedRealtime();
            refreshKeyBoxLocked();
        }
    }

    private void refreshKeyBoxLocked() {
        FetchResult fetched = fetchFromAms(am -> am.getSpoofTrickyStoreKeyBox());
        if (!fetched.success) return;
        String raw = fetched.value;
        if (raw == null || raw.trim().isEmpty()) {
            // A successful empty response means the config was explicitly deleted.
            mKeyBoxManager.clear();
            mLastKeyboxFingerprint = null;
            return;
        }
        String xml = decodeKeybox(raw);
        if (xml == null) {
            Log.e(TAG, "Keybox payload not recognised as XML or base64-encoded XML");
            return;
        }
        String fingerprint = sha256(raw);
        List<String> serials = extractCertSerials(xml);
        if (fingerprint.equals(mLastKeyboxFingerprint)) {
            return;
        }
        try {
            String problem = keyboxProblem(xml);
            if (problem != null) {
                mLastKeyboxFingerprint = null;
                Log.e(TAG, "Keybox validation failed: " + problem);
                return;
            }
            if (ENABLE_REVOCATION_CHECK) {
                checkKeyboxRevocation(xml, serials);
            }
            if (!mKeyBoxManager.parseKeybox(xml)) {
                // Rejected as incomplete: the previous keyboxes stay loaded. Don't record
                // this payload as applied, so the next read looks at it again.
                mLastKeyboxFingerprint = null;
                return;
            }
            if (mKeyBoxManager.hasKeyboxes()) {
                mLastKeyboxFingerprint = fingerprint;
                Log.i(TAG, "Keybox updated successfully");
            } else {
                mLastKeyboxFingerprint = null;
                Log.e(TAG, "Keybox parse produced no usable entries");
            }
        } catch (Exception e) {
            mLastKeyboxFingerprint = null;
            Log.e(TAG, "Failed to update keybox", e);
        }
    }

    private static final java.util.regex.Pattern KEY_ECDSA =
            java.util.regex.Pattern.compile(
                    "<Key\\s[^>]*?algorithm\\s*=\\s*[\\\"'](?:ecdsa|ec)[\\\"']",
                    java.util.regex.Pattern.CASE_INSENSITIVE);
    private static final java.util.regex.Pattern KEY_RSA =
            java.util.regex.Pattern.compile(
                    "<Key\\s[^>]*?algorithm\\s*=\\s*[\\\"']rsa[\\\"']",
                    java.util.regex.Pattern.CASE_INSENSITIVE);

    /** Structural validation shared by the framework loader and Settings importers. */
    public static String keyboxProblem(String xml) {
        if (xml == null || xml.trim().isEmpty()) return "Keybox is empty";
        if (!KEY_ECDSA.matcher(xml).find() && !KEY_RSA.matcher(xml).find()) {
            return "No ECDSA or RSA key block";
        }
        if (!xml.contains("<serial>") && !xml.contains("DeviceID")) {
            return "No serial or DeviceID";
        }
        return null;
    }

    private static String sha256(String text) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(text.getBytes(StandardCharsets.UTF_8));
            return AttestationUtils.bytesToHex(digest);
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    /** Handle leading BOM and zero-width markers before identifying XML or base64. */
    private static String stripLeadingKeyboxMarkers(String text) {
        int index = 0;
        while (index < text.length()) {
            char ch = text.charAt(index);
            if (!Character.isWhitespace(ch) && ch != '\uFEFF' && ch != '\u200B'
                    && ch != '\u200C' && ch != '\u200D' && ch != '\u2060') {
                break;
            }
            index++;
        }
        return text.substring(index).trim();
    }

    public static String decodeKeybox(String payload) {
        if (payload == null) return null;
        String trimmed = stripLeadingKeyboxMarkers(payload);
        if (trimmed.startsWith("<")) {
            return trimmed;
        }
        String compact = trimmed.replaceAll("\\s", "");
        if (compact.isEmpty() || compact.length() > MAX_KEYBOX_PAYLOAD_CHARS) {
            return null;
        }
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(compact);
        } catch (IllegalArgumentException standardFailure) {
            try {
                decoded = Base64.getUrlDecoder().decode(compact);
            } catch (IllegalArgumentException urlFailure) {
                return null;
            }
        }
        if (decoded.length > MAX_KEYBOX_PAYLOAD_CHARS) return null;
        String asXml = stripLeadingKeyboxMarkers(new String(decoded, StandardCharsets.UTF_8));
        if (asXml.startsWith("<")) {
            return asXml;
        }
        return null;
    }

    public void refreshPatchLevel() {
        synchronized (mPatchRefreshLock) {
            mLastPatchRefreshElapsedMs = SystemClock.elapsedRealtime();
            refreshPatchLevelLocked();
        }
    }

    private void refreshPatchLevelLocked() {
        FetchResult fetched = fetchFromAms(am -> am.getSpoofTrickyStorePatch());
        if (!fetched.success) return;
        String content = fetched.value;
        if (content == null || content.trim().isEmpty()) {
            mPatchConfig = new PatchConfig(null, Collections.emptyMap());
            return;
        }
        try {
            PatchConfigBuilder next = new PatchConfigBuilder();
            String trimmed = content.trim();
            if (trimmed.startsWith("{")) {
                parsePatchJson(trimmed, next);
            } else {
                parsePatchText(trimmed, next);
            }
            mPatchConfig = next.build();
        } catch (Exception e) {
            Log.e(TAG, "Invalid patch levels; retaining previous configuration", e);
        }
    }

    private void parsePatchText(String content, PatchConfigBuilder next) {
        String currentPackage = null;
        String system = null, vendor = null, boot = null, all = null;

        for (String raw : content.split("\n")) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;

            if (line.startsWith("[") && line.endsWith("]")) {
                flushPatchSection(next, currentPackage, system, vendor, boot, all);
                currentPackage = line.substring(1, line.length() - 1).trim();
                system = vendor = boot = all = null;
                continue;
            }

            int idx = line.indexOf('=');
            if (idx > 0) {
                String key = line.substring(0, idx).trim().toLowerCase();
                String value = line.substring(idx + 1).trim();
                switch (key) {
                    case "system": system = value; break;
                    case "vendor": vendor = value; break;
                    case "boot":   boot   = value; break;
                    case "all":    all    = value; break;
                }
            } else {
                all = line;
            }
        }
        flushPatchSection(next, currentPackage, system, vendor, boot, all);
    }

    // YYYY-MM[-DD], where each component may be a placeholder or a fixed number.
    private static final java.util.regex.Pattern PATCH_TEMPLATE = java.util.regex.Pattern
            .compile("^(YYYY|\\d{4})-(MM|\\d{2})(?:-(DD|\\d{2}))?$");

    /** Resolve date placeholders using UTC; preserve fixed dates and invalid values. */
    public static String resolvePatchTemplate(String value) {
        if (value == null) return null;
        String trimmed = value.trim();
        java.util.Calendar now = java.util.Calendar.getInstance(
                java.util.TimeZone.getTimeZone("UTC"));
        int currentYear = now.get(java.util.Calendar.YEAR);
        int currentMonth = now.get(java.util.Calendar.MONTH) + 1;
        int currentDay = now.get(java.util.Calendar.DAY_OF_MONTH);
        if ("today".equalsIgnoreCase(trimmed)) {
            return String.format(java.util.Locale.US, "%04d-%02d-%02d",
                    currentYear, currentMonth, currentDay);
        }
        java.util.regex.Matcher matcher = PATCH_TEMPLATE.matcher(trimmed);
        if (!matcher.matches()) return trimmed;
        boolean yearPlaceholder = "YYYY".equals(matcher.group(1));
        boolean monthPlaceholder = "MM".equals(matcher.group(2));
        boolean dayPlaceholder = "DD".equals(matcher.group(3));
        if (!yearPlaceholder && !monthPlaceholder && !dayPlaceholder) return trimmed;

        int year = yearPlaceholder ? currentYear : Integer.parseInt(matcher.group(1));
        int month = monthPlaceholder ? currentMonth : Integer.parseInt(matcher.group(2));
        if (year < 1 || year > 9999 || month < 1 || month > 12) return trimmed;
        if (matcher.group(3) == null) {
            return String.format(java.util.Locale.US, "%04d-%02d", year, month);
        }
        int day = dayPlaceholder ? currentDay : Integer.parseInt(matcher.group(3));
        // Preserve a valid day across month transitions. Only templated dates clamp.
        int maxDay = java.time.YearMonth.of(year, month).lengthOfMonth();
        if (day < 1) return trimmed;
        day = Math.min(day, maxDay);
        return String.format(java.util.Locale.US, "%04d-%02d-%02d", year, month, day);
    }

    /** Parse checks can be used by Settings without storing anything locally. */
    public static boolean isValidPatchValue(String value) {
        if (value == null) return false;
        String trimmed = value.trim();
        if ("no".equalsIgnoreCase(trimmed) || "prop".equalsIgnoreCase(trimmed)) return true;
        return AttestationUtils.isValidPatchLevel(resolvePatchTemplate(trimmed));
    }

    /** Reject invalid patch input before publishing a complete configuration snapshot. */
    private static String resolveValidatedPatchValue(String value, String field, String pkg) {
        if (value == null) return null;
        if (!isValidPatchValue(value)) {
            throw new IllegalArgumentException("Invalid " + field + " patch level for "
                    + (pkg == null ? "global configuration" : "package " + pkg)
                    + ": " + value);
        }
        return resolvePatchTemplate(value);
    }

    private void flushPatchSection(PatchConfigBuilder next,
            String pkg, String system, String vendor, String boot, String all) {
        if (system == null && vendor == null && boot == null && all == null) return;
        String resolvedAll = resolveValidatedPatchValue(all, "all", pkg);
        String resolvedSystem = resolveValidatedPatchValue(system, "system", pkg);
        String resolvedVendor = resolveValidatedPatchValue(vendor, "vendor", pkg);
        String resolvedBoot = resolveValidatedPatchValue(boot, "boot", pkg);
        CustomPatchLevel level = new CustomPatchLevel(
            resolvedSystem != null ? resolvedSystem : resolvedAll,
            resolvedVendor != null ? resolvedVendor : resolvedAll,
            resolvedBoot != null ? resolvedBoot : resolvedAll,
            resolvedAll
        );
        if (pkg == null) {
            next.global = level;
        } else {
            next.byPackage.put(pkg, level);
        }
    }

    private void parsePatchJson(String content, PatchConfigBuilder next) throws IOException {
        String system = null, vendor = null, boot = null, all = null;
        try (JsonReader reader = new JsonReader(new StringReader(content))) {
            reader.beginObject();
            while (reader.hasNext()) {
                String key = reader.nextName();
                switch (key) {
                    case "system": system = reader.nextString(); break;
                    case "vendor": vendor = reader.nextString(); break;
                    case "boot":   boot   = reader.nextString(); break;
                    case "all":    all    = reader.nextString(); break;
                    case "packages":
                        reader.beginObject();
                        while (reader.hasNext()) {
                            String pkg = reader.nextName();
                            String ps = null, pv = null, pb = null, pa = null;
                            reader.beginObject();
                            while (reader.hasNext()) {
                                String pk = reader.nextName();
                                switch (pk) {
                                    case "system": ps = reader.nextString(); break;
                                    case "vendor": pv = reader.nextString(); break;
                                    case "boot":   pb = reader.nextString(); break;
                                    case "all":    pa = reader.nextString(); break;
                                    default: reader.skipValue(); break;
                                }
                            }
                            reader.endObject();
                            flushPatchSection(next, pkg, ps, pv, pb, pa);
                        }
                        reader.endObject();
                        break;
                    default: reader.skipValue(); break;
                }
            }
            reader.endObject();
        }
        flushPatchSection(next, null, system, vendor, boot, all);
    }

    private boolean isTeeStatusFresh() {
        Boolean cached = mTeeBroken;
        return cached != null && (!cached
                || System.currentTimeMillis() - mTeeCheckedAtMs < TEE_RECHECK_COOLDOWN_MS);
    }

    private void ensureTeeStatus() {
        if (isTeeStatusFresh()) return;
        synchronized (this) {
            if (isTeeStatusFresh()) return;
            boolean broken = checkTeeBroken();
            mTeeBroken = broken;
            mTeeCheckedAtMs = System.currentTimeMillis();
            AttestationUtils.setTeeBroken(broken);
        }
    }

    private void checkKeyboxRevocation(List<String> serials) {
        checkKeyboxRevocation(null, serials);
    }

    private void checkKeyboxRevocation(String xml, List<String> serials) {
        if (serials == null || serials.isEmpty()) return;
        // This class is also initialized inside target application processes by the
        // certificate post-processor. Only system_server may perform the network check or
        // touch the private revocation cache; an app process must never turn a valid keybox
        // import into a permission failure or a network side effect.
        if (Process.myUid() != Process.SYSTEM_UID) return;
        final long now = System.currentTimeMillis();
        synchronized (mRevocationLock) {
            if (mLastRevocationAttemptMs == 0L) {
                mLastRevocationAttemptMs = readRevocationCheckedAt();
            }
            if (now - mLastRevocationAttemptMs < REVOCATION_CHECK_COOLDOWN_MS) {
                Log.d(TAG, "Skipping revocation check — attempted within 24h");
                return;
            }
            // Reserve the cooldown before starting the thread. Multiple attestation
            // callers must not create a network request storm during boot.
            mLastRevocationAttemptMs = now;
        }

        new Thread(() -> {
            java.net.HttpURLConnection conn = null;
            try {
                java.net.URL url = new java.net.URL(
                        "https://android.googleapis.com/attestation/status?encrypted=0");
                conn = (java.net.HttpURLConnection) url.openConnection();
                conn.setConnectTimeout(10_000);
                conn.setReadTimeout(10_000);
                conn.setUseCaches(false);
                if (conn.getResponseCode() != java.net.HttpURLConnection.HTTP_OK) {
                    String cached = findCachedRevocation(serials);
                    logCachedRevocation(serials);
                    if (xml != null && cached != null) {
                        reportRevocation(xml, cached, "");
                    }
                    scheduleRevocationRetry(now);
                    return;
                }
                String body = readResponse(conn);
                org.json.JSONObject entries =
                        new org.json.JSONObject(body).optJSONObject("entries");
                if (entries == null) {
                    throw new java.io.IOException("Revocation response has no entries");
                }
                String badStatus = null;
                String badSerial = null;
                String reason = "";
                for (String serial : serials) {
                    org.json.JSONObject entry = entries.optJSONObject(serial);
                    if (entry == null) continue;
                    String status = entry.optString("status", "")
                            .toUpperCase(java.util.Locale.US);
                    if (isBlockingRevocationStatus(status)) {
                        badStatus = status;
                        badSerial = serial;
                        reason = entry.optString("reason", "");
                        break;
                    }
                }
                if (badStatus != null) {
                    cacheRevocation(java.util.Collections.singletonList(badSerial), badStatus, now);
                    Log.w(TAG, "Keybox serial " + badSerial + " is " + badStatus
                            + " — attestation may fail");
                }
                writeRevocationCheckedAt(now);
                if (xml != null) {
                    reportRevocation(xml, badStatus == null ? REVOCATION_OK : badStatus, reason);
                }
            } catch (Exception e) {
                Log.w(TAG, "Keybox revocation check failed, using bounded offline cache", e);
                String cached = findCachedRevocation(serials);
                logCachedRevocation(serials);
                if (xml != null && cached != null) {
                    reportRevocation(xml, cached, "");
                }
                scheduleRevocationRetry(now);
            } finally {
                if (conn != null) conn.disconnect();
            }
        }, "TrickyStore-RevocationCheck").start();
    }

    public void setRevocationListener(RevocationListener listener) {
        mRevocationListener = listener;
    }

    private void reportRevocation(String xml, String status, String reason) {
        RevocationListener listener = mRevocationListener;
        if (listener == null || xml == null) return;
        try {
            listener.onRevocationChecked(xml, status, reason == null ? "" : reason);
        } catch (Exception e) {
            Log.w(TAG, "Revocation listener failed", e);
        }
    }

    public void resetRevocationCooldown() {
        if (Process.myUid() != Process.SYSTEM_UID) return;
        synchronized (mRevocationLock) {
            mLastRevocationAttemptMs = 0L;
            writeRevocationCheckedAt(0L);
        }
    }

    public void checkRevocationIfDue() {
        if (!ENABLE_REVOCATION_CHECK || Process.myUid() != Process.SYSTEM_UID) return;
        FetchResult fetched = fetchFromAms(am -> am.getSpoofTrickyStoreKeyBox());
        String xml = fetched.success && fetched.value != null
                ? decodeKeybox(fetched.value) : null;
        if (xml != null) checkKeyboxRevocation(xml, extractCertSerials(xml));
    }

    private static long readRevocationCheckedAt() {
        try {
            return Long.parseLong(new String(
                    java.nio.file.Files.readAllBytes(REVOCATION_CHECKED_FILE.toPath()),
                    StandardCharsets.UTF_8).trim());
        } catch (Exception e) {
            return 0L;
        }
    }

    private static void writeRevocationCheckedAt(long time) {
        try {
            REVOCATION_CHECKED_FILE.getParentFile().mkdirs();
            java.nio.file.Files.write(REVOCATION_CHECKED_FILE.toPath(),
                    Long.toString(time).getBytes(StandardCharsets.UTF_8));
            android.system.Os.chmod(REVOCATION_CHECKED_FILE.getAbsolutePath(), 0600);
        } catch (Exception e) {
            Log.w(TAG, "Failed to write revocation check time", e);
        }
    }

    private void scheduleRevocationRetry(long now) {
        synchronized (mRevocationLock) {
            mLastRevocationAttemptMs = now - REVOCATION_CHECK_COOLDOWN_MS
                    + REVOCATION_RETRY_MS;
        }
    }

    private static boolean isBlockingRevocationStatus(String status) {
        return "REVOKED".equals(status) || "SUSPENDED".equals(status);
    }

    private static String readResponse(java.net.HttpURLConnection conn) throws java.io.IOException {
        try (java.io.InputStream input = conn.getInputStream();
                java.io.ByteArrayOutputStream output = new java.io.ByteArrayOutputStream()) {
            byte[] buffer = new byte[8192];
            int total = 0;
            int count;
            while ((count = input.read(buffer)) != -1) {
                total += count;
                if (total > MAX_REVOCATION_RESPONSE_BYTES) {
                    throw new java.io.IOException("Revocation response is too large");
                }
                output.write(buffer, 0, count);
            }
            return output.toString(StandardCharsets.UTF_8.name());
        }
    }

    private void logCachedRevocation(List<String> serials) {
        String status = findCachedRevocation(serials);
        if (status != null) {
            Log.w(TAG, "Keybox is covered by cached revocation status " + status
                    + " while the live check is unavailable; keybox remains loaded");
        }
    }

    private String findCachedRevocation(List<String> serials) {
        if (serials == null || serials.isEmpty()) return null;
        loadRevocationCache();
        final long now = System.currentTimeMillis();
        Map<String, CachedRevocation> cache = mCachedRevocations;
        for (String serial : serials) {
            CachedRevocation entry = cache.get(serial);
            if (entry == null) continue;
            if (now - entry.checkedAtMs <= CACHE_TRUST_WINDOW_MS
                    && isBlockingRevocationStatus(entry.status)) {
                return entry.status;
            }
        }
        return null;
    }

    private void loadRevocationCache() {
        if (mRevocationCacheLoaded) return;
        synchronized (mRevocationLock) {
            if (mRevocationCacheLoaded) return;
            Map<String, CachedRevocation> loaded = new HashMap<>();
            try {
                if (REVOCATION_CACHE_FILE.exists()
                        && REVOCATION_CACHE_FILE.length() <= 64 * 1024) {
                    String content = new String(
                            java.nio.file.Files.readAllBytes(REVOCATION_CACHE_FILE.toPath()),
                            StandardCharsets.UTF_8);
                    org.json.JSONObject root = new org.json.JSONObject(content);
                    org.json.JSONObject entries = root.optJSONObject("entries");
                    if (entries != null) {
                        java.util.Iterator<String> names = entries.keys();
                        while (names.hasNext()) {
                            String serial = names.next();
                            org.json.JSONObject value = entries.optJSONObject(serial);
                            if (value == null) continue;
                            String status = value.optString("status", "")
                                    .toUpperCase(java.util.Locale.US);
                            long checkedAt = value.optLong("checkedAt", 0L);
                            if (isBlockingRevocationStatus(status) && checkedAt > 0L) {
                                loaded.put(serial, new CachedRevocation(status, checkedAt));
                            }
                        }
                    } else {
                        // Read the one-entry format written by older builds.
                        String serial = root.optString("serial", "");
                        long checkedAt = root.optLong("cachedAt", 0L);
                        if (!serial.isEmpty() && checkedAt > 0L) {
                            loaded.put(serial, new CachedRevocation("REVOKED", checkedAt));
                        }
                    }
                }
            } catch (Exception e) {
                Log.w(TAG, "Ignoring invalid revocation cache", e);
            }
            mCachedRevocations = Collections.unmodifiableMap(loaded);
            mRevocationCacheLoaded = true;
        }
    }

    private void cacheRevocation(List<String> serials, String status, long checkedAt) {
        synchronized (mRevocationLock) {
            loadRevocationCache();
            Map<String, CachedRevocation> updated = new HashMap<>(mCachedRevocations);
            for (String serial : serials) {
                updated.put(serial, new CachedRevocation(status, checkedAt));
            }
            mCachedRevocations = Collections.unmodifiableMap(updated);
            writeRevocationCacheLocked(updated);
        }
    }

    private void writeRevocationCacheLocked(Map<String, CachedRevocation> cache) {
        try {
            REVOCATION_CACHE_FILE.getParentFile().mkdirs();
            org.json.JSONObject entries = new org.json.JSONObject();
            for (Map.Entry<String, CachedRevocation> item : cache.entrySet()) {
                CachedRevocation value = item.getValue();
                if (!isBlockingRevocationStatus(value.status)) continue;
                entries.put(item.getKey(), new org.json.JSONObject()
                        .put("status", value.status)
                        .put("checkedAt", value.checkedAtMs));
            }
            org.json.JSONObject root = new org.json.JSONObject().put("entries", entries);
            java.io.File temporary = java.io.File.createTempFile(
                    "revocation_cache", ".tmp", REVOCATION_CACHE_FILE.getParentFile());
            try (java.io.FileWriter writer = new java.io.FileWriter(temporary)) {
                writer.write(root.toString());
            }
            android.system.Os.chmod(temporary.getAbsolutePath(), 0600);
            if (!temporary.renameTo(REVOCATION_CACHE_FILE)) {
                temporary.delete();
                throw new java.io.IOException("Unable to atomically replace revocation cache");
            }
            android.system.Os.chmod(REVOCATION_CACHE_FILE.getAbsolutePath(), 0600);
        } catch (Exception e) {
            Log.w(TAG, "Failed to write revocation cache", e);
        }
    }

    private List<String> extractCertSerials(String xml) {
        List<String> serials = new ArrayList<>();
        java.util.regex.Pattern p = java.util.regex.Pattern.compile(
                "-----BEGIN CERTIFICATE-----([\\s\\S]+?)-----END CERTIFICATE-----");
        java.util.regex.Matcher m = p.matcher(xml);
        java.security.cert.CertificateFactory factory;
        try {
            factory = java.security.cert.CertificateFactory.getInstance("X.509");
        } catch (Exception e) {
            return serials;
        }
        while (m.find()) {
            try {
                byte[] der = Base64.getDecoder().decode(
                        m.group(1).replaceAll("\\s", ""));
                java.security.cert.X509Certificate cert =
                        (java.security.cert.X509Certificate)
                        factory.generateCertificate(
                                new java.io.ByteArrayInputStream(der));
                // Google's revocation list spells 128-bit serials as lowercase hex without
                // leading zeros and the old 64-bit ones as decimal, so look up both.
                serials.add(cert.getSerialNumber().toString(16));
                serials.add(cert.getSerialNumber().toString());
            } catch (Exception ignored) {}
        }
        return serials;
    }

    private boolean checkTeeBroken() {
        final String alias = "TrickyStoreTeeCheck-" + java.util.UUID.randomUUID();
        KeyStore ks = null;
        try {
            ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            if (ks.containsAlias(alias)) ks.deleteEntry(alias);

            KeyPairGenerator kpg = KeyPairGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
            KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(
                    alias, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setAttestationChallenge(new byte[16])
                    .setDevicePropertiesAttestationIncluded(true);
            kpg.initialize(builder.build());
            kpg.generateKeyPair();
            Log.i(TAG, "Attested key generation probe successful");
            return false;
        } catch (Exception e) {
            // A failed probe is not proof of a damaged TEE. Unsupported attestation
            // or unavailable provisioning may produce the same failure.
            Throwable cause = e;
            while (cause.getCause() != null) cause = cause.getCause();
            Log.w(TAG, "Hardware attestation unavailable, falling back to keybox: " + cause);
            return true;
        } finally {
            if (ks != null) {
                try {
                    if (ks.containsAlias(alias)) ks.deleteEntry(alias);
                } catch (Exception e) {
                    Log.w(TAG, "Failed to delete temporary TEE check alias", e);
                }
            }
        }
    }

    public boolean needHack(int callingUid, String[] packages) {
        if (packages == null) return false;
        maybeRefreshTargets();
        for (String pkg : packages) {
            if (XPOSED_PACKAGES.contains(pkg)) continue;
            Mode mode = mPackageModes.get(pkg);
            if (mode == Mode.SKIP) continue;
            if (mode == Mode.LEAF_HACK) return true;
            if (mode == Mode.AUTO && !isTeeBroken()) return true;
        }
        return false;
    }

    public boolean isTargeted(String[] packages) {
        if (packages == null) return false;
        maybeRefreshTargets();
        for (String pkg : packages) {
            if (XPOSED_PACKAGES.contains(pkg)) continue;
            Mode mode = mPackageModes.get(pkg);
            if (mode != null && mode != Mode.SKIP) return true;
        }
        return false;
    }

    public boolean needGenerate(int callingUid, String[] packages) {
        if (packages == null) return false;
        maybeRefreshTargets();
        for (String pkg : packages) {
            if (XPOSED_PACKAGES.contains(pkg)) continue;
            Mode mode = mPackageModes.get(pkg);
            if (mode == Mode.SKIP) continue;
            // GENERATE needs a real keybox to sign the software certificate; without
            // one the fallback would emit a key that chains to nothing.
            if (mode == Mode.GENERATE) return hasKeyboxes();
            if (mode == Mode.AUTO && hasKeyboxes() && isTeeBroken()) return true;
        }
        return false;
    }

    /** True for any non-SKIP target without probing the TEE. */
    public boolean isAttestationTarget(int callingUid, String[] packages) {
        if (packages == null) return false;
        maybeRefreshTargets();
        for (String pkg : packages) {
            if (XPOSED_PACKAGES.contains(pkg)) continue;
            Mode mode = mPackageModes.get(pkg);
            if (mode != null && mode != Mode.SKIP) return true;
        }
        return false;
    }

    private void maybeRefreshTargets() {
        long now = System.currentTimeMillis();
        if (now - mLastTargetsRefreshMs >= TARGETS_REFRESH_COOLDOWN_MS) {
            mLastTargetsRefreshMs = now;
            refreshTargets();
        }
    }

    private void maybeRefreshKeyBox() {
        long now = SystemClock.elapsedRealtime();
        if (mLastKeyboxRefreshElapsedMs != 0L
                && now - mLastKeyboxRefreshElapsedMs < CONFIG_REFRESH_COOLDOWN_MS) {
            return;
        }
        synchronized (mKeyboxRefreshLock) {
            now = SystemClock.elapsedRealtime();
            if (mLastKeyboxRefreshElapsedMs == 0L
                    || now - mLastKeyboxRefreshElapsedMs >= CONFIG_REFRESH_COOLDOWN_MS) {
                mLastKeyboxRefreshElapsedMs = now;
                refreshKeyBoxLocked();
            }
        }
    }

    private void maybeRefreshPatchLevel() {
        long now = SystemClock.elapsedRealtime();
        if (mLastPatchRefreshElapsedMs != 0L
                && now - mLastPatchRefreshElapsedMs < CONFIG_REFRESH_COOLDOWN_MS) {
            return;
        }
        synchronized (mPatchRefreshLock) {
            now = SystemClock.elapsedRealtime();
            if (mLastPatchRefreshElapsedMs == 0L
                    || now - mLastPatchRefreshElapsedMs >= CONFIG_REFRESH_COOLDOWN_MS) {
                mLastPatchRefreshElapsedMs = now;
                refreshPatchLevelLocked();
            }
        }
    }

    public KeyBoxManager getKeyBoxManager() {
        maybeRefreshKeyBox();
        return mKeyBoxManager;
    }

    public CustomPatchLevel getCustomPatchLevel() {
        maybeRefreshPatchLevel();
        return mPatchConfig.global;
    }

    public CustomPatchLevel getCustomPatchLevelForPackage(String[] packages) {
        maybeRefreshPatchLevel();
        PatchConfig config = mPatchConfig;
        if (packages != null) {
            for (String pkg : packages) {
                CustomPatchLevel level = config.byPackage.get(pkg);
                if (level != null) return level;
            }
        }
        return config.global;
    }

    /**
     * Returns true if the given patch date string is more than 12 months old.
     * Accepts YYYY-MM-DD only; unparsable or null input is treated as not stale
     * (we don't want to warn on a value we can't understand).
     */
    private static final long PATCH_STALE_THRESHOLD_MS = 365L * 24 * 60 * 60 * 1000L;

    public static boolean isPatchLevelStale(String patchDate) {
        if (patchDate == null || patchDate.isEmpty()) return false;
        try {
            java.text.SimpleDateFormat sdf =
                new java.text.SimpleDateFormat("yyyy-MM-dd", java.util.Locale.US);
            sdf.setLenient(false);
            long patchMs = sdf.parse(patchDate.trim()).getTime();
            return System.currentTimeMillis() - patchMs > PATCH_STALE_THRESHOLD_MS;
        } catch (Exception e) {
            return false;
        }
    }

    public boolean hasKeyboxes() {
        maybeRefreshKeyBox();
        return mKeyBoxManager.hasKeyboxes();
    }

    /**
     * Returns whether the TEE is broken, forcing the check if it hasn't run yet.
     * Safe to call from any thread; the underlying check is synchronized.
     */
    public boolean isTeeBroken() {
        ensureTeeStatus();
        return Boolean.TRUE.equals(mTeeBroken);
    }

    /** Remember a KeyMint attestation failure so AUTO targets use the keybox path. */
    public void noteAttestationKeysMissing() {
        mTeeBroken = Boolean.TRUE;
        mTeeCheckedAtMs = System.currentTimeMillis();
        AttestationUtils.setTeeBroken(true);
        Log.w(TAG, "KeyMint cannot attest; using certificate generation");
    }
}

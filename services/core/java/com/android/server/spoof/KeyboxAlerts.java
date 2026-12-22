/*
 * SPDX-FileCopyrightText: Evolution X
 * SPDX-License-Identifier: Apache-2.0
 *
 * Los-Refined adaptation: notifications use platform text and the existing
 * Settings entry point because EvoX's Settings resources/fragments are not in
 * this repository. No keybox or certificate material is bundled here.
 */
package com.android.server.spoof;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.UserHandle;
import android.provider.Settings;
import android.security.trickystore.TrickyStoreService;
import android.util.Log;

import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Small framework-only counterpart of EvoX's keybox warning notifier. */
final class KeyboxAlerts {
    private static final String TAG = "KeyboxAlerts";
    static final String ENABLED_KEY = "spoof_trickystore_keybox_alerts";
    private static final String STATE_KEY = "spoof_trickystore_keybox_alert_state";
    private static final String CHANNEL_ID = "keybox_alerts";
    private static final int NOTIFY_REVOKED = 0x6b62;
    private static final int NOTIFY_EXPIRY = 0x6b63;
    private static final long DAY_MS = 24L * 60 * 60 * 1000L;
    private static final Pattern PEM = Pattern.compile(
            "-----BEGIN CERTIFICATE-----([\\s\\S]+?)-----END CERTIFICATE-----");

    private final Context mContext;
    private final android.content.ContentResolver mResolver;

    KeyboxAlerts(Context context) {
        mContext = context;
        mResolver = context.getContentResolver();
    }

    void sync(String keyboxXml, boolean userKeybox) {
        if (keyboxXml == null || !isEnabled()) {
            cancelAll();
            return;
        }
        Long expiry = earliestExpiry(keyboxXml);
        if (expiry == null) return;
        long left = expiry - System.currentTimeMillis();
        if (left > 7L * DAY_MS) return;
        final int lead = left <= 0 ? 0 : left <= DAY_MS ? 1 : 7;
        JSONObject state = readState();
        String hash = sha256(keyboxXml);
        if (hash.equals(state.optString("hash", ""))
                && lead == state.optInt("lead", Integer.MIN_VALUE)) return;
        postExpiry(lead, userKeybox, expiry);
        saveState(hash, false, lead);
    }

    void onRevocationChecked(String keyboxXml, String currentXml, boolean userKeybox,
            String status, String reason) {
        if (keyboxXml == null || currentXml == null || !isEnabled()
                || !sha256(keyboxXml).equals(sha256(currentXml))) return;
        JSONObject state = readState();
        if (TrickyStoreService.REVOCATION_OK.equals(status)) {
            if (state.optBoolean("revoked", false)) {
                cancel(NOTIFY_REVOKED);
                saveState(sha256(currentXml), false, state.optInt("lead", -1));
            }
            return;
        }
        if (!TrickyStoreService.REVOCATION_REVOKED.equals(status)
                && !TrickyStoreService.REVOCATION_SUSPENDED.equals(status)) return;
        if (state.optBoolean("revoked", false)
                && sha256(currentXml).equals(state.optString("hash", ""))) return;
        cancel(NOTIFY_EXPIRY);
        String kind = TrickyStoreService.REVOCATION_SUSPENDED.equals(status)
                ? "suspended" : "revoked";
        post(NOTIFY_REVOKED, "TrickyStore keybox " + kind,
                "The installed keybox was reported as " + kind
                        + (reason == null || reason.isEmpty() ? "." : ": " + reason)
                        + (userKeybox ? " Replace it in Refined Settings." :
                        " It will be refreshed when a new official keybox is available."));
        saveState(sha256(currentXml), true, state.optInt("lead", -1));
    }

    private boolean isEnabled() {
        return Settings.Secure.getIntForUser(mResolver, ENABLED_KEY, 1,
                UserHandle.USER_SYSTEM) != 0;
    }

    private JSONObject readState() {
        try {
            String raw = Settings.Secure.getStringForUser(mResolver, STATE_KEY,
                    UserHandle.USER_SYSTEM);
            return raw == null || raw.isEmpty() ? new JSONObject() : new JSONObject(raw);
        } catch (Exception e) {
            return new JSONObject();
        }
    }

    private void saveState(String hash, boolean revoked, int lead) {
        try {
            Settings.Secure.putStringForUser(mResolver, STATE_KEY,
                    new JSONObject().put("hash", hash).put("revoked", revoked)
                            .put("lead", lead).toString(), UserHandle.USER_SYSTEM);
        } catch (Exception e) {
            Log.w(TAG, "Unable to save keybox alert state", e);
        }
    }

    private void cancelAll() {
        cancel(NOTIFY_REVOKED);
        cancel(NOTIFY_EXPIRY);
        Settings.Secure.putStringForUser(mResolver, STATE_KEY, null, UserHandle.USER_SYSTEM);
    }

    private void postExpiry(int lead, boolean userKeybox, long expiry) {
        String text = lead == 0
                ? "The installed keybox certificate has expired."
                : "The installed keybox certificate expires within " + lead + " day(s).";
        if (userKeybox) text += " Replace it in Refined Settings.";
        post(NOTIFY_EXPIRY, lead == 0 ? "TrickyStore keybox expired"
                : "TrickyStore keybox expires soon", text);
    }

    private void post(int id, String title, String text) {
        NotificationManager manager = mContext.getSystemService(NotificationManager.class);
        if (manager == null) return;
        manager.createNotificationChannel(new NotificationChannel(CHANNEL_ID,
                "TrickyStore keybox", NotificationManager.IMPORTANCE_DEFAULT));
        Intent intent = new Intent(Settings.ACTION_SETTINGS)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
        PendingIntent pending = PendingIntent.getActivityAsUser(mContext, id, intent,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT,
                null, UserHandle.CURRENT);
        Notification notification = new Notification.Builder(mContext, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentTitle(title).setContentText(text)
                .setStyle(new Notification.BigTextStyle().bigText(text))
                .setCategory(Notification.CATEGORY_REMINDER).setAutoCancel(true)
                .setOnlyAlertOnce(true).setContentIntent(pending).build();
        manager.notifyAsUser(TAG, id, notification, UserHandle.ALL);
    }

    private void cancel(int id) {
        NotificationManager manager = mContext.getSystemService(NotificationManager.class);
        if (manager != null) manager.cancelAsUser(TAG, id, UserHandle.ALL);
    }

    private static Long earliestExpiry(String xml) {
        Long earliest = null;
        try {
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            Matcher matcher = PEM.matcher(xml);
            while (matcher.find()) {
                try {
                    byte[] der = Base64.getDecoder().decode(matcher.group(1).replaceAll("\\s", ""));
                    X509Certificate certificate = (X509Certificate) factory.generateCertificate(
                            new ByteArrayInputStream(der));
                    long expiry = certificate.getNotAfter().getTime();
                    if (earliest == null || expiry < earliest) earliest = expiry;
                } catch (Exception ignored) {
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "Unable to inspect keybox expiry", e);
        }
        return earliest;
    }

    private static String sha256(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder result = new StringBuilder();
            for (byte item : digest) result.append(String.format("%02x", item));
            return result.toString();
        } catch (Exception e) {
            return Integer.toHexString(value.hashCode());
        }
    }
}

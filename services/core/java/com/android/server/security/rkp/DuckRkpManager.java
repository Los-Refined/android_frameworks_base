/*
 * SPDX-FileCopyrightText: Evolution X
 * SPDX-License-Identifier: Apache-2.0
 *
 * Los-Refined adaptation: the Qualcomm/Duck RKP backend is not present in this
 * tree. Keep the public framework contract available, but never claim that RKP
 * is available or persist/import key material through this compatibility shell.
 */
package com.android.server.security.rkp;

import android.content.Context;
import android.os.Bundle;
import android.os.Handler;

/** Minimal unavailable-backend facade for the EvoX AxSpoofManager contract. */
public final class DuckRkpManager {
    private final Runnable mOnChanged;

    public DuckRkpManager(Context context, Handler handler, Runnable onChanged) {
        mOnChanged = onChanged;
    }

    public synchronized Bundle getState() {
        Bundle state = new Bundle();
        state.putBoolean("available", false);
        state.putBoolean("enabled", false);
        state.putBoolean("active", false);
        state.putBoolean("busy", false);
        state.putBoolean("has_keybox", false);
        state.putBoolean("imported", false);
        state.putString("key_source", "none");
        state.putString("stage", "unavailable");
        state.putString("error", "duck_rkp_backend_unavailable");
        state.putString("certificate_state", "no_key");
        state.putString("revocation_status", "unknown");
        return state;
    }

    public synchronized void setEnabled(boolean enabled) {
        if (enabled) {
            throw new UnsupportedOperationException(
                    "Duck RKP backend is not available in this Los-Refined tree");
        }
        notifyChanged();
    }

    public synchronized void provision() {
        throw new UnsupportedOperationException(
                "Duck RKP backend is not available in this Los-Refined tree");
    }

    public synchronized void setImportedKeybox(String keybox) {
        throw new UnsupportedOperationException(
                "Duck RKP keybox import requires the Duck RKP backend");
    }

    public synchronized void onSettingsChanged(boolean masterChanged) {
        notifyChanged();
    }

    public synchronized String getKeybox() {
        return null;
    }

    private void notifyChanged() {
        if (mOnChanged != null) mOnChanged.run();
    }
}

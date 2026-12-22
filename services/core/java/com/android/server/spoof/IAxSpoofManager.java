/*
 * SPDX-FileCopyrightText: Evolution X
 * SPDX-License-Identifier: Apache-2.0
 *
 * Los-Refined note: this is the small framework-facing contract shared with
 * EvoX. The concrete service keeps the existing LocalServices integration.
 */
package com.android.server.spoof;

import com.android.server.security.rkp.DuckRkpManager;

/** Framework-facing spoof configuration contract. */
public interface IAxSpoofManager {
    default void systemReady() {
    }

    String getPifConfig();

    String getGamePropsConfig();

    String getTrickyStoreTarget();

    String getTrickyStoreKeyBox();

    String getTrickyStorePatch();

    DuckRkpManager getDuckRkpManager();
}

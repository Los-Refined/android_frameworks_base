package com.android.server.security.rkp;

import co.nstant.in.cbor.model.Map;

final class DuckRkpNative {
    private DuckRkpNative() {}

    static boolean available() {
        return false;
    }

    static byte[] signV2(Map publicKey, byte[] challenge) throws Exception {
        throw new DuckRkpV1.Failure("native_unavailable");
    }

    static byte[] signV1(Map publicKey, byte[] challenge, byte[] eek, String fingerprint)
            throws Exception {
        throw new DuckRkpV1.Failure("native_unavailable");
    }

    static void verifyV2(byte[] csr, Map expectedKey, byte[] challenge) throws Exception {
        throw new DuckRkpV1.Failure("native_unavailable");
    }
}

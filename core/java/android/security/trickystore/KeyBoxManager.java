package android.security.trickystore;

import android.util.Log;

import com.android.internal.org.bouncycastle.asn1.ASN1InputStream;
import com.android.internal.org.bouncycastle.asn1.ASN1ObjectIdentifier;
import com.android.internal.org.bouncycastle.asn1.ASN1Primitive;
import com.android.internal.org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import com.android.internal.org.bouncycastle.asn1.pkcs.RSAPrivateKey;
import com.android.internal.org.bouncycastle.asn1.sec.ECPrivateKey;
import com.android.internal.org.bouncycastle.asn1.x9.ECNamedCurveTable;
import com.android.internal.org.bouncycastle.asn1.x9.X9ECParameters;
import com.android.internal.org.bouncycastle.asn1.x500.X500Name;
import com.android.internal.org.bouncycastle.cert.X509CertificateHolder;
import com.android.internal.org.bouncycastle.crypto.params.ECDomainParameters;
import com.android.internal.org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import com.android.internal.org.bouncycastle.jcajce.provider.asymmetric.ec.BCECPrivateKey;
import com.android.internal.org.bouncycastle.jce.provider.BouncyCastleProvider;
import com.android.internal.org.bouncycastle.jcajce.provider.asymmetric.ec.KeyFactorySpi.EC;
import com.android.internal.org.bouncycastle.jcajce.provider.asymmetric.rsa.KeyFactorySpi;

import org.xmlpull.v1.XmlPullParser;
import org.xmlpull.v1.XmlPullParserFactory;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.StringReader;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPrivateCrtKeySpec;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Locale;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * @hide
 */
public class KeyBoxManager {
    private static final String TAG = "KeyBoxManager";

    private volatile Map<String, KeyBox> mKeyboxes = Collections.emptyMap();

    private static final Pattern PEM_HEADER = Pattern.compile("-----BEGIN ([^-]+)-----");
    private static final Pattern PEM_BLOCK = Pattern.compile(
            "-----BEGIN ([^-\\r\\n]+)-----([\\s\\S]*?)-----END \\1-----");
    private static final Pattern XML_COMMENT = Pattern.compile("<!--.*?-->", Pattern.DOTALL);
    // Remove invisible copy/paste markers before XML and PEM parsing.
    private static final Pattern ZERO_WIDTH = Pattern.compile("[\\u200B-\\u200D\\u2060\\uFEFF]");
    private static final int MAX_KEYBOX_XML_CHARS = 1024 * 1024;
    private static final int MAX_CAPTURE_BYTES = 256 * 1024;
    private static final byte[] XML_MARKER = ascii("<AndroidAttestation");
    private static final byte[] XML_END = ascii("</AndroidAttestation>");
    private static final byte[] COMMENT_OPEN = ascii("<!--");
    private static final byte[] COMMENT_CLOSE = ascii("-->");
    private static final byte[] PEM_BEGIN = ascii("-----BEGIN ");

    /** @hide */
    public static class KeyBox {
        /** Algorithm of the signing key, normally "EC" or "RSA". */
        public final String algorithm;
        public final KeyPair keyPair;
        public final List<Certificate> certificates;
        private volatile X500Name mIssuerSubject;

        public KeyBox(KeyPair keyPair, List<Certificate> certificates) {
            this(null, keyPair, certificates);
        }

        public KeyBox(String algorithm, KeyPair keyPair, List<Certificate> certificates) {
            this.algorithm = algorithm;
            this.keyPair = keyPair;
            this.certificates = Collections.unmodifiableList(new ArrayList<>(certificates));
        }

        public X500Name getIssuerSubject() throws java.io.IOException,
                CertificateEncodingException {
            X500Name subject = mIssuerSubject;
            if (subject != null) return subject;
            synchronized (this) {
                subject = mIssuerSubject;
                if (subject == null) {
                    subject = new X509CertificateHolder(certificates.get(0).getEncoded())
                            .getSubject();
                    mIssuerSubject = subject;
                }
            }
            return subject;
        }
    }

    public void clear() {
        // Publish a fresh map instead of clearing the map a concurrent attestation
        // might already be reading.
        mKeyboxes = Collections.emptyMap();
        AttestationUtils.invalidateFallbackBootState();
        Log.i(TAG, "Keyboxes cleared");
    }

    public boolean hasKeyboxes() {
        return !mKeyboxes.isEmpty();
    }

    public KeyBox getKeybox(String algorithm) {
        return mKeyboxes.get(normalizeAlgorithm(algorithm));
    }

    /** Returns the matching keybox, falling back to the other issuer algorithm if needed. */
    public KeyBox getKeyboxForLeaf(String subjectAlgorithm) {
        final Map<String, KeyBox> keyboxes = mKeyboxes;
        final String normalized = normalizeAlgorithm(subjectAlgorithm);
        final KeyBox exact = normalized == null ? null : keyboxes.get(normalized);
        if (exact != null) return exact;
        final String alternate = "EC".equals(normalized) ? "RSA" : "EC";
        return keyboxes.get(alternate);
    }

    /**
     * Parses [xmlContent] and, if it is acceptable, replaces the loaded keyboxes.
     * A truncated or keyless document leaves the previously loaded keyboxes untouched,
     * so one bad refresh can't take attestation down.
     *
     * @return false if the document was rejected as incomplete, true otherwise
     */
    public boolean parseKeybox(String xmlContent) {
        // Parse into a private map and publish it at the end, so a concurrent
        // attestation never sees a half-filled or empty keybox mid-refresh.
        // Do not let an accidental null/empty fetch erase a valid configuration.
        if (xmlContent == null || xmlContent.trim().isEmpty()) {
            Log.w(TAG, "Rejecting empty keybox document");
            return false;
        }
        if (unsafeXml(xmlContent)) {
            Log.w(TAG, "Rejecting oversized or unsafe keybox document");
            return false;
        }
        Map<String, KeyBox> next = new java.util.HashMap<>();
        if (!parseInto(next, xmlContent)) return false;
        mKeyboxes = Collections.unmodifiableMap(next);
        AttestationUtils.invalidateFallbackBootState();
        Log.i(TAG, "Parsed " + next.size() + " validated keyboxes");
        return true;
    }

    /**
     * Validate a prospective keybox without replacing the active configuration or
     * writing files. Returns null when it can be loaded, a reason otherwise.
     */
    public static String validate(String xmlContent) {
        if (xmlContent == null || xmlContent.trim().isEmpty()) return "Keybox is empty";
        if (unsafeXml(xmlContent)) {
            return "Keybox is oversized or contains prohibited XML declarations";
        }
        String problem = TrickyStoreService.keyboxProblem(xmlContent);
        if (problem != null) return problem;
        Map<String, KeyBox> checked = new java.util.HashMap<>();
        StringBuilder rejectionReason = new StringBuilder();
        return new KeyBoxManager().parseInto(checked, xmlContent, rejectionReason)
                ? null : rejectionReason.length() == 0
                        ? "Keybox is incomplete or contains invalid key material"
                        : rejectionReason.toString();
    }

    private boolean parseInto(Map<String, KeyBox> next, String xmlContent) {
        return parseInto(next, xmlContent, null);
    }

    private boolean parseInto(Map<String, KeyBox> next, String xmlContent,
            StringBuilder rejectionReason) {
        // Truncation is detected by well-formedness, not by NumberOfKeyboxes: the root
        // element must have closed for a parse failure to still be usable.
        int depth = 0;
        boolean rootClosed = false;

        try {
            xmlContent = sanitizeXml(xmlContent);
            XmlPullParserFactory factory = XmlPullParserFactory.newInstance();
            XmlPullParser parser = factory.newPullParser();
            parser.setFeature(XmlPullParser.FEATURE_PROCESS_NAMESPACES, false);
            parser.setInput(new StringReader(xmlContent));

            int currentKeyIndex = -1;
            String currentAlgorithm = null;
            String privateKeyPem = null;
            List<String> certificatePems = new ArrayList<>();
            StringBuilder privateKeyBuilder = null;
            StringBuilder certBuilder = null;
            boolean inKey = false;
            boolean inPrivateKey = false;
            boolean inCertificateChain = false;
            boolean inCertificate = false;
            boolean inNumberOfKeyboxes = false;
            StringBuilder numberOfKeyboxesBuilder = null;
            Integer declaredKeyboxCount = null;
            // NumberOfKeyboxes counts <Keybox> elements, each of which normally holds
            // both an ECDSA and an RSA <Key>, so count boxes and not keys.
            int parsedKeyboxCount = 0;
            boolean sawKeyboxTag = false;
            boolean boxHasKey = false;
            int parsedKeyCount = 0;

            int eventType = parser.getEventType();
            while (eventType != XmlPullParser.END_DOCUMENT) {
                String tagName = parser.getName();
                if (eventType == XmlPullParser.START_TAG) {
                    depth++;
                } else if (eventType == XmlPullParser.END_TAG && --depth == 0) {
                    rootClosed = true;
                }

                switch (eventType) {
                    case XmlPullParser.START_TAG:
                        if ("Keybox".equals(tagName)) {
                            sawKeyboxTag = true;
                            boxHasKey = false;
                        } else if ("Key".equals(tagName)) {
                            inKey = true;
                            currentKeyIndex++;
                            currentAlgorithm = parser.getAttributeValue(null, "algorithm");
                            privateKeyPem = null;
                            certificatePems.clear();
                            privateKeyBuilder = null;
                            certBuilder = null;
                        } else if ("PrivateKey".equals(tagName) && inKey) {
                            inPrivateKey = true;
                            privateKeyBuilder = new StringBuilder();
                        } else if ("CertificateChain".equals(tagName) && inKey) {
                            inCertificateChain = true;
                        } else if ("Certificate".equals(tagName) && inCertificateChain) {
                            inCertificate = true;
                            certBuilder = new StringBuilder();
                        } else if ("NumberOfKeyboxes".equals(tagName) && !inKey) {
                            inNumberOfKeyboxes = true;
                            numberOfKeyboxesBuilder = new StringBuilder();
                        }
                        break;

                    case XmlPullParser.TEXT:
                    case XmlPullParser.CDSECT:
                        String text = parser.getText();
                        if (text != null) {
                            if (inPrivateKey && privateKeyBuilder != null) {
                                privateKeyBuilder.append(text);
                            } else if (inCertificate && certBuilder != null) {
                                certBuilder.append(text);
                            } else if (inNumberOfKeyboxes && numberOfKeyboxesBuilder != null) {
                                numberOfKeyboxesBuilder.append(text);
                            }
                        }
                        break;

                    case XmlPullParser.END_TAG:
                        if ("PrivateKey".equals(tagName)) {
                            if (privateKeyBuilder != null) {
                                String pem = privateKeyBuilder.toString().trim();
                                if (!pem.isEmpty()) {
                                    privateKeyPem = pem;
                                }
                                privateKeyBuilder = null;
                            }
                            inPrivateKey = false;
                        } else if ("Certificate".equals(tagName)) {
                            if (certBuilder != null) {
                                String pem = certBuilder.toString().trim();
                                if (!pem.isEmpty()) {
                                    certificatePems.add(pem);
                                }
                                certBuilder = null;
                            }
                            inCertificate = false;
                        } else if ("CertificateChain".equals(tagName)) {
                            inCertificateChain = false;
                        } else if ("NumberOfKeyboxes".equals(tagName)) {
                            if (numberOfKeyboxesBuilder != null) {
                                try {
                                    declaredKeyboxCount =
                                            Integer.parseInt(numberOfKeyboxesBuilder.toString().trim());
                                } catch (NumberFormatException ignored) {
                                }
                                numberOfKeyboxesBuilder = null;
                            }
                            inNumberOfKeyboxes = false;
                        } else if ("Key".equals(tagName)) {
                            inKey = false;
                            if (currentAlgorithm == null || privateKeyPem == null
                                    || certificatePems.isEmpty()) {
                                throw new IllegalArgumentException("Incomplete <Key> block");
                            }
                            if (!processKeybox(next, currentAlgorithm, privateKeyPem,
                                    certificatePems, rejectionReason)) {
                                throw new IllegalArgumentException("Invalid <Key> block: " + currentAlgorithm);
                            }
                            parsedKeyCount++;
                            boxHasKey = true;
                        } else if ("Keybox".equals(tagName)) {
                            if (boxHasKey) parsedKeyboxCount++;
                            boxHasKey = false;
                        }
                        break;
                }

                eventType = parser.next();
            }

            // A document without <Keybox> wrappers holds a single implicit box.
            if (!sawKeyboxTag && parsedKeyCount > 0) parsedKeyboxCount = 1;
            // NumberOfKeyboxes is advisory. Generators disagree on what it counts (the
            // <Keybox> wrappers or the <Key> elements) and some write a value that matches
            // neither, which TEESimulator-RS and AlwaysStrong accept as well: they iterate
            // every <Key> they find. So a mismatch is only logged. A truncated download is
            // caught by the parse failure below, and a document that yields no key at all
            // is still rejected so it can't wipe the loaded keyboxes.
            if (next.isEmpty() || parsedKeyCount == 0 || !rootClosed) {
                setRejectionReason(rejectionReason, "Incomplete or keyless keybox XML");
                Log.e(TAG, "Incomplete or keyless keybox XML; preserving loaded keyboxes");
                return false;
            }
            if (declaredKeyboxCount != null
                    && declaredKeyboxCount != parsedKeyboxCount
                    && declaredKeyboxCount != parsedKeyCount) {
                Log.w(TAG, "Keybox XML declares " + declaredKeyboxCount + " keybox(es), parsed "
                        + parsedKeyboxCount + " box(es) / " + parsedKeyCount
                        + " key(s); NumberOfKeyboxes is advisory, using what parsed");
            }

            return true;
        } catch (Exception e) {
            setRejectionReason(rejectionReason, describeValidationFailure(e,
                    "Keybox XML is malformed or incomplete"));
            Log.e(TAG, "Keybox XML rejected; preserving previously loaded keyboxes", e);
            return false;
        }
    }

    /** Validates a complete key and publishes it only into the temporary parse map. */
    private boolean processKeybox(Map<String, KeyBox> target, String algorithm, String privateKeyPem,
            List<String> certificatePems, StringBuilder rejectionReason) {
        try {
            String normalizedAlgorithm = normalizeAlgorithm(algorithm);
            if (normalizedAlgorithm == null) {
                Log.w(TAG, "Unsupported keybox algorithm: " + algorithm);
                setRejectionReason(rejectionReason,
                        "Unsupported keybox algorithm: " + algorithm);
                return false;
            }
            if (target.containsKey(normalizedAlgorithm)) {
                Log.w(TAG, "Duplicate keybox algorithm: " + normalizedAlgorithm);
                setRejectionReason(rejectionReason,
                        "Duplicate keybox algorithm: " + normalizedAlgorithm);
                return false;
            }

            PrivateKey privateKey = parsePrivateKey(privateKeyPem, normalizedAlgorithm);
            List<Certificate> certificates = new ArrayList<>();
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            for (String pem : certificatePems) {
                certificates.add(factory.generateCertificate(
                        new ByteArrayInputStream(parsePemContent(pem))));
            }
            if (certificates.isEmpty()) {
                setRejectionReason(rejectionReason, "Keybox has no certificates");
                return false;
            }

            if (!normalizedAlgorithm.equalsIgnoreCase(privateKey.getAlgorithm())) {
                Log.e(TAG, "Private key has unexpected algorithm: " + normalizedAlgorithm);
                setRejectionReason(rejectionReason,
                        "Private key algorithm does not match keybox algorithm");
                return false;
            }
            // Certificates can arrive unordered. Find the one matching the private key
            // and reconstruct the complete issuer path before strict validation.
            certificates = orderChain(privateKey, normalizedAlgorithm, certificates);
            X509Certificate issuer = (X509Certificate) certificates.get(0);
            validateCertificateChain(certificates);
            target.put(normalizedAlgorithm,
                    new KeyBox(normalizedAlgorithm,
                            new KeyPair(issuer.getPublicKey(), privateKey), certificates));
            Log.i(TAG, "Validated keybox for algorithm: " + normalizedAlgorithm);
            return true;
        } catch (Exception e) {
            setRejectionReason(rejectionReason, describeValidationFailure(e,
                    "Invalid " + algorithm + " key material"));
            Log.e(TAG, "Invalid keybox for algorithm: " + algorithm, e);
            return false;
        }
    }

    private static void setRejectionReason(StringBuilder output, String reason) {
        if (output != null && output.length() == 0 && reason != null && !reason.isEmpty()) {
            output.append(reason);
        }
    }

    private static String describeValidationFailure(Throwable failure, String fallback) {
        Throwable current = failure;
        while (current != null) {
            String message = current.getMessage();
            if (message != null && !message.isEmpty()) {
                if (message.contains("No keybox certificate matches private key")) {
                    return "No keybox certificate matches private key";
                }
                if (message.contains("Private key does not correspond to keybox certificate")) {
                    return "Private key does not correspond to keybox certificate";
                }
                if (message.contains("Ambiguous keybox")) {
                    return "More than one certificate matches the private key";
                }
                if (message.contains("disconnected from private key")) {
                    return "Keybox contains certificates disconnected from private key's chain";
                }
                if (message.contains("issuer does not match")) {
                    return "Certificate issuer does not match the keybox chain";
                }
                if (message.contains("Incomplete <Key> block")) {
                    return "Incomplete keybox key block";
                }
            }
            current = current.getCause();
        }
        return fallback;
    }

    private static void verifyPrivateKey(PrivateKey privateKey, PublicKey publicKey,
            String algorithm) throws Exception {
        String sigAlgorithm = "EC".equals(algorithm) ? "SHA256withECDSA" : "SHA256withRSA";
        byte[] challenge = new byte[32];
        new SecureRandom().nextBytes(challenge);
        Signature signer = "EC".equals(algorithm)
                ? Signature.getInstance(sigAlgorithm, new BouncyCastleProvider())
                : Signature.getInstance(sigAlgorithm);
        signer.initSign(privateKey);
        signer.update(challenge);
        byte[] signature = signer.sign();
        Signature verifier = "EC".equals(algorithm)
                ? Signature.getInstance(sigAlgorithm, new BouncyCastleProvider())
                : Signature.getInstance(sigAlgorithm);
        verifier.initVerify(publicKey);
        verifier.update(challenge);
        if (!verifier.verify(signature)) {
            throw new java.security.InvalidKeyException(
                    "Private key does not correspond to keybox certificate");
        }
    }

    /**
     * Order an unordered certificate list from the key-matching leaf to its issuer.
     * Reject ambiguous or disconnected chains while allowing an expired keybox to
     * load, matching EvoX's framework behavior. Settings still reports expiry to the user.
     * A keybox is allowed to end at an intermediate without a self-signed root.
     */
    private static List<Certificate> orderChain(PrivateKey privateKey, String algorithm,
            List<Certificate> certificates) throws Exception {
        List<X509Certificate> unique = new ArrayList<>();
        for (Certificate certificate : certificates) {
            X509Certificate candidate = (X509Certificate) certificate;
            boolean duplicate = false;
            for (X509Certificate existing : unique) {
                if (java.util.Arrays.equals(existing.getEncoded(), candidate.getEncoded())) {
                    duplicate = true;
                    break;
                }
            }
            if (!duplicate) unique.add(candidate);
        }

        X509Certificate leaf = null;
        for (X509Certificate candidate : unique) {
            // Android providers may report an EC public key as either "EC" or
            // "ECDSA". Keep this selection path consistent with PEM imports
            // and accept both names for an ECDSA keybox.
            if (!algorithmMatches(algorithm, candidate.getPublicKey())) continue;
            try {
                verifyPrivateKey(privateKey, candidate.getPublicKey(), algorithm);
            } catch (Exception ignored) {
                continue;
            }
            if (leaf != null) {
                throw new java.security.cert.CertificateException(
                        "Ambiguous keybox: multiple certificates match private key");
            }
            leaf = candidate;
        }
        if (leaf == null) {
            throw new java.security.cert.CertificateException(
                    "No keybox certificate matches private key");
        }

        List<Certificate> ordered = new ArrayList<>();
        List<X509Certificate> remaining = new ArrayList<>(unique);
        X509Certificate current = leaf;
        while (true) {
            ordered.add(current);
            remaining.remove(current);
            if (current.getIssuerX500Principal().equals(current.getSubjectX500Principal())) {
                try {
                    current.verify(current.getPublicKey());
                    break;
                } catch (Exception ignored) {
                    // Self-issued certificates can be cross-signed during rotation.
                }
            }
            X509Certificate next = null;
            for (X509Certificate candidate : remaining) {
                if (!current.getIssuerX500Principal().equals(candidate.getSubjectX500Principal())) {
                    continue;
                }
                try {
                    current.verify(candidate.getPublicKey());
                } catch (Exception ignored) {
                    continue;
                }
                if (next != null) {
                    throw new java.security.cert.CertificateException(
                            "Ambiguous keybox: multiple matching issuer certificates");
                }
                next = candidate;
            }
            if (next == null) break;
            current = next;
        }
        if (!remaining.isEmpty()) {
            throw new java.security.cert.CertificateException(
                    "Keybox contains certificates disconnected from private key's chain");
        }
        return ordered;
    }

    private static void validateCertificateChain(List<Certificate> certificates)
            throws Exception {
        for (int i = 0; i < certificates.size(); i++) {
            X509Certificate certificate = (X509Certificate) certificates.get(i);
            if (i + 1 < certificates.size()) {
                X509Certificate issuer = (X509Certificate) certificates.get(i + 1);
                if (!certificate.getIssuerX500Principal().equals(issuer.getSubjectX500Principal())) {
                    throw new java.security.cert.CertificateException(
                            "Certificate issuer does not match next certificate at index " + i);
                }
                certificate.verify(issuer.getPublicKey());
            } else if (certificate.getSubjectX500Principal().equals(
                    certificate.getIssuerX500Principal())) {
                certificate.verify(certificate.getPublicKey());
            }
        }
    }

    private PrivateKey parsePrivateKey(String pem, String algorithm) throws Exception {
        String pemType = detectPemType(pem);
        byte[] keyBytes = parsePemContent(pem);

        if ("EC PRIVATE KEY".equals(pemType)
                || ("EC".equals(algorithm) && pemType == null)) {
            return parseEcPrivateKey(keyBytes, algorithm);
        }

        if ("RSA PRIVATE KEY".equals(pemType)
                || ("RSA".equals(algorithm) && pemType == null)) {
            return parseRsaPrivateKey(keyBytes);
        }

        if ("ENCRYPTED PRIVATE KEY".equals(pemType)) {
            throw new IllegalArgumentException("Encrypted private keys are not supported");
        }

        if ("PRIVATE KEY".equals(pemType)) {
            PrivateKeyInfo pkInfo = PrivateKeyInfo.getInstance(keyBytes);
            if ("RSA".equals(algorithm)) {
                return new KeyFactorySpi().generatePrivate(pkInfo);
            }
            if ("EC".equals(algorithm)) {
                return new EC().generatePrivate(pkInfo);
            }
            PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(keyBytes);
            return KeyFactory.getInstance(algorithm).generatePrivate(spec);
        }

        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(keyBytes);
        return KeyFactory.getInstance(algorithm).generatePrivate(spec);
    }

    private PrivateKey parseEcPrivateKey(byte[] keyBytes, String algorithm) throws Exception {
        try (ASN1InputStream asn1In = new ASN1InputStream(keyBytes)) {
            ASN1Primitive asn1 = asn1In.readObject();
            try {
                ECPrivateKey ecPrivateKey = ECPrivateKey.getInstance(asn1);
                X9ECParameters ecParams = ECNamedCurveTable.getByOID(
                        (ASN1ObjectIdentifier) ecPrivateKey.getParameters());
                ECDomainParameters domainParams = new ECDomainParameters(
                        ecParams.getCurve(), ecParams.getG(), ecParams.getN(), ecParams.getH());
                ECPrivateKeyParameters privParams = new ECPrivateKeyParameters(
                        ecPrivateKey.getKey(), domainParams);
                return new BCECPrivateKey(algorithm, privParams, null);
            } catch (Exception e) {
                PrivateKeyInfo pkInfo = PrivateKeyInfo.getInstance(asn1);
                return new EC().generatePrivate(pkInfo);
            }
        }
    }

    private PrivateKey parseRsaPrivateKey(byte[] keyBytes) throws Exception {
        try (ASN1InputStream asn1In = new ASN1InputStream(keyBytes)) {
            ASN1Primitive asn1 = asn1In.readObject();
            try {
                RSAPrivateKey rsaPrivateKey = RSAPrivateKey.getInstance(asn1);
                RSAPrivateCrtKeySpec rsaSpec = new RSAPrivateCrtKeySpec(
                        rsaPrivateKey.getModulus(),
                        rsaPrivateKey.getPublicExponent(),
                        rsaPrivateKey.getPrivateExponent(),
                        rsaPrivateKey.getPrime1(),
                        rsaPrivateKey.getPrime2(),
                        rsaPrivateKey.getExponent1(),
                        rsaPrivateKey.getExponent2(),
                        rsaPrivateKey.getCoefficient());
                return KeyFactory.getInstance("RSA").generatePrivate(rsaSpec);
            } catch (Exception e) {
                PrivateKeyInfo pkInfo = PrivateKeyInfo.getInstance(asn1);
                return new KeyFactorySpi().generatePrivate(pkInfo);
            }
        }
    }

    private String detectPemType(String pem) {
        if (pem == null) return null;
        Matcher m = PEM_HEADER.matcher(pem);
        return m.find() ? m.group(1).trim().toUpperCase(Locale.ROOT) : null;
    }

    private byte[] parsePemContent(String pem) {
        if (pem == null || pem.trim().isEmpty()) {
            throw new IllegalArgumentException("Missing PEM data");
        }
        Matcher matcher = PEM_BLOCK.matcher(pem);
        if (!matcher.matches()) {
            throw new IllegalArgumentException("Invalid PEM envelope");
        }
        String base64 = matcher.group(2).replaceAll("\\s", "");
        try {
            return Base64.getDecoder().decode(base64);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid PEM base64", e);
        }
    }

    /**
     * Extracts one keybox from a user-selected file. EvoX accepts either a complete
     * AndroidAttestation XML document or a PEM bundle containing one/two private keys
     * and their certificate chains. The caller must still run {@link #validate(String)}.
     */
    public static String extract(byte[] capture) {
        if (capture == null || capture.length == 0) {
            throw new IllegalArgumentException("Keybox is empty");
        }
        if (capture.length > MAX_CAPTURE_BYTES) {
            throw new IllegalArgumentException("Capture is larger than 256 KiB");
        }
        try {
            int start = findAttestationStart(capture, 0);
            if (start >= 0) return extractXml(capture, start);
            List<PemBlock> blocks = pemBlocks(capture);
            if (blocks.isEmpty()) {
                throw new IllegalArgumentException("No keybox found in the capture");
            }
            return extractPem(blocks);
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            String message = e.getMessage();
            throw new IllegalArgumentException(message == null || message.isEmpty()
                    ? "Keybox verification failed" : message);
        }
    }

    private static String extractXml(byte[] capture, int start) {
        int endTag = indexOf(capture, XML_END, start);
        if (endTag < 0) throw new IllegalArgumentException("Incomplete keybox XML");
        int end = endTag + XML_END.length;
        if (findAttestationStart(capture, end) >= 0) {
            throw new IllegalArgumentException("Expected one keybox XML document");
        }
        return decodeUtf8(capture, start, end);
    }

    private static String extractPem(List<PemBlock> blocks) throws Exception {
        List<PemBlock> keys = new ArrayList<>();
        List<X509Certificate> certificates = new ArrayList<>();
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        for (PemBlock block : blocks) {
            if ("CERTIFICATE".equals(block.label)) {
                Certificate certificate = factory.generateCertificate(
                        new ByteArrayInputStream(block.der));
                if (!(certificate instanceof X509Certificate)) {
                    throw new IllegalArgumentException("Cannot decode certificate");
                }
                X509Certificate parsed = (X509Certificate) certificate;
                if (!certificates.contains(parsed)) certificates.add(parsed);
            } else {
                keys.add(block);
            }
        }
        if (keys.isEmpty() || keys.size() > 2 || certificates.isEmpty()
                || certificates.size() > 16) {
            throw new IllegalArgumentException(
                    "PEM bundle needs 1 or 2 keys and 1 to 16 certificates");
        }

        KeyBoxManager parser = new KeyBoxManager();
        List<String> algorithms = new ArrayList<>();
        List<String> privateKeys = new ArrayList<>();
        List<List<X509Certificate>> chains = new ArrayList<>();
        List<X509Certificate> used = new ArrayList<>();
        for (PemBlock key : keys) {
            String algorithm = algorithmOf(key);
            String xmlAlgorithm = "EC".equals(algorithm) ? "ecdsa" : "rsa";
            if (algorithms.contains(xmlAlgorithm)) {
                throw new IllegalArgumentException("Duplicate key algorithm in one keybox");
            }
            PrivateKey privateKey = parser.parsePrivateKey(key.pem(), algorithm);
            List<X509Certificate> chain = chainForKey(privateKey, algorithm, certificates);
            for (X509Certificate certificate : chain) {
                if (!used.contains(certificate)) used.add(certificate);
            }
            algorithms.add(xmlAlgorithm);
            privateKeys.add(key.pem());
            chains.add(chain);
        }
        if (used.size() != certificates.size()) {
            throw new IllegalArgumentException("PEM bundle contains unrelated certificates");
        }
        return renderKeybox(algorithms, privateKeys, chains);
    }

    private static String algorithmOf(PemBlock key) throws Exception {
        if ("EC PRIVATE KEY".equals(key.label)) return "EC";
        if ("RSA PRIVATE KEY".equals(key.label)) return "RSA";
        String oid = PrivateKeyInfo.getInstance(key.der)
                .getPrivateKeyAlgorithm().getAlgorithm().getId();
        if ("1.2.840.113549.1.1.1".equals(oid)) return "RSA";
        if ("1.2.840.10045.2.1".equals(oid)) return "EC";
        throw new IllegalArgumentException("Unsupported private key algorithm");
    }

    private static List<X509Certificate> chainForKey(PrivateKey privateKey, String algorithm,
            List<X509Certificate> certificates) throws Exception {
        X509Certificate leaf = null;
        for (X509Certificate candidate : certificates) {
            if (!algorithmMatches(algorithm, candidate.getPublicKey())) continue;
            try {
                verifyPrivateKey(privateKey, candidate.getPublicKey(), algorithm);
            } catch (Exception ignored) {
                continue;
            }
            if (leaf != null) {
                throw new IllegalArgumentException(
                        "More than one certificate matches the private key");
            }
            leaf = candidate;
        }
        if (leaf == null) throw new IllegalArgumentException("No certificate matches the private key");

        List<X509Certificate> chain = new ArrayList<>();
        X509Certificate current = leaf;
        while (true) {
            chain.add(current);
            if (chain.size() > 8) {
                throw new IllegalArgumentException(
                        "Private key must match one leaf with one signed path");
            }
            if (current.getIssuerX500Principal().equals(current.getSubjectX500Principal())) {
                try {
                    current.verify(current.getPublicKey());
                    break;
                } catch (Exception ignored) {
                    // Self-issued but not self-signed: keep walking.
                }
            }
            X509Certificate next = null;
            int matches = 0;
            for (X509Certificate candidate : certificates) {
                if (chain.contains(candidate)) continue;
                if (!candidate.getSubjectX500Principal()
                        .equals(current.getIssuerX500Principal())) continue;
                try {
                    current.verify(candidate.getPublicKey());
                } catch (Exception ignored) {
                    continue;
                }
                matches++;
                next = candidate;
            }
            if (matches == 0) break;
            if (matches != 1) {
                throw new IllegalArgumentException(
                        "Private key must match one leaf with one signed path");
            }
            current = next;
        }
        return chain;
    }

    private static boolean algorithmMatches(String algorithm, PublicKey publicKey) {
        String got = publicKey.getAlgorithm();
        if (algorithm.equalsIgnoreCase(got)) return true;
        return "EC".equals(algorithm) && "ECDSA".equalsIgnoreCase(got);
    }

    private static String renderKeybox(List<String> algorithms, List<String> privateKeys,
            List<List<X509Certificate>> chains) throws CertificateEncodingException {
        StringBuilder xml = new StringBuilder();
        xml.append("<?xml version=\"1.0\"?>\n<AndroidAttestation>\n");
        xml.append("  <NumberOfKeyboxes>1</NumberOfKeyboxes>\n");
        xml.append("  <Keybox DeviceID=\"offline\">\n");
        for (int i = 0; i < algorithms.size(); i++) {
            xml.append("    <Key algorithm=\"").append(algorithms.get(i)).append("\">\n");
            xml.append("      <PrivateKey format=\"pem\">\n");
            xml.append(privateKeys.get(i).trim()).append('\n');
            xml.append("      </PrivateKey>\n");
            List<X509Certificate> chain = chains.get(i);
            xml.append("      <CertificateChain>\n        <NumberOfCertificates>");
            xml.append(chain.size()).append("</NumberOfCertificates>\n");
            for (X509Certificate certificate : chain) {
                xml.append("        <Certificate format=\"pem\">\n");
                xml.append(wrapPem("CERTIFICATE", certificate.getEncoded())).append('\n');
                xml.append("        </Certificate>\n");
            }
            xml.append("      </CertificateChain>\n    </Key>\n");
        }
        xml.append("  </Keybox>\n</AndroidAttestation>\n");
        return xml.toString();
    }

    private static final class PemBlock {
        final String label;
        final byte[] der;

        PemBlock(String label, byte[] der) {
            this.label = label;
            this.der = der;
        }

        String pem() {
            return wrapPem(label, der);
        }
    }

    private static List<PemBlock> pemBlocks(byte[] bytes) {
        List<PemBlock> blocks = new ArrayList<>();
        int offset = 0;
        while (true) {
            int start = indexOf(bytes, PEM_BEGIN, offset);
            if (start < 0) break;
            int labelStart = start + PEM_BEGIN.length;
            int labelEnd = indexOf(bytes, ascii("-----"), labelStart);
            if (labelEnd < 0) throw new IllegalArgumentException("Incomplete PEM header");
            String label = ascii(bytes, labelStart, labelEnd);
            if (!"CERTIFICATE".equals(label) && !"PRIVATE KEY".equals(label)
                    && !"EC PRIVATE KEY".equals(label) && !"RSA PRIVATE KEY".equals(label)) {
                throw new IllegalArgumentException("Unsupported PEM block type");
            }
            int bodyStart = labelEnd + 5;
            byte[] endMarker = ascii("-----END " + label + "-----");
            int end = indexOf(bytes, endMarker, bodyStart);
            if (end < 0) throw new IllegalArgumentException("Incomplete PEM block");
            blocks.add(new PemBlock(label, decodePemBody(bytes, bodyStart, end)));
            if (blocks.size() > 128) throw new IllegalArgumentException("Too many PEM blocks");
            offset = end + endMarker.length;
        }
        return blocks;
    }

    private static byte[] decodePemBody(byte[] bytes, int start, int end) {
        ByteArrayOutputStream clean = new ByteArrayOutputStream();
        for (int i = start; i < end; i++) {
            byte value = bytes[i];
            if (value == ' ' || value == '\t' || value == '\n' || value == '\r') continue;
            clean.write(value);
        }
        try {
            return Base64.getDecoder().decode(clean.toByteArray());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid PEM base64");
        }
    }

    private static String wrapPem(String label, byte[] der) {
        String encoded = Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der);
        return "-----BEGIN " + label + "-----\n" + encoded + "\n-----END " + label + "-----";
    }

    private static int findAttestationStart(byte[] bytes, int from) {
        int offset = from;
        while (offset >= 0 && offset < bytes.length) {
            int next = indexOf(bytes, ascii("<"), offset);
            if (next < 0) return -1;
            if (startsWith(bytes, next, COMMENT_OPEN)) {
                int close = indexOf(bytes, COMMENT_CLOSE, next + COMMENT_OPEN.length);
                if (close < 0) return -1;
                offset = close + COMMENT_CLOSE.length;
                continue;
            }
            if (startsWith(bytes, next, XML_MARKER)) {
                int after = next + XML_MARKER.length;
                if (after < bytes.length) {
                    byte mark = bytes[after];
                    if (mark == '>' || mark == '/' || mark == ' ' || mark == '\t'
                            || mark == '\r' || mark == '\n') return next;
                }
            }
            offset = next + 1;
        }
        return -1;
    }

    private static String decodeUtf8(byte[] bytes, int start, int end) {
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        try {
            return decoder.decode(ByteBuffer.wrap(bytes, start, end - start)).toString();
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("Keybox XML is not UTF-8");
        }
    }

    private static byte[] ascii(String value) {
        return value.getBytes(StandardCharsets.US_ASCII);
    }

    private static String ascii(byte[] bytes, int start, int end) {
        for (int i = start; i < end; i++) {
            if (bytes[i] < 0x20 || bytes[i] > 0x7e) {
                throw new IllegalArgumentException("Invalid PEM label");
            }
        }
        return new String(bytes, start, end - start, StandardCharsets.US_ASCII);
    }

    private static boolean startsWith(byte[] bytes, int offset, byte[] prefix) {
        if (offset < 0 || offset + prefix.length > bytes.length) return false;
        for (int i = 0; i < prefix.length; i++) {
            if (bytes[offset + i] != prefix[i]) return false;
        }
        return true;
    }

    private static int indexOf(byte[] bytes, byte[] needle, int from) {
        if (needle.length == 0 || from < 0) return -1;
        int last = bytes.length - needle.length;
        for (int i = from; i <= last; i++) {
            boolean match = true;
            for (int j = 0; j < needle.length; j++) {
                if (bytes[i + j] != needle[j]) {
                    match = false;
                    break;
                }
            }
            if (match) return i;
        }
        return -1;
    }

    private static boolean unsafeXml(String xml) {
        if (xml.length() > MAX_KEYBOX_XML_CHARS) return true;
        String upper = sanitizeXml(xml).toUpperCase(Locale.ROOT);
        return upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY");
    }

    private static String normalizeAlgorithm(String algorithm) {
        if (algorithm == null) return null;
        String normalized = algorithm.trim().toLowerCase(Locale.ROOT);
        if ("ec".equals(normalized) || "ecdsa".equals(normalized)) return "EC";
        if ("rsa".equals(normalized)) return "RSA";
        return null;
    }

    public static String sanitizeXml(String content) {
        content = content.trim();
        String[] boms = {"﻿", "￾", "\u0000﻿", "\u0000"};
        for (String bom : boms) {
            if (content.startsWith(bom)) {
                content = content.substring(bom.length());
            }
        }
        content = ZERO_WIDTH.matcher(content).replaceAll("");
        content = XML_COMMENT.matcher(content).replaceAll("");
        return content.trim();
    }
}

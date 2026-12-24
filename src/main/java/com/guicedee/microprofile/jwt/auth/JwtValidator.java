// SPDX-License-Identifier: Apache-2.0
package com.guicedee.microprofile.jwt.auth;

import com.guicedee.microprofile.jwt.auth.JwtKeyMaterial.DecryptionKey;
import com.guicedee.microprofile.jwt.auth.JwtKeyMaterial.VerificationKey;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;

/**
 * Validates a MicroProfile JWT bearer token: optional JWE decryption, signature verification, and the issuer,
 * audience, time and name requirements of the specification.
 */
public final class JwtValidator {
    private static final Set<String> KEY_ALGORITHMS = Set.of("RSA-OAEP", "RSA-OAEP-256");

    private JwtValidator() {}

    /** A token whose signature and claims were accepted. */
    public record ValidatedToken(String rawToken, JsonObject claims) {}

    /**
     * Validates a token against the settings, loading keys on demand.
     *
     * @param token    the compact token as received
     * @param settings the {@code mp.jwt.*} configuration
     * @param keys     the key store for the settings
     * @return the accepted claims
     * @throws JwtValidationException when the token must be rejected with HTTP 401
     */
    public static ValidatedToken validate(String token, JwtSettings settings, JwtKeyStore keys)
            throws JwtValidationException {
        try {
            String[] parts = token.split("\\.", -1);
            String signed = token;
            if (settings.decrypts()) {
                if (parts.length != 5) throw new JwtValidationException("The token is not encrypted");
                signed = decrypt(parts, settings, keys);
                parts = signed.split("\\.", -1);
            } else if (parts.length == 5) {
                throw new JwtValidationException("An encrypted token was received but no decryption key is configured");
            }
            if (parts.length != 3) throw new JwtValidationException("The token is not a compact JWS");
            if (!settings.verifies()) throw new JwtValidationException("No verification key is configured");

            JsonObject header = json(parts[0]);
            String algorithm = header.getString("alg");
            if (algorithm == null || !settings.algorithms().contains(algorithm)) {
                throw new JwtValidationException("The signature algorithm " + algorithm + " is not accepted");
            }
            verifySignature(parts, header, algorithm, keys.verificationKeys());
            JsonObject claims = json(parts[1]);
            checkClaims(claims, settings);
            claims.put("raw_token", token);
            return new ValidatedToken(token, claims);
        } catch (GeneralSecurityException failure) {
            throw new JwtValidationException("The token cannot be verified: " + failure.getMessage(), failure);
        } catch (RuntimeException failure) {
            throw new JwtValidationException("The token is malformed: " + failure.getMessage(), failure);
        }
    }

    // ── JWE ─────────────────────────────────────────────

    private static String decrypt(String[] parts, JwtSettings settings, JwtKeyStore keys)
            throws GeneralSecurityException, JwtValidationException {
        JsonObject header = json(parts[0]);
        String algorithm = header.getString("alg");
        Set<String> accepted = settings.decryptAlgorithm() == null ? KEY_ALGORITHMS : Set.of(settings.decryptAlgorithm());
        if (algorithm == null || !accepted.contains(algorithm) || !KEY_ALGORITHMS.contains(algorithm)) {
            throw new JwtValidationException("The key management algorithm " + algorithm + " is not accepted");
        }
        String contentType = header.getString("cty");
        if (contentType == null || !(contentType.equalsIgnoreCase("JWT") || contentType.equalsIgnoreCase("application/jwt"))) {
            throw new JwtValidationException("The encrypted token does not declare a nested JWT");
        }
        String encryption = header.getString("enc");
        if (encryption == null) throw new JwtValidationException("The encrypted token declares no content encryption");

        byte[] encryptedKey = Base64.getUrlDecoder().decode(parts[1]);
        byte[] iv = Base64.getUrlDecoder().decode(parts[2]);
        byte[] cipherText = Base64.getUrlDecoder().decode(parts[3]);
        byte[] tag = Base64.getUrlDecoder().decode(parts[4]);
        byte[] aad = parts[0].getBytes(StandardCharsets.US_ASCII);

        byte[] plain = null;
        GeneralSecurityException last = null;
        for (DecryptionKey candidate : orderedDecryptionKeys(keys.decryptionKeys(), header.getString("kid"))) {
            try {
                byte[] contentKey = unwrap(algorithm, candidate, encryptedKey);
                plain = decryptContent(encryption, contentKey, iv, cipherText, tag, aad);
                break;
            } catch (GeneralSecurityException failure) {
                last = failure;
            }
        }
        if (plain == null) throw new JwtValidationException("The encrypted token cannot be decrypted", last);
        if ("DEF".equals(header.getString("zip"))) plain = inflate(plain);
        return new String(plain, StandardCharsets.UTF_8);
    }

    private static List<DecryptionKey> orderedDecryptionKeys(List<DecryptionKey> keys, String keyId) {
        List<DecryptionKey> ordered = new ArrayList<>();
        for (DecryptionKey key : keys) if (keyId != null && keyId.equals(key.keyId())) ordered.add(key);
        for (DecryptionKey key : keys) if (!ordered.contains(key)) ordered.add(key);
        return ordered;
    }

    private static byte[] unwrap(String algorithm, DecryptionKey key, byte[] encryptedKey) throws GeneralSecurityException {
        if (key.algorithm() != null && !key.algorithm().equals(algorithm)) {
            throw new GeneralSecurityException("The key is restricted to " + key.algorithm());
        }
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPPadding");
        OAEPParameterSpec parameters = "RSA-OAEP-256".equals(algorithm)
                ? new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)
                : new OAEPParameterSpec("SHA-1", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT);
        cipher.init(Cipher.DECRYPT_MODE, key.key(), parameters);
        return cipher.doFinal(encryptedKey);
    }

    private static byte[] decryptContent(String encryption, byte[] key, byte[] iv, byte[] cipherText, byte[] tag, byte[] aad)
            throws GeneralSecurityException {
        switch (encryption) {
            case "A128GCM", "A192GCM", "A256GCM" -> {
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
                cipher.updateAAD(aad);
                ByteArrayOutputStream joined = new ByteArrayOutputStream();
                joined.writeBytes(cipherText);
                joined.writeBytes(tag);
                return cipher.doFinal(joined.toByteArray());
            }
            case "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512" -> {
                int half = key.length / 2;
                String hash = switch (encryption) {
                    case "A128CBC-HS256" -> "HmacSHA256";
                    case "A192CBC-HS384" -> "HmacSHA384";
                    default -> "HmacSHA512";
                };
                Mac mac = Mac.getInstance(hash);
                mac.init(new SecretKeySpec(Arrays.copyOfRange(key, 0, half), hash));
                mac.update(aad);
                mac.update(iv);
                mac.update(cipherText);
                mac.update(ByteBuffer.allocate(8).putLong((long) aad.length * 8).array());
                byte[] expected = Arrays.copyOf(mac.doFinal(), half);
                if (!MessageDigest.isEqual(expected, tag)) throw new GeneralSecurityException("The authentication tag differs");
                Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
                cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(Arrays.copyOfRange(key, half, key.length), "AES"),
                        new IvParameterSpec(iv));
                return cipher.doFinal(cipherText);
            }
            default -> throw new GeneralSecurityException("Unsupported content encryption " + encryption);
        }
    }

    private static byte[] inflate(byte[] compressed) throws GeneralSecurityException {
        Inflater inflater = new Inflater(true);
        try {
            inflater.setInput(compressed);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            while (!inflater.finished()) {
                int length = inflater.inflate(buffer);
                if (length == 0 && (inflater.needsInput() || inflater.needsDictionary())) break;
                out.write(buffer, 0, length);
            }
            return out.toByteArray();
        } catch (DataFormatException failure) {
            throw new GeneralSecurityException("The compressed payload is malformed", failure);
        } finally {
            inflater.end();
        }
    }

    // ── JWS ─────────────────────────────────────────────

    private static void verifySignature(String[] parts, JsonObject header, String algorithm, List<VerificationKey> keys)
            throws GeneralSecurityException, JwtValidationException {
        String javaAlgorithm = switch (algorithm) {
            case "RS256" -> "SHA256withRSA";
            case "RS384" -> "SHA384withRSA";
            case "RS512" -> "SHA512withRSA";
            case "ES256" -> "SHA256withECDSA";
            case "ES384" -> "SHA384withECDSA";
            case "ES512" -> "SHA512withECDSA";
            default -> throw new JwtValidationException("The signature algorithm " + algorithm + " is not supported");
        };
        boolean elliptic = algorithm.startsWith("ES");
        byte[] signature = Base64.getUrlDecoder().decode(parts[2]);
        byte[] signed = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);
        for (VerificationKey candidate : orderedVerificationKeys(keys, header.getString("kid"))) {
            if (candidate.algorithm() != null && !candidate.algorithm().equals(algorithm)) continue;
            PublicKey key = candidate.key();
            if (elliptic != "EC".equals(key.getAlgorithm())) continue;
            Signature verifier = Signature.getInstance(javaAlgorithm);
            verifier.initVerify(key);
            verifier.update(signed);
            byte[] encoded = elliptic ? derSignature(signature) : signature;
            try {
                if (verifier.verify(encoded)) return;
            } catch (java.security.SignatureException invalid) {
                // This key does not verify the token; another configured key may.
            }
        }
        throw new JwtValidationException("The signature does not verify against any configured key");
    }

    private static List<VerificationKey> orderedVerificationKeys(List<VerificationKey> keys, String keyId) {
        List<VerificationKey> ordered = new ArrayList<>();
        for (VerificationKey key : keys) if (keyId != null && keyId.equals(key.keyId())) ordered.add(key);
        for (VerificationKey key : keys) if (!ordered.contains(key)) ordered.add(key);
        return ordered;
    }

    // JOSE signatures are R || S; the JCA expects the DER SEQUENCE of both integers.
    private static byte[] derSignature(byte[] joseSignature) throws GeneralSecurityException {
        if (joseSignature.length == 0 || joseSignature.length % 2 != 0) {
            throw new GeneralSecurityException("The ECDSA signature has an invalid length");
        }
        int half = joseSignature.length / 2;
        byte[] r = integer(Arrays.copyOfRange(joseSignature, 0, half));
        byte[] s = integer(Arrays.copyOfRange(joseSignature, half, joseSignature.length));
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(0x02);
        length(body, r.length);
        body.writeBytes(r);
        body.write(0x02);
        length(body, s.length);
        body.writeBytes(s);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0x30);
        length(out, body.size());
        out.writeBytes(body.toByteArray());
        return out.toByteArray();
    }

    private static byte[] integer(byte[] unsigned) {
        return new BigInteger(1, unsigned).toByteArray();
    }

    private static void length(ByteArrayOutputStream out, int length) {
        if (length < 0x80) {
            out.write(length);
        } else {
            byte[] bytes = BigInteger.valueOf(length).toByteArray();
            int offset = bytes[0] == 0 ? 1 : 0;
            out.write(0x80 | (bytes.length - offset));
            out.write(bytes, offset, bytes.length - offset);
        }
    }

    // ── claims ──────────────────────────────────────────

    private static void checkClaims(JsonObject claims, JwtSettings settings) throws JwtValidationException {
        long now = Instant.now().getEpochSecond();
        long skew = settings.clockSkew();

        Long exp = time(claims, "exp");
        if (exp == null) throw new JwtValidationException("The token has no exp claim");
        if (now > exp + skew) throw new JwtValidationException("The token has expired");
        Long nbf = time(claims, "nbf");
        if (nbf != null && now + skew < nbf) throw new JwtValidationException("The token is not yet valid");
        Long iat = time(claims, "iat");
        if (iat != null && iat > exp) throw new JwtValidationException("The token was issued after it expires");
        if (settings.tokenAge() != null) {
            if (iat == null) throw new JwtValidationException("The token has no iat claim to age");
            if (now - iat > settings.tokenAge()) throw new JwtValidationException("The token is too old");
        }

        if (settings.issuer() != null && !settings.issuer().equals(claims.getValue("iss"))) {
            throw new JwtValidationException("The issuer is not " + settings.issuer());
        }
        if (!settings.audiences().isEmpty()) {
            Set<String> audience = new LinkedHashSet<>();
            Object value = claims.getValue("aud");
            if (value instanceof String single) audience.add(single);
            else if (value instanceof JsonArray array) array.forEach(entry -> audience.add(String.valueOf(entry)));
            if (audience.stream().noneMatch(settings.audiences()::contains)) {
                throw new JwtValidationException("The audience does not match the configured audiences");
            }
        }
        if (!named(claims, "upn") && !named(claims, "preferred_username") && !named(claims, "sub")) {
            throw new JwtValidationException("The token has none of the upn, preferred_username and sub claims");
        }
    }

    private static boolean named(JsonObject claims, String name) {
        return claims.getValue(name) instanceof String value && !value.isBlank();
    }

    private static Long time(JsonObject claims, String name) throws JwtValidationException {
        Object value = claims.getValue(name);
        if (value == null) return null;
        if (value instanceof Number number) return number.longValue();
        throw new JwtValidationException("The " + name + " claim is not a number");
    }

    private static JsonObject json(String encoded) throws JwtValidationException {
        try {
            return new JsonObject(new String(Base64.getUrlDecoder().decode(encoded), StandardCharsets.UTF_8));
        } catch (RuntimeException failure) {
            throw new JwtValidationException("The token section is not valid Base64URL JSON", failure);
        }
    }
}

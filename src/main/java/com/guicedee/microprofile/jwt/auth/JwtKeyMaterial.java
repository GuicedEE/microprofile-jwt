// SPDX-License-Identifier: Apache-2.0
package com.guicedee.microprofile.jwt.auth;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.CertificateFactory;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPrivateCrtKeySpec;
import java.security.spec.RSAPrivateKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parses the key formats allowed by the MicroProfile JWT configuration: PEM (PKCS#8, PKCS#1, X.509, certificate),
 * a single JWK, a JWK set, and a Base64 encoding of any of them.
 */
public final class JwtKeyMaterial {
    private static final Pattern PEM = Pattern.compile(
            "-----BEGIN ([A-Z0-9 ]+)-----([A-Za-z0-9+/=\\s]+?)-----END \\1-----");
    private static final byte[] RSA_ALGORITHM_IDENTIFIER = {
            0x30, 0x0d, 0x06, 0x09, 0x2a, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00};

    private JwtKeyMaterial() {}

    /** A verification key and the identity it advertises. */
    public record VerificationKey(String keyId, String algorithm, PublicKey key) {}

    /** A decryption key and the identity it advertises. */
    public record DecryptionKey(String keyId, String algorithm, PrivateKey key) {}

    /**
     * Parses verification keys from PEM, JWK, JWKS or the Base64 form of those.
     *
     * @param content the configured value or the content of the configured location
     * @return the keys found; never empty
     * @throws GeneralSecurityException when no key can be read
     */
    public static List<VerificationKey> publicKeys(String content) throws GeneralSecurityException {
        String text = content == null ? "" : content.strip();
        if (text.isEmpty()) throw new GeneralSecurityException("No key material was supplied");
        List<VerificationKey> keys = new ArrayList<>();
        if (text.startsWith("{")) {
            JsonObject json = parse(text);
            if (json.containsKey("keys")) {
                JsonArray array = json.getJsonArray("keys");
                for (int i = 0; i < array.size(); i++) addPublic(keys, array.getJsonObject(i));
            } else {
                addPublic(keys, json);
            }
        } else if (text.startsWith("-----BEGIN")) {
            Matcher matcher = PEM.matcher(text);
            while (matcher.find()) keys.add(new VerificationKey(null, null, pemPublic(matcher.group(1), matcher.group(2))));
        } else {
            byte[] decoded = decodeBase64(text);
            String inner = new String(decoded, StandardCharsets.UTF_8).strip();
            if (inner.startsWith("{") || inner.startsWith("-----BEGIN")) return publicKeys(inner);
            keys.add(new VerificationKey(null, null, derPublic(decoded)));
        }
        if (keys.isEmpty()) throw new GeneralSecurityException("No public key was found in the supplied key material");
        return keys;
    }

    /**
     * Parses decryption keys from PEM (PKCS#8 or PKCS#1), JWK, JWKS or the Base64 form of those.
     *
     * @param content the content of the configured location
     * @return the keys found; never empty
     * @throws GeneralSecurityException when no key can be read
     */
    public static List<DecryptionKey> privateKeys(String content) throws GeneralSecurityException {
        String text = content == null ? "" : content.strip();
        if (text.isEmpty()) throw new GeneralSecurityException("No key material was supplied");
        List<DecryptionKey> keys = new ArrayList<>();
        if (text.startsWith("{")) {
            JsonObject json = parse(text);
            if (json.containsKey("keys")) {
                JsonArray array = json.getJsonArray("keys");
                for (int i = 0; i < array.size(); i++) addPrivate(keys, array.getJsonObject(i));
            } else {
                addPrivate(keys, json);
            }
        } else if (text.startsWith("-----BEGIN")) {
            Matcher matcher = PEM.matcher(text);
            while (matcher.find()) keys.add(new DecryptionKey(null, null, pemPrivate(matcher.group(1), matcher.group(2))));
        } else {
            byte[] decoded = decodeBase64(text);
            String inner = new String(decoded, StandardCharsets.UTF_8).strip();
            if (inner.startsWith("{") || inner.startsWith("-----BEGIN")) return privateKeys(inner);
            keys.add(new DecryptionKey(null, null, derPrivate(decoded)));
        }
        if (keys.isEmpty()) throw new GeneralSecurityException("No private key was found in the supplied key material");
        return keys;
    }

    private static JsonObject parse(String text) throws GeneralSecurityException {
        try {
            return new JsonObject(text);
        } catch (RuntimeException failure) {
            throw new GeneralSecurityException("The key material is not valid JSON", failure);
        }
    }

    private static void addPublic(List<VerificationKey> keys, JsonObject jwk) throws GeneralSecurityException {
        String use = jwk.getString("use");
        if (use != null && !"sig".equals(use)) return;
        keys.add(new VerificationKey(jwk.getString("kid"), jwk.getString("alg"), jwkPublic(jwk)));
    }

    private static void addPrivate(List<DecryptionKey> keys, JsonObject jwk) throws GeneralSecurityException {
        String use = jwk.getString("use");
        if (use != null && !"enc".equals(use)) return;
        if (!jwk.containsKey("d")) return;
        keys.add(new DecryptionKey(jwk.getString("kid"), jwk.getString("alg"), jwkPrivate(jwk)));
    }

    private static PublicKey jwkPublic(JsonObject jwk) throws GeneralSecurityException {
        String type = jwk.getString("kty");
        if ("RSA".equals(type)) {
            return KeyFactory.getInstance("RSA").generatePublic(
                    new RSAPublicKeySpec(integer(jwk, "n"), integer(jwk, "e")));
        }
        if ("EC".equals(type)) {
            ECParameterSpec parameters = curve(jwk.getString("crv"));
            ECPoint point = new ECPoint(integer(jwk, "x"), integer(jwk, "y"));
            return KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(point, parameters));
        }
        throw new GeneralSecurityException("Unsupported JWK key type " + type);
    }

    private static PrivateKey jwkPrivate(JsonObject jwk) throws GeneralSecurityException {
        if (!"RSA".equals(jwk.getString("kty"))) {
            throw new GeneralSecurityException("Unsupported JWK decryption key type " + jwk.getString("kty"));
        }
        KeyFactory factory = KeyFactory.getInstance("RSA");
        if (jwk.containsKey("p") && jwk.containsKey("q") && jwk.containsKey("dp")
                && jwk.containsKey("dq") && jwk.containsKey("qi")) {
            return factory.generatePrivate(new RSAPrivateCrtKeySpec(integer(jwk, "n"), integer(jwk, "e"),
                    integer(jwk, "d"), integer(jwk, "p"), integer(jwk, "q"),
                    integer(jwk, "dp"), integer(jwk, "dq"), integer(jwk, "qi")));
        }
        return factory.generatePrivate(new RSAPrivateKeySpec(integer(jwk, "n"), integer(jwk, "d")));
    }

    private static ECParameterSpec curve(String name) throws GeneralSecurityException {
        String standard = switch (name == null ? "" : name) {
            case "P-256" -> "secp256r1";
            case "P-384" -> "secp384r1";
            case "P-521" -> "secp521r1";
            default -> throw new GeneralSecurityException("Unsupported JWK curve " + name);
        };
        AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
        parameters.init(new ECGenParameterSpec(standard));
        return parameters.getParameterSpec(ECParameterSpec.class);
    }

    private static BigInteger integer(JsonObject jwk, String member) throws GeneralSecurityException {
        String value = jwk.getString(member);
        if (value == null) throw new GeneralSecurityException("The JWK is missing the member " + member);
        return new BigInteger(1, Base64.getUrlDecoder().decode(value));
    }

    private static PublicKey pemPublic(String label, String body) throws GeneralSecurityException {
        byte[] der = Base64.getMimeDecoder().decode(body.strip());
        return switch (label) {
            case "PUBLIC KEY" -> derPublic(der);
            case "RSA PUBLIC KEY" -> KeyFactory.getInstance("RSA").generatePublic(
                    new X509EncodedKeySpec(rsaPublicInfo(der)));
            case "CERTIFICATE" -> {
                try {
                    yield CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(der))
                            .getPublicKey();
                } catch (java.security.cert.CertificateException failure) {
                    throw new GeneralSecurityException("The certificate cannot be read", failure);
                }
            }
            default -> throw new GeneralSecurityException("Unsupported PEM block " + label);
        };
    }

    private static PrivateKey pemPrivate(String label, String body) throws GeneralSecurityException {
        byte[] der = Base64.getMimeDecoder().decode(body.strip());
        return switch (label) {
            case "PRIVATE KEY" -> derPrivate(der);
            case "RSA PRIVATE KEY" -> KeyFactory.getInstance("RSA").generatePrivate(
                    new PKCS8EncodedKeySpec(rsaPrivateInfo(der)));
            default -> throw new GeneralSecurityException("Unsupported PEM block " + label);
        };
    }

    private static PublicKey derPublic(byte[] der) throws GeneralSecurityException {
        GeneralSecurityException last = null;
        for (String algorithm : List.of("RSA", "EC")) {
            try {
                return KeyFactory.getInstance(algorithm).generatePublic(new X509EncodedKeySpec(der));
            } catch (GeneralSecurityException failure) {
                last = failure;
            }
        }
        throw new GeneralSecurityException("The public key cannot be read as an RSA or EC key", last);
    }

    private static PrivateKey derPrivate(byte[] der) throws GeneralSecurityException {
        GeneralSecurityException last = null;
        for (String algorithm : List.of("RSA", "EC")) {
            try {
                return KeyFactory.getInstance(algorithm).generatePrivate(new PKCS8EncodedKeySpec(der));
            } catch (GeneralSecurityException failure) {
                last = failure;
            }
        }
        throw new GeneralSecurityException("The private key cannot be read as an RSA or EC key", last);
    }

    private static byte[] decodeBase64(String text) throws GeneralSecurityException {
        String compact = text.replaceAll("\\s", "");
        try {
            return Base64.getDecoder().decode(compact);
        } catch (IllegalArgumentException standard) {
            try {
                return Base64.getUrlDecoder().decode(compact);
            } catch (IllegalArgumentException url) {
                throw new GeneralSecurityException("The key material is neither PEM, JSON nor Base64", url);
            }
        }
    }

    // PKCS#1 RSAPublicKey -> SubjectPublicKeyInfo
    private static byte[] rsaPublicInfo(byte[] pkcs1) {
        byte[] bits = concatenate(new byte[]{0x00}, pkcs1);
        return sequence(concatenate(RSA_ALGORITHM_IDENTIFIER, element(0x03, bits)));
    }

    // PKCS#1 RSAPrivateKey -> PrivateKeyInfo
    private static byte[] rsaPrivateInfo(byte[] pkcs1) {
        return sequence(concatenate(new byte[]{0x02, 0x01, 0x00}, RSA_ALGORITHM_IDENTIFIER, element(0x04, pkcs1)));
    }

    private static byte[] sequence(byte[] content) {
        return element(0x30, content);
    }

    private static byte[] element(int tag, byte[] content) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        int length = content.length;
        if (length < 0x80) {
            out.write(length);
        } else {
            byte[] bytes = BigInteger.valueOf(length).toByteArray();
            int offset = bytes[0] == 0 ? 1 : 0;
            out.write(0x80 | (bytes.length - offset));
            out.write(bytes, offset, bytes.length - offset);
        }
        out.writeBytes(content);
        return out.toByteArray();
    }

    private static byte[] concatenate(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) out.writeBytes(part);
        return out.toByteArray();
    }
}

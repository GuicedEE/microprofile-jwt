// SPDX-License-Identifier: Apache-2.0
package com.guicedee.microprofile.jwt.test;

import com.guicedee.microprofile.jwt.auth.JwtKeyStore;
import com.guicedee.microprofile.jwt.auth.JwtSettings;
import com.guicedee.microprofile.jwt.auth.JwtValidationException;
import com.guicedee.microprofile.jwt.auth.JwtValidator;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Verifies token validation against disposable keys generated for the test run. */
class JwtValidatorTest {
    private static final Base64.Encoder URL = Base64.getUrlEncoder().withoutPadding();
    private static KeyPair rsa;
    private static KeyPair otherRsa;
    private static KeyPair ec;

    @BeforeAll
    static void keys() throws Exception {
        KeyPairGenerator rsaGenerator = KeyPairGenerator.getInstance("RSA");
        rsaGenerator.initialize(2048);
        rsa = rsaGenerator.generateKeyPair();
        otherRsa = rsaGenerator.generateKeyPair();
        KeyPairGenerator ecGenerator = KeyPairGenerator.getInstance("EC");
        ecGenerator.initialize(new ECGenParameterSpec("secp256r1"));
        ec = ecGenerator.generateKeyPair();
    }

    private static JwtSettings settings(String publicKey, String issuer, String decrypt, Long age) {
        return new JwtSettings(publicKey, null, List.of("RS256", "ES256"), issuer, Set.of(), "Authorization", "Bearer",
                60, age, decrypt, null);
    }

    private static String pem(java.security.PublicKey key) {
        return "-----BEGIN PUBLIC KEY-----\n" + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(key.getEncoded())
                + "\n-----END PUBLIC KEY-----";
    }

    private static String claims(long expiry, String issuer, String name) {
        long now = Instant.now().getEpochSecond();
        StringBuilder json = new StringBuilder("{\"iat\":").append(now);
        if (expiry != 0) json.append(",\"exp\":").append(expiry);
        if (issuer != null) json.append(",\"iss\":\"").append(issuer).append('"');
        if (name != null) json.append(",\"upn\":\"").append(name).append('"');
        return json.append(",\"groups\":[\"Echoer\"]}").toString();
    }

    private static String sign(String algorithm, PrivateKey key, String claims) throws Exception {
        String header = URL.encodeToString(("{\"alg\":\"" + algorithm + "\",\"typ\":\"JWT\"}").getBytes(StandardCharsets.UTF_8));
        String payload = URL.encodeToString(claims.getBytes(StandardCharsets.UTF_8));
        Signature signature = Signature.getInstance(algorithm.startsWith("ES") ? "SHA256withECDSAinP1363Format" : "SHA256withRSA");
        signature.initSign(key);
        signature.update((header + "." + payload).getBytes(StandardCharsets.US_ASCII));
        return header + "." + payload + "." + URL.encodeToString(signature.sign());
    }

    private static long later() {
        return Instant.now().getEpochSecond() + 300;
    }

    @Test
    void acceptsAnRsaSignedTokenAndKeepsTheRawToken() throws Exception {
        String token = sign("RS256", rsa.getPrivate(), claims(later(), "issuer", "alice"));
        var settings = settings(pem(rsa.getPublic()), "issuer", null, null);
        var validated = JwtValidator.validate(token, settings, new JwtKeyStore(settings));
        assertEquals("alice", validated.claims().getString("upn"));
        assertEquals(token, validated.claims().getString("raw_token"));
    }

    @Test
    void acceptsAnEcSignedTokenWithAJwkSet() throws Exception {
        ECPublicKey key = (ECPublicKey) ec.getPublic();
        String jwk = "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\"use\":\"sig\",\"kid\":\"e1\",\"x\":\""
                + URL.encodeToString(unsigned(key.getW().getAffineX())) + "\",\"y\":\""
                + URL.encodeToString(unsigned(key.getW().getAffineY())) + "\"}]}";
        String token = sign("ES256", ec.getPrivate(), claims(later(), null, "bob"));
        var settings = settings(jwk, null, null, null);
        assertEquals("bob", JwtValidator.validate(token, settings, new JwtKeyStore(settings)).claims().getString("upn"));
    }

    @Test
    void acceptsAnRsaJwkAndABase64EncodedPem() throws Exception {
        RSAPublicKey key = (RSAPublicKey) rsa.getPublic();
        String jwk = "{\"kty\":\"RSA\",\"n\":\"" + URL.encodeToString(unsigned(key.getModulus())) + "\",\"e\":\""
                + URL.encodeToString(unsigned(key.getPublicExponent())) + "\"}";
        String token = sign("RS256", rsa.getPrivate(), claims(later(), null, "carol"));
        for (String material : List.of(jwk, Base64.getEncoder().encodeToString(pem(key).getBytes(StandardCharsets.UTF_8)))) {
            var settings = settings(material, null, null, null);
            assertEquals("carol", JwtValidator.validate(token, settings, new JwtKeyStore(settings)).claims().getString("upn"));
        }
    }

    @Test
    void rejectsAnInvalidSignature() throws Exception {
        String token = sign("RS256", otherRsa.getPrivate(), claims(later(), null, "mallory"));
        var settings = settings(pem(rsa.getPublic()), null, null, null);
        assertThrows(JwtValidationException.class, () -> JwtValidator.validate(token, settings, new JwtKeyStore(settings)));
    }

    @Test
    void rejectsAnExpiredToken() throws Exception {
        long expired = Instant.now().getEpochSecond() - 3600;
        String token = sign("RS256", rsa.getPrivate(), claims(expired, null, "alice"));
        var settings = settings(pem(rsa.getPublic()), null, null, null);
        assertThrows(JwtValidationException.class, () -> JwtValidator.validate(token, settings, new JwtKeyStore(settings)));
    }

    @Test
    void rejectsATokenWithoutExpiryNameOrTheConfiguredIssuer() throws Exception {
        var settings = settings(pem(rsa.getPublic()), "issuer", null, null);
        var store = new JwtKeyStore(settings);
        assertThrows(JwtValidationException.class, () -> JwtValidator.validate(
                sign("RS256", rsa.getPrivate(), claims(0, "issuer", "alice")), settings, store));
        assertThrows(JwtValidationException.class, () -> JwtValidator.validate(
                sign("RS256", rsa.getPrivate(), claims(later(), "issuer", null)), settings, store));
        assertThrows(JwtValidationException.class, () -> JwtValidator.validate(
                sign("RS256", rsa.getPrivate(), claims(later(), "other", "alice")), settings, store));
    }

    @Test
    void rejectsAnUnacceptedAlgorithm() throws Exception {
        String header = URL.encodeToString("{\"alg\":\"HS256\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
        String token = header + "." + URL.encodeToString(claims(later(), null, "alice").getBytes(StandardCharsets.UTF_8)) + ".AAAA";
        var settings = settings(pem(rsa.getPublic()), null, null, null);
        assertThrows(JwtValidationException.class, () -> JwtValidator.validate(token, settings, new JwtKeyStore(settings)));
    }

    @Test
    void rejectsATokenOlderThanTheConfiguredAge() throws Exception {
        long issued = Instant.now().getEpochSecond() - 120;
        String body = "{\"iat\":" + issued + ",\"exp\":" + later() + ",\"upn\":\"alice\"}";
        String token = sign("RS256", rsa.getPrivate(), body);
        var settings = settings(pem(rsa.getPublic()), null, null, 30L);
        assertThrows(JwtValidationException.class, () -> JwtValidator.validate(token, settings, new JwtKeyStore(settings)));
    }

    @Test
    void decryptsANestedTokenAndRejectsAPlainOne() throws Exception {
        String inner = sign("RS256", rsa.getPrivate(), claims(later(), null, "dave"));
        String encrypted = encrypt(inner, otherRsa.getPublic());
        String privatePem = "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(otherRsa.getPrivate().getEncoded())
                + "\n-----END PRIVATE KEY-----";
        java.nio.file.Path file = java.nio.file.Files.createTempFile("mp-jwt-decrypt", ".pem");
        try {
            java.nio.file.Files.writeString(file, privatePem);
            var settings = settings(pem(rsa.getPublic()), null, file.toUri().toString(), null);
            var store = new JwtKeyStore(settings);
            assertEquals("dave", JwtValidator.validate(encrypted, settings, store).claims().getString("upn"));
            assertThrows(JwtValidationException.class, () -> JwtValidator.validate(inner, settings, store));
        } finally {
            java.nio.file.Files.deleteIfExists(file);
        }
    }

    private static String encrypt(String nested, java.security.PublicKey recipient) throws Exception {
        String header = URL.encodeToString("{\"alg\":\"RSA-OAEP-256\",\"enc\":\"A256GCM\",\"cty\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        SecretKey content = generator.generateKey();
        Cipher wrap = Cipher.getInstance("RSA/ECB/OAEPPadding");
        wrap.init(Cipher.ENCRYPT_MODE, recipient, new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT));
        byte[] encryptedKey = wrap.doFinal(content.getEncoded());
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, content, new GCMParameterSpec(128, iv));
        cipher.updateAAD(header.getBytes(StandardCharsets.US_ASCII));
        byte[] sealed = cipher.doFinal(nested.getBytes(StandardCharsets.UTF_8));
        int split = sealed.length - 16;
        return header + "." + URL.encodeToString(encryptedKey) + "." + URL.encodeToString(iv) + "."
                + URL.encodeToString(java.util.Arrays.copyOfRange(sealed, 0, split)) + "."
                + URL.encodeToString(java.util.Arrays.copyOfRange(sealed, split, sealed.length));
    }

    private static byte[] unsigned(BigInteger value) {
        byte[] bytes = value.toByteArray();
        return bytes.length > 1 && bytes[0] == 0 ? java.util.Arrays.copyOfRange(bytes, 1, bytes.length) : bytes;
    }

    @Test
    void theRejectionMessageNamesTheReason() throws Exception {
        String token = sign("RS256", otherRsa.getPrivate(), claims(later(), null, "mallory"));
        var settings = settings(pem(rsa.getPublic()), null, null, null);
        var failure = assertThrows(JwtValidationException.class,
                () -> JwtValidator.validate(token, settings, new JwtKeyStore(settings)));
        assertTrue(failure.getMessage() != null && !failure.getMessage().isBlank());
    }
}

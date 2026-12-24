// SPDX-License-Identifier: Apache-2.0
package com.guicedee.microprofile.jwt.auth;

import com.guicedee.microprofile.jwt.auth.JwtKeyMaterial.DecryptionKey;
import com.guicedee.microprofile.jwt.auth.JwtKeyMaterial.VerificationKey;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Loads the configured verification and decryption keys on first use. Loading can read a URL, which may be served by
 * the application itself, so callers must not load on an event loop thread.
 */
public final class JwtKeyStore {
    private static final Duration FETCH_TIMEOUT = Duration.ofSeconds(10);

    private final JwtSettings settings;
    private List<VerificationKey> verification;
    private List<DecryptionKey> decryption;

    /** @param settings the configuration whose keys are loaded on first use */
    public JwtKeyStore(JwtSettings settings) {
        this.settings = settings;
    }

    /** Whether the keys have been loaded, so that verification cannot block. */
    public synchronized boolean loaded() {
        return (!settings.verifies() || verification != null) && (!settings.decrypts() || decryption != null);
    }

    /** Returns the verification keys, loading them from the configured value and location. */
    public synchronized List<VerificationKey> verificationKeys() throws GeneralSecurityException {
        if (verification == null) {
            List<VerificationKey> keys = new ArrayList<>();
            if (settings.publicKey() != null) keys.addAll(JwtKeyMaterial.publicKeys(settings.publicKey()));
            if (settings.publicKeyLocation() != null) {
                keys.addAll(JwtKeyMaterial.publicKeys(read(settings.publicKeyLocation())));
            }
            verification = List.copyOf(keys);
        }
        return verification;
    }

    /** Returns the decryption keys, loading them from the configured location. */
    public synchronized List<DecryptionKey> decryptionKeys() throws GeneralSecurityException {
        if (decryption == null) {
            decryption = List.copyOf(JwtKeyMaterial.privateKeys(read(settings.decryptKeyLocation())));
        }
        return decryption;
    }

    static String read(String location) throws GeneralSecurityException {
        try {
            String lower = location.toLowerCase();
            if (lower.startsWith("http://") || lower.startsWith("https://")) return fetch(location);
            if (lower.startsWith("file:")) return Files.readString(Path.of(URI.create(location)));
            String resource = lower.startsWith("classpath:") ? location.substring("classpath:".length()) : location;
            String name = resource.startsWith("/") ? resource.substring(1) : resource;
            for (ClassLoader loader : loaders()) {
                try (InputStream stream = loader.getResourceAsStream(name)) {
                    if (stream != null) return new String(stream.readAllBytes(), StandardCharsets.UTF_8);
                }
            }
            Path file = Path.of(location);
            if (Files.isRegularFile(file)) return Files.readString(file);
            throw new GeneralSecurityException("The key location " + location + " does not exist");
        } catch (IOException | RuntimeException failure) {
            if (failure instanceof RuntimeException runtime && runtime.getCause() instanceof GeneralSecurityException cause) {
                throw cause;
            }
            throw new GeneralSecurityException("The key location " + location + " cannot be read", failure);
        }
    }

    private static String fetch(String location) throws IOException, GeneralSecurityException {
        try (HttpClient client = HttpClient.newBuilder().connectTimeout(FETCH_TIMEOUT).build()) {
            HttpResponse<String> response = client.send(
                    HttpRequest.newBuilder(URI.create(location)).timeout(FETCH_TIMEOUT).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) {
                throw new GeneralSecurityException("The key location " + location + " answered " + response.statusCode());
            }
            return response.body();
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted while reading " + location, interrupted);
        }
    }

    private static Set<ClassLoader> loaders() {
        Set<ClassLoader> loaders = new LinkedHashSet<>();
        add(loaders, Thread.currentThread().getContextClassLoader());
        add(loaders, JwtKeyStore.class.getClassLoader());
        add(loaders, ClassLoader.getSystemClassLoader());
        return loaders;
    }

    private static void add(Set<ClassLoader> loaders, ClassLoader loader) {
        if (loader != null) loaders.add(loader);
    }
}

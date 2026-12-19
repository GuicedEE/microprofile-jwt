// SPDX-License-Identifier: Apache-2.0
package com.guicedee.microprofile.jwt.test;

import com.guicedee.client.IGuiceContext;
import com.guicedee.client.services.IGuiceDiscovery;
import com.guicedee.microprofile.jwt.MicroProfileJwtContext;
import com.guicedee.microprofile.jwt.VertxJsonWebToken;
import com.guicedee.vertx.auth.jwt.JwtAuthOptions;
import com.guicedee.vertx.auth.jwt.JwtAuthenticationProvider;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.auth.JWTOptions;
import io.vertx.ext.auth.User;
import io.vertx.ext.auth.authentication.TokenCredentials;
import io.vertx.ext.auth.jwt.JWTAuth;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Owner-level evidence for the JWT lifecycle reset (GuicedEE/GuicedTelemetry#5).
 *
 * <p>Uses disposable keys generated in the test, supplied as inline JWKs. No key material is read from disk and no
 * key endpoint is contacted: the provider in this repository accepts inline JWKs, PEM and keystores only.</p>
 */
class JwtLifecycleResetTest {
    private static final String JWK = "VERTX_AUTH_JWT_JWK_0";
    private final Map<String, String> original = new HashMap<>();

    @BeforeEach
    void isolate() {
        set("GUICEDEE_DISCOVERY_MODE", "spi");
        set("GUICEDEE_JWT_LIFECYCLE_FIXTURE", "true");
    }

    @AfterEach
    void restore() {
        try {
            IGuiceContext.instance().destroy();
        } finally {
            original.forEach((key, value) -> {
                if (value == null) System.clearProperty(key);
                else System.setProperty(key, value);
            });
        }
    }

    private void set(String key, String value) {
        if (!original.containsKey(key)) original.put(key, System.getProperty(key));
        System.setProperty(key, value);
    }

    /** A new random 256-bit symmetric key as an inline JWK, always under the same key id. */
    private static String freshJwk() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return new JsonObject()
                .put("kty", "oct")
                .put("kid", "lifecycle")
                .put("alg", "HS256")
                .put("k", Base64.getUrlEncoder().withoutPadding().encodeToString(bytes))
                .encode();
    }

    private static JWTAuth start() throws Exception {
        var context = IGuiceContext.instance();
        IGuiceContext.registerModule(JwtLifecycleResetTest.class);
        context.inject();
        context.getLoadingFinished().toCompletionStage().toCompletableFuture().get(10, TimeUnit.SECONDS);
        var provider = JwtAuthenticationProvider.getJwtAuth();
        assertNotNull(provider);
        return provider;
    }

    private static String token(JWTAuth provider, String subject) {
        return provider.generateToken(new JsonObject().put("sub", subject), new JWTOptions().setExpiresInSeconds(60));
    }

    private static String subject(JWTAuth provider, String token) throws Exception {
        return new VertxJsonWebToken(provider.authenticate(new TokenCredentials(token))
                .toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS)).getSubject();
    }

    @Test
    void inlineJwkRotationIsNotServedFromAKeyCacheAndRestoredKeyValidatesAgain() throws Exception {
        String keyA = freshJwk();
        String keyB = freshJwk();

        set(JWK, keyA);
        var first = start();
        String tokenA = token(first, "A");
        assertEquals("A", subject(first, tokenA));
        IGuiceContext.instance().destroy();
        assertNull(JwtAuthenticationProvider.getJwtAuth());

        // Same key id, different material: a kid-keyed cache would still accept A's token.
        set(JWK, keyB);
        var second = start();
        assertNotSame(first, second);
        assertThrows(ExecutionException.class, () -> subject(second, tokenA));
        String tokenB = token(second, "B");
        assertEquals("B", subject(second, tokenB));
        IGuiceContext.instance().destroy();

        // Returning to the first key: A validates again, B does not.
        set(JWK, keyA);
        var third = start();
        assertEquals("A", subject(third, tokenA));
        assertThrows(ExecutionException.class, () -> subject(third, tokenB));
    }

    @Test
    void threadBoundFallbackTokenFromADestroyedGenerationIsNotVisibleToTheNext() throws Exception {
        set(JWK, freshJwk());
        start();
        User user = User.create(new JsonObject().put("sub", "generation-a"));
        MicroProfileJwtContext.setCurrent(new VertxJsonWebToken(user));
        assertEquals("generation-a", MicroProfileJwtContext.getCurrent().getSubject());
        IGuiceContext.instance().destroy();

        set(JWK, freshJwk());
        start();
        assertNull(MicroProfileJwtContext.getCurrent(), "A's identity must not leak into B on the same thread");
        MicroProfileJwtContext.setCurrent(new VertxJsonWebToken(User.create(new JsonObject().put("sub", "generation-b"))));
        assertEquals("generation-b", MicroProfileJwtContext.getCurrent().getSubject());
    }

    @JwtAuthOptions(jwks = {""})
    public static class JwkOptions {}

    public static class Fixture implements IGuiceDiscovery<Fixture> {
        @Override
        public List<Class<?>> classes() {
            return Boolean.getBoolean("GUICEDEE_JWT_LIFECYCLE_FIXTURE")
                    ? List.of(JwkOptions.class, JwtAuthenticationProvider.class) : List.of();
        }
    }
}

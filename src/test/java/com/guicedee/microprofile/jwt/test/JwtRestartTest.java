// SPDX-License-Identifier: Apache-2.0
package com.guicedee.microprofile.jwt.test;

import com.guicedee.client.IGuiceContext;
import com.guicedee.client.services.IGuiceDiscovery;
import com.guicedee.microprofile.jwt.VertxJsonWebToken;
import com.guicedee.vertx.auth.jwt.JwtAuthOptions;
import com.guicedee.vertx.auth.jwt.JwtAuthenticationProvider;
import com.guicedee.vertx.auth.jwt.JwtPubSecKey;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.auth.JWTOptions;
import io.vertx.ext.auth.authentication.TokenCredentials;
import io.vertx.ext.auth.jwt.JWTAuth;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

public class JwtRestartTest {
    private static final String KEY_BUFFER = "VERTX_AUTH_JWT_PUBSECKEY_0_BUFFER";

    @Test
    void previousGenerationTokenIsRejectedAfterKeyRotation() throws Exception {
        Map<String, String> original = new HashMap<>();
        var context = IGuiceContext.instance();
        try {
            original.put("GUICEDEE_DISCOVERY_MODE", System.setProperty("GUICEDEE_DISCOVERY_MODE", "spi"));
            original.put("GUICEDEE_JWT_RESET_FIXTURE", System.setProperty("GUICEDEE_JWT_RESET_FIXTURE", "true"));
            original.put(KEY_BUFFER, System.setProperty(KEY_BUFFER, randomFixtureKey()));
            var first = start(context);
            String tokenA = first.generateToken(new JsonObject().put("sub", "A"), new JWTOptions().setExpiresInSeconds(60));
            assertEquals("A", subject(first, tokenA));
            context.destroy();
            assertNull(JwtAuthenticationProvider.getJwtAuth());

            System.setProperty(KEY_BUFFER, randomFixtureKey());
            var second = start(context);
            assertNotSame(first, second);
            assertThrows(ExecutionException.class, () -> subject(second, tokenA));
            String tokenB = second.generateToken(new JsonObject().put("sub", "B"), new JWTOptions().setExpiresInSeconds(60));
            assertEquals("B", subject(second, tokenB));
        } finally {
            context.destroy();
            original.forEach((key, value) -> {
                if (value == null) System.clearProperty(key);
                else System.setProperty(key, value);
            });
        }
    }

    private static String randomFixtureKey() {
        byte[] bytes = new byte[48];
        new SecureRandom().nextBytes(bytes);
        return Base64.getEncoder().encodeToString(bytes);
    }

    private static JWTAuth start(IGuiceContext context) throws Exception {
        IGuiceContext.registerModule(JwtRestartTest.class);
        context.inject();
        context.getLoadingFinished().toCompletionStage().toCompletableFuture().get(10, TimeUnit.SECONDS);
        var provider = JwtAuthenticationProvider.getJwtAuth();
        assertNotNull(provider);
        return provider;
    }

    private static String subject(JWTAuth provider, String token) throws Exception {
        return new VertxJsonWebToken(provider.authenticate(new TokenCredentials(token))
                .toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS)).getSubject();
    }

    @JwtAuthOptions(pubSecKeys = @JwtPubSecKey(algorithm = "HS256"))
    public static class Options {}

    public static class Fixture implements IGuiceDiscovery<Fixture> {
        @Override
        public List<Class<?>> classes() {
            return Boolean.getBoolean("GUICEDEE_JWT_RESET_FIXTURE")
                    ? List.of(Options.class, JwtAuthenticationProvider.class) : List.of();
        }
    }
}

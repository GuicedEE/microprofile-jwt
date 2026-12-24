// SPDX-License-Identifier: Apache-2.0
package com.guicedee.microprofile.jwt.implementations;

import com.google.inject.AbstractModule;
import com.google.inject.Key;
import com.google.inject.name.Names;
import com.guicedee.client.services.lifecycle.IGuiceModule;
import com.guicedee.client.utils.Discovery;
import com.guicedee.microprofile.jwt.ClaimConversions;
import com.guicedee.microprofile.jwt.CurrentJsonWebToken;
import com.guicedee.microprofile.jwt.MicroProfileJwtContext;
import lombok.extern.log4j.Log4j2;
import org.eclipse.microprofile.jwt.Claim;
import org.eclipse.microprofile.jwt.Claims;
import org.eclipse.microprofile.jwt.JsonWebToken;

import java.lang.reflect.Field;
import java.lang.reflect.ParameterizedType;
import java.lang.reflect.Type;
import java.security.Principal;
import java.util.HashSet;
import java.util.Set;

/**
 * Guice module that binds MicroProfile JWT types into the Guiced injector.
 * <p>
 * Binds {@link JsonWebToken} and {@link Principal} to the token of the request being served, which is an empty token
 * when the request carries none. It then scans for {@link Claim}-annotated fields at startup and binds each declared
 * injection type under {@code @Named("claimName")}, mirroring the MicroProfile Config pattern where
 * {@code @ConfigProperty} fields are bound automatically. Supported declarations are the Java types
 * ({@code String}, {@code Long}, {@code Integer}, {@code Boolean}, {@code Double}, {@code Set<String>}), the Jakarta JSON
 * value types, {@code Optional<T>} and {@code ClaimValue<T>} of those, and a {@code Provider} or {@code Instance} of any
 * of them.
 */
@Log4j2
public class MicroProfileJwtModule extends AbstractModule implements IGuiceModule<MicroProfileJwtModule> {
    @Override
    protected void configure() {
        bind(JsonWebToken.class).toInstance(CurrentJsonWebToken.INSTANCE);
        bind(Principal.class).toInstance(CurrentJsonWebToken.INSTANCE);

        Set<Key<?>> bound = new HashSet<>();
        for (Class<?> type : Discovery.classesWithFieldAnnotation(Claim.class)) {
            for (Class<?> level = type; level != null && level != Object.class; level = level.getSuperclass()) {
                for (Field field : level.getDeclaredFields()) {
                    Claim claim = field.getAnnotation(Claim.class);
                    if (claim != null) {
                        bindClaim(resolveClaimName(claim), unwrap(field.getGenericType()), bound);
                    }
                }
            }
        }
        log.info("MicroProfile JWT bindings registered");
    }

    @SuppressWarnings("unchecked")
    private void bindClaim(String claimName, Type type, Set<Key<?>> bound) {
        Key<Object> key = (Key<Object>) Key.get(type, Names.named(claimName));
        if (!bound.add(key)) {
            return;
        }
        com.google.inject.Provider<Object> provider =
                () -> ClaimConversions.claim(MicroProfileJwtContext.getCurrent(), claimName, type);
        bind(key).toProvider(provider);
    }

    /** Strips the {@code Provider} or {@code Instance} wrapper, which resolves through the binding of its argument. */
    private static Type unwrap(Type declared) {
        if (declared instanceof ParameterizedType parameterized
                && parameterized.getActualTypeArguments().length == 1) {
            String raw = ((Class<?>) parameterized.getRawType()).getName();
            if (raw.equals("jakarta.inject.Provider") || raw.equals("com.google.inject.Provider")
                    || raw.equals("jakarta.enterprise.inject.Instance")
                    || raw.equals("javax.inject.Provider")) {
                return parameterized.getActualTypeArguments()[0];
            }
        }
        return declared;
    }

    private String resolveClaimName(Claim annotation) {
        if (!annotation.value().isEmpty()) {
            return annotation.value();
        }
        if (annotation.standard() != Claims.UNKNOWN) {
            return annotation.standard().name();
        }
        return annotation.value();
    }

    @Override
    public Integer sortOrder() {
        return 95; // after auth providers (90), before general startup
    }
}

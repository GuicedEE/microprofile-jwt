// SPDX-License-Identifier: Apache-2.0
package com.guicedee.microprofile.jwt;

import com.guicedee.client.IGuiceContext;
import com.guicedee.client.scopes.CallScopeProperties;
import com.guicedee.client.scopes.CallScoper;
import org.eclipse.microprofile.jwt.JsonWebToken;

import java.util.concurrent.atomic.AtomicLong;

/**
 * Request-scoped holder for the current {@link JsonWebToken}.
 * <p>
 * When running inside a Vert.x/GuicedEE {@link CallScoper} (the normal case for HTTP handlers),
 * the token is stored in the {@link CallScopeProperties} map — which is properly scoped
 * per-request even across Mutiny/reactive thread switches within the same call scope.
 * <p>
 * Falls back to a {@code ThreadLocal} when no call scope is active (e.g. unit tests
 * or non-HTTP code paths).
 */
public final class MicroProfileJwtContext {
    private static final String CALL_SCOPE_KEY = "com.guicedee.microprofile.jwt.current";
    private static final ThreadLocal<Held> FALLBACK = new ThreadLocal<>();
    private static final AtomicLong GENERATION = new AtomicLong();

    /** A fallback token tagged with the lifecycle generation that stored it. */
    private record Held(long generation, JsonWebToken token) {}

    private MicroProfileJwtContext() {}

    /**
     * Sets the current JWT for the active request.
     *
     * @param token the authenticated JsonWebToken, or null to clear
     */
    public static void setCurrent(JsonWebToken token) {
        if (token == null) {
            clear();
            return;
        }

        CallScopeProperties props = getCallScopeProperties();
        if (props != null) {
            props.getProperties().put(CALL_SCOPE_KEY, token);
        } else {
            FALLBACK.set(new Held(GENERATION.get(), token));
        }
    }

    /**
     * Returns the current request's JWT, or null if none is set.
     */
    public static JsonWebToken getCurrent() {
        CallScopeProperties props = getCallScopeProperties();
        if (props != null) {
            Object value = props.getProperties().get(CALL_SCOPE_KEY);
            if (value instanceof JsonWebToken jwt) {
                return jwt;
            }
        }
        if (props != null) {
            JsonWebToken authenticated = RoutedToken.of(props);
            if (authenticated != null) {
                return authenticated;
            }
        }
        Held held = FALLBACK.get();
        if (held == null) {
            return null;
        }
        if (held.generation() != GENERATION.get()) {
            // Stored by a destroyed lifecycle generation; never expose it to the next one.
            FALLBACK.remove();
            return null;
        }
        return held.token();
    }

    /**
     * Invalidates every thread-bound fallback token stored so far. Called when the lifecycle is destroyed, because
     * the owning threads cannot be reached to clear their own {@code ThreadLocal}.
     */
    public static void invalidateFallbackTokens() {
        GENERATION.incrementAndGet();
    }

    /**
     * Clears the current JWT. Call at end of request scope.
     */
    public static void clear() {
        CallScopeProperties props = getCallScopeProperties();
        if (props != null) {
            props.getProperties().remove(CALL_SCOPE_KEY);
        }
        FALLBACK.remove();
    }

    /**
     * Finds the token the authentication route attached to the request. It lives in its own class so that the Vert.x
     * Web types are only loaded when the web module is present.
     */
    private static final class RoutedToken {
        private static JsonWebToken of(CallScopeProperties props) {
            try {
                Object context = props.getProperties().get("RoutingContext");
                if (context instanceof io.vertx.ext.web.RoutingContext routing) {
                    Object token = routing.get(com.guicedee.microprofile.jwt.auth.JwtRouterConfigurator.TOKEN_KEY);
                    if (token instanceof JsonWebToken jwt) {
                        return jwt;
                    }
                }
            } catch (LinkageError _) {
                // Vert.x Web is not on the module path, so no route could have attached a token
            }
            return null;
        }
    }

    /**
     * Attempts to retrieve the current CallScopeProperties if a call scope is active.
     *
     * @return the properties, or null if no call scope is active
     */
    private static CallScopeProperties getCallScopeProperties() {
        try {
            CallScoper scoper = IGuiceContext.get(CallScoper.class);
            if (scoper != null && scoper.isStartedScope()) {
                return IGuiceContext.get(CallScopeProperties.class);
            }
        } catch (Exception _) {
            // No injector or no scope active — fall back to ThreadLocal
        }
        return null;
    }
}

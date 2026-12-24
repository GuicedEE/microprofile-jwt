// SPDX-License-Identifier: Apache-2.0
package com.guicedee.microprofile.jwt;

import org.eclipse.microprofile.jwt.JsonWebToken;

import java.util.Set;

/**
 * A {@link JsonWebToken} that always answers from the token of the request being served. It is stateless, so a single
 * instance can be injected into beans of any lifetime. When the request carries no token every accessor reports no
 * value.
 */
public final class CurrentJsonWebToken implements JsonWebToken {
    /** The shared instance. */
    public static final CurrentJsonWebToken INSTANCE = new CurrentJsonWebToken();

    private CurrentJsonWebToken() {}

    private static JsonWebToken delegate() {
        JsonWebToken current = MicroProfileJwtContext.getCurrent();
        return current != null ? current : EmptyJsonWebToken.INSTANCE;
    }

    @Override
    public String getName() {
        return delegate().getName();
    }

    @Override
    public Set<String> getClaimNames() {
        return delegate().getClaimNames();
    }

    @Override
    public <T> T getClaim(String claimName) {
        return delegate().getClaim(claimName);
    }

    @Override
    public String getRawToken() {
        return delegate().getRawToken();
    }

    @Override
    public String getIssuer() {
        return delegate().getIssuer();
    }

    @Override
    public Set<String> getAudience() {
        return delegate().getAudience();
    }

    @Override
    public String getSubject() {
        return delegate().getSubject();
    }

    @Override
    public String getTokenID() {
        return delegate().getTokenID();
    }

    @Override
    public long getExpirationTime() {
        return delegate().getExpirationTime();
    }

    @Override
    public long getIssuedAtTime() {
        return delegate().getIssuedAtTime();
    }

    @Override
    public Set<String> getGroups() {
        return delegate().getGroups();
    }

    @Override
    public String toString() {
        return "CurrentJsonWebToken[" + delegate().getName() + "]";
    }
}

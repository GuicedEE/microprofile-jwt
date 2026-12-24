// SPDX-License-Identifier: Apache-2.0
package com.guicedee.microprofile.jwt;

import org.eclipse.microprofile.jwt.JsonWebToken;

import java.util.Set;

/**
 * The token seen by a request that carries no JWT. It is never null, so a bean can always be injected with a
 * {@link JsonWebToken}, and every accessor reports the absence of a value.
 */
final class EmptyJsonWebToken implements JsonWebToken {
    static final EmptyJsonWebToken INSTANCE = new EmptyJsonWebToken();

    private EmptyJsonWebToken() {}

    @Override
    public String getName() {
        return null;
    }

    @Override
    public Set<String> getClaimNames() {
        return null;
    }

    @Override
    public <T> T getClaim(String claimName) {
        return null;
    }

    @Override
    public String getRawToken() {
        return null;
    }

    @Override
    public String getIssuer() {
        return null;
    }

    @Override
    public Set<String> getAudience() {
        return null;
    }

    @Override
    public String getSubject() {
        return null;
    }

    @Override
    public String getTokenID() {
        return null;
    }

    @Override
    public long getExpirationTime() {
        return 0L;
    }

    @Override
    public long getIssuedAtTime() {
        return 0L;
    }

    @Override
    public Set<String> getGroups() {
        return null;
    }
}

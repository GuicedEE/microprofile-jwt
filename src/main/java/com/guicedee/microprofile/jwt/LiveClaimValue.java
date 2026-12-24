// SPDX-License-Identifier: Apache-2.0
package com.guicedee.microprofile.jwt;

import org.eclipse.microprofile.jwt.ClaimValue;

import java.lang.reflect.Type;

/**
 * A {@link ClaimValue} that reads the claim from the token of the request being served each time it is asked.
 *
 * @param <T> the claim type
 */
public final class LiveClaimValue<T> implements ClaimValue<T> {
    private final String name;
    private final Type type;

    /**
     * @param name the claim name
     * @param type the claim value type, the type argument of the injected {@code ClaimValue}
     */
    public LiveClaimValue(String name, Type type) {
        this.name = name;
        this.type = type;
    }

    @Override
    public String getName() {
        return name;
    }

    @Override
    @SuppressWarnings("unchecked")
    public T getValue() {
        return (T) ClaimConversions.claim(MicroProfileJwtContext.getCurrent(), name, type);
    }

    @Override
    public String toString() {
        return "ClaimValue[" + name + "]";
    }
}

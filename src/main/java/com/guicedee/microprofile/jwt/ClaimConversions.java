// SPDX-License-Identifier: Apache-2.0
package com.guicedee.microprofile.jwt;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import jakarta.json.Json;
import jakarta.json.JsonValue;
import org.eclipse.microprofile.jwt.ClaimValue;
import org.eclipse.microprofile.jwt.JsonWebToken;

import java.io.StringReader;
import java.lang.reflect.ParameterizedType;
import java.lang.reflect.Type;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.LinkedHashSet;
import java.util.Optional;
import java.util.Set;

/**
 * Converts the claims of a token into the types a bean declares for an injected claim: the Java types, the
 * {@link Optional} and {@link ClaimValue} wrappers and the Jakarta JSON value types.
 */
public final class ClaimConversions {
    private ClaimConversions() {}

    /**
     * Reads a claim of the token and converts it to the requested type.
     *
     * @param token the token, which may be null when the request carries none
     * @param name  the claim name
     * @param type  the declared type of the injection point, without any provider wrapper
     * @return the converted claim, which is null for an absent claim unless the type is a primitive or an
     * {@link Optional}
     */
    public static Object claim(JsonWebToken token, String name, Type type) {
        Object raw = null;
        if (token instanceof VertxJsonWebToken vertx) {
            raw = vertx.getRawClaim(name);
        } else if (token != null) {
            raw = token.getClaim(name);
        }
        return convert(raw, name, type);
    }

    /**
     * Converts a raw claim value to a type.
     *
     * @param raw  the value as parsed from the token, or null
     * @param name the claim name, used by {@link ClaimValue} wrappers
     * @param type the target type
     * @return the converted value
     */
    public static Object convert(Object raw, String name, Type type) {
        Class<?> rawType = rawType(type);
        if (rawType == Optional.class) {
            return Optional.ofNullable(convert(raw, name, argument(type)));
        }
        if (rawType == ClaimValue.class) {
            return new LiveClaimValue<>(name, argument(type));
        }
        if (raw == null) {
            return absent(rawType);
        }
        if (rawType == String.class) {
            return raw.toString();
        }
        if (rawType == Long.class || rawType == long.class) {
            return number(raw).longValue();
        }
        if (rawType == Integer.class || rawType == int.class) {
            return number(raw).intValue();
        }
        if (rawType == Double.class || rawType == double.class) {
            return number(raw).doubleValue();
        }
        if (rawType == Boolean.class || rawType == boolean.class) {
            return raw instanceof Boolean b ? b : Boolean.parseBoolean(raw.toString());
        }
        if (Set.class.isAssignableFrom(rawType)) {
            return strings(raw);
        }
        if (JsonValue.class.isAssignableFrom(rawType)) {
            JsonValue value = json(raw);
            if (rawType == jakarta.json.JsonArray.class && value.getValueType() != JsonValue.ValueType.ARRAY) {
                // A claim that holds a single value is seen as an array of that value, as aud usually is
                return Json.createArrayBuilder().add(value).build();
            }
            return value;
        }
        return raw;
    }

    /**
     * The value injected for a claim the token does not carry. Guice cannot inject null into a field that is not
     * marked nullable, so the JSON container types are empty rather than null.
     */
    private static Object absent(Class<?> type) {
        if (type == jakarta.json.JsonArray.class) return Json.createArrayBuilder().build();
        if (type == jakarta.json.JsonObject.class) return Json.createObjectBuilder().build();
        return primitiveDefault(type);
    }

    private static Object primitiveDefault(Class<?> type) {
        if (type == long.class) return 0L;
        if (type == int.class) return 0;
        if (type == double.class) return 0d;
        if (type == boolean.class) return false;
        return null;
    }

    private static Number number(Object raw) {
        if (raw instanceof Number n) return n;
        try {
            return new BigDecimal(raw.toString());
        } catch (NumberFormatException e) {
            return 0L;
        }
    }

    private static Set<String> strings(Object raw) {
        Set<String> result = new LinkedHashSet<>();
        if (raw instanceof JsonArray array) {
            array.forEach(item -> {
                if (item != null) result.add(item.toString());
            });
        } else if (raw instanceof Iterable<?> items) {
            items.forEach(item -> {
                if (item != null) result.add(item.toString());
            });
        } else {
            result.add(raw.toString());
        }
        return result;
    }

    /** Converts a Vert.x JSON value into the equivalent Jakarta JSON value. */
    static JsonValue json(Object raw) {
        if (raw instanceof JsonValue value) return value;
        if (raw instanceof String s) return Json.createValue(s);
        if (raw instanceof Boolean b) return b ? JsonValue.TRUE : JsonValue.FALSE;
        if (raw instanceof Integer || raw instanceof Long || raw instanceof Short || raw instanceof Byte) {
            return Json.createValue(((Number) raw).longValue());
        }
        if (raw instanceof BigInteger big) return Json.createValue(big);
        if (raw instanceof BigDecimal decimal) return Json.createValue(decimal);
        if (raw instanceof Number n) return Json.createValue(n.doubleValue());
        String text = raw instanceof JsonArray array ? array.encode()
                : raw instanceof JsonObject object ? object.encode() : null;
        if (text == null) return Json.createValue(raw.toString());
        try (var reader = Json.createReader(new StringReader(text))) {
            return reader.readValue();
        }
    }

    private static Class<?> rawType(Type type) {
        if (type instanceof Class<?> c) return c;
        if (type instanceof ParameterizedType p) return (Class<?>) p.getRawType();
        return Object.class;
    }

    private static Type argument(Type type) {
        if (type instanceof ParameterizedType p && p.getActualTypeArguments().length == 1) {
            return p.getActualTypeArguments()[0];
        }
        return Object.class;
    }
}

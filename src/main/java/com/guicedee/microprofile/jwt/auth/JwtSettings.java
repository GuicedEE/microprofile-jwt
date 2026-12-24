// SPDX-License-Identifier: Apache-2.0
package com.guicedee.microprofile.jwt.auth;

import com.guicedee.client.IGuiceContext;

import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;

/**
 * The MicroProfile JWT 2.1 {@code mp.jwt.*} configuration, read once per lifecycle generation.
 *
 * @param publicKey          {@code mp.jwt.verify.publickey}
 * @param publicKeyLocation  {@code mp.jwt.verify.publickey.location}
 * @param algorithms         {@code mp.jwt.verify.publickey.algorithm}, {@code RS256} and {@code ES256} when unset
 * @param issuer             {@code mp.jwt.verify.issuer}
 * @param audiences          {@code mp.jwt.verify.audiences}
 * @param tokenHeader        {@code mp.jwt.token.header}, {@code Authorization} when unset
 * @param tokenCookie        {@code mp.jwt.token.cookie}, {@code Bearer} when unset
 * @param clockSkew          {@code mp.jwt.verify.clock.skew} in seconds, {@code 60} when unset
 * @param tokenAge           {@code mp.jwt.verify.token.age} in seconds, {@code null} when unset
 * @param decryptKeyLocation {@code mp.jwt.decrypt.key.location}
 * @param decryptAlgorithm   {@code mp.jwt.decrypt.key.algorithm}, {@code null} when unset
 */
public record JwtSettings(String publicKey, String publicKeyLocation, List<String> algorithms, String issuer,
                          Set<String> audiences, String tokenHeader, String tokenCookie, long clockSkew,
                          Long tokenAge, String decryptKeyLocation, String decryptAlgorithm) {
    public static final String PUBLIC_KEY = "mp.jwt.verify.publickey";
    public static final String PUBLIC_KEY_LOCATION = "mp.jwt.verify.publickey.location";
    public static final String PUBLIC_KEY_ALGORITHM = "mp.jwt.verify.publickey.algorithm";
    public static final String ISSUER = "mp.jwt.verify.issuer";
    public static final String AUDIENCES = "mp.jwt.verify.audiences";
    public static final String TOKEN_HEADER = "mp.jwt.token.header";
    public static final String TOKEN_COOKIE = "mp.jwt.token.cookie";
    public static final String CLOCK_SKEW = "mp.jwt.verify.clock.skew";
    public static final String TOKEN_AGE = "mp.jwt.verify.token.age";
    public static final String DECRYPT_KEY_LOCATION = "mp.jwt.decrypt.key.location";
    public static final String DECRYPT_KEY_ALGORITHM = "mp.jwt.decrypt.key.algorithm";

    private static final List<String> DEFAULT_ALGORITHMS = List.of("RS256", "ES256");
    private static JwtSettings current;
    private static JwtKeyStore keys;

    /** Returns the settings of the running lifecycle generation, reading them on first use. */
    public static synchronized JwtSettings current() {
        if (current == null) current = read(lookup());
        return current;
    }

    /** Returns the key store of the running lifecycle generation. */
    public static synchronized JwtKeyStore keyStore() {
        if (keys == null) keys = new JwtKeyStore(current());
        return keys;
    }

    /** Forgets the settings and every loaded key. Called when the lifecycle is destroyed. */
    public static synchronized void reset() {
        current = null;
        keys = null;
    }

    /** Whether the configuration verifies tokens, which is the case when a key is configured. */
    public boolean verifies() {
        return publicKey != null || publicKeyLocation != null;
    }

    /** Whether tokens must be encrypted, which is the case when a decryption key is configured. */
    public boolean decrypts() {
        return decryptKeyLocation != null;
    }

    static JwtSettings read(Function<String, Optional<String>> source) {
        String algorithm = source.apply(PUBLIC_KEY_ALGORITHM).map(String::strip).orElse("");
        List<String> algorithms = algorithm.isEmpty() ? DEFAULT_ALGORITHMS
                : Arrays.stream(algorithm.split(",")).map(String::strip).filter(value -> !value.isEmpty()).toList();
        Set<String> audiences = new LinkedHashSet<>();
        source.apply(AUDIENCES).ifPresent(value -> Arrays.stream(value.split(","))
                .map(String::strip).filter(entry -> !entry.isEmpty()).forEach(audiences::add));
        return new JwtSettings(
                source.apply(PUBLIC_KEY).filter(JwtSettings::present).orElse(null),
                source.apply(PUBLIC_KEY_LOCATION).filter(JwtSettings::present).orElse(null),
                algorithms,
                source.apply(ISSUER).filter(JwtSettings::present).orElse(null),
                Set.copyOf(audiences),
                source.apply(TOKEN_HEADER).filter(JwtSettings::present).map(String::strip).orElse("Authorization"),
                source.apply(TOKEN_COOKIE).filter(JwtSettings::present).map(String::strip).orElse("Bearer"),
                source.apply(CLOCK_SKEW).filter(JwtSettings::present).map(value -> Long.parseLong(value.strip())).orElse(60L),
                source.apply(TOKEN_AGE).filter(JwtSettings::present).map(value -> Long.parseLong(value.strip())).orElse(null),
                source.apply(DECRYPT_KEY_LOCATION).filter(JwtSettings::present).orElse(null),
                source.apply(DECRYPT_KEY_ALGORITHM).filter(JwtSettings::present).map(String::strip).orElse(null));
    }

    private static boolean present(String value) {
        return value != null && !value.isBlank();
    }

    private static Function<String, Optional<String>> lookup() {
        try {
            var config = IGuiceContext.get(org.eclipse.microprofile.config.Config.class);
            if (config != null) return name -> config.getOptionalValue(name, String.class);
        } catch (RuntimeException | LinkageError unavailable) {
            // Fall through to the process-wide sources when no MicroProfile Config is bound.
        }
        return name -> Optional.ofNullable(System.getProperty(name))
                .or(() -> Optional.ofNullable(System.getenv(name.replace('.', '_').toUpperCase())));
    }
}

// SPDX-License-Identifier: Apache-2.0
package com.guicedee.microprofile.jwt.test;

import static org.junit.jupiter.api.Assertions.*;

import com.guicedee.client.IGuiceContext;
import com.guicedee.client.services.IGuiceDiscovery;
import com.guicedee.microprofile.jwt.VertxJsonWebToken;
import com.guicedee.vertx.auth.oauth2.OAuth2AuthenticationProvider;
import com.guicedee.vertx.auth.oauth2.OAuth2Flow;
import com.guicedee.vertx.auth.oauth2.OAuth2Options;
import com.guicedee.vertx.auth.oauth2.WellKnownProvider;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.auth.authentication.TokenCredentials;
import io.vertx.ext.auth.oauth2.OAuth2Auth;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;

/**
 * Remote JWKS key rotation across a destroy and re-initialise, against a real Keycloak realm.
 *
 * <p>Generation A discovers the realm's key set over HTTP and accepts a token signed by the realm's first key.
 * While nothing is running the realm rotates its signing key (a new key is added, the old one removed). Generation
 * B must fetch the key set again: it accepts tokens signed by the new key and rejects the token signed by the old
 * one, and A's destroyed provider cannot accept B's tokens. A third key added while B is running is picked up
 * through the provider's missing-key refresh.
 */
class KeycloakJwksRotationResetTest {
    private static final String KEYCLOAK_IMAGE = "quay.io/keycloak/keycloak:26.2.4";
    private static final String REALM = "rotation-realm";
    private static final String CLIENT_ID = "rotation-client";
    private static final String USER = "rotationuser";
    private static final String PASSWORD = "rotationpass123";
    private static final String ADMIN = "admin";

    @SuppressWarnings("resource")
    private static final GenericContainer<?> KEYCLOAK = new GenericContainer<>(KEYCLOAK_IMAGE)
            .withExposedPorts(8080)
            .withEnv("KC_BOOTSTRAP_ADMIN_USERNAME", ADMIN)
            .withEnv("KC_BOOTSTRAP_ADMIN_PASSWORD", ADMIN)
            .withCommand("start-dev")
            .waitingFor(Wait.forHttp("/realms/master").forPort(8080).withStartupTimeout(Duration.ofMinutes(3)));

    private static final HttpClient HTTP = HttpClient.newHttpClient();
    private static final Map<String, String> ORIGINAL = new HashMap<>();
    private static String base;
    private static String realmId;

    @BeforeAll
    static void startKeycloak() throws Exception {
        KEYCLOAK.start();
        base = "http://" + KEYCLOAK.getHost() + ":" + KEYCLOAK.getMappedPort(8080);
        String admin = adminToken();
        send("POST", "/admin/realms", admin, new JsonObject()
                .put("realm", REALM)
                .put("enabled", true)
                .put("sslRequired", "none"));
        send("POST", "/admin/realms/" + REALM + "/clients", admin, new JsonObject()
                .put("clientId", CLIENT_ID)
                .put("enabled", true)
                .put("publicClient", true)
                .put("directAccessGrantsEnabled", true)
                .put("standardFlowEnabled", false));
        send("POST", "/admin/realms/" + REALM + "/users", admin, new JsonObject()
                .put("username", USER)
                .put("enabled", true)
                .put("emailVerified", true)
                .put("email", USER + "@test.com")
                .put("firstName", "Rotation")
                .put("lastName", "User")
                .put("credentials", new JsonArray().add(new JsonObject()
                        .put("type", "password")
                        .put("value", PASSWORD)
                        .put("temporary", false))));
        realmId = new JsonObject(send("GET", "/admin/realms/" + REALM, admin, null)).getString("id");
    }

    @AfterAll
    static void stopKeycloak() {
        try {
            IGuiceContext.instance().destroy();
        } finally {
            KEYCLOAK.stop();
            ORIGINAL.forEach((key, value) -> {
                if (value == null) System.clearProperty(key);
                else System.setProperty(key, value);
            });
        }
    }

    @Test
    void remoteJwksIsFetchedAgainByEachGenerationAndRefreshedOnAMissingKey() throws Exception {
        set("GUICEDEE_DISCOVERY_MODE", "spi");
        set("GUICEDEE_JWT_JWKS_ROTATION_FIXTURE", "true");
        set("VERTX_AUTH_OAUTH2_SITE", base + "/realms/" + REALM);
        set("VERTX_AUTH_OAUTH2_CLIENT_ID", CLIENT_ID);
        // Keycloak access tokens carry the audience "account" by default, not the client id.
        set("VERTX_AUTH_OAUTH2_JWT_AUDIENCE", "account");

        // Generation A: the realm's original key.
        String tokenA = userToken();
        String kidA = kid(tokenA);
        var first = start();
        assertEquals(USER, subject(first, tokenA));
        IGuiceContext.instance().destroy();
        assertNull(OAuth2AuthenticationProvider.getOauth2Auth(), "A's provider and its key set are released at destroy");

        // The realm rotates while nothing is running: add a key, remove the original.
        String admin = adminToken();
        addSigningKey(admin, "rotated-b", 1000);
        removeSigningKey(admin, "rsa-generated");
        String tokenB = userToken();
        String kidB = kid(tokenB);
        assertNotEquals(kidA, kidB, "The realm now signs with a different key");

        // Generation B: a fresh fetch accepts the new key and no longer trusts the old one.
        var second = start();
        assertNotSame(first, second);
        assertEquals(USER, subject(second, tokenB));
        assertThrows(ExecutionException.class, () -> subject(second, tokenA), "A's key left the realm and B must not remember it");
        assertThrows(Exception.class, () -> subject(first, tokenB), "A's destroyed provider cannot accept B's tokens");

        // A key added while B runs reaches B through the missing-key refresh, with no restart.
        addSigningKey(admin, "rotated-c", 2000);
        String tokenC = userToken();
        assertNotEquals(kidB, kid(tokenC));
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
        String accepted = null;
        while (accepted == null) {
            try {
                accepted = subject(second, tokenC);
            } catch (ExecutionException stillRefreshing) {
                if (System.nanoTime() > deadline) throw stillRefreshing;
                Thread.sleep(250);
            }
        }
        assertEquals(USER, accepted);
        assertEquals(USER, subject(second, tokenB), "The still published key keeps validating");
        IGuiceContext.instance().destroy();
        assertNull(OAuth2AuthenticationProvider.getOauth2Auth());
    }

    private static void set(String key, String value) {
        if (!ORIGINAL.containsKey(key)) ORIGINAL.put(key, System.getProperty(key));
        System.setProperty(key, value);
    }

    private static OAuth2Auth start() throws Exception {
        var context = IGuiceContext.instance();
        IGuiceContext.registerModule(KeycloakJwksRotationResetTest.class);
        context.inject();
        context.getLoadingFinished().toCompletionStage().toCompletableFuture().get(60, TimeUnit.SECONDS);
        var provider = OAuth2AuthenticationProvider.getOauth2Auth();
        assertNotNull(provider, "The OAuth2 provider was created from the realm's discovery document");
        return provider;
    }

    private static String subject(OAuth2Auth provider, String token) throws Exception {
        return new VertxJsonWebToken(provider.authenticate(new TokenCredentials(token))
                        .toCompletionStage()
                        .toCompletableFuture()
                        .get(10, TimeUnit.SECONDS))
                .getName();
    }

    /** The key id from a token's JOSE header. */
    private static String kid(String token) {
        String header = new String(java.util.Base64.getUrlDecoder().decode(token.split("\\.")[0]));
        return new JsonObject(header).getString("kid");
    }

    private static String userToken() throws Exception {
        var request = HttpRequest.newBuilder(URI.create(base + "/realms/" + REALM + "/protocol/openid-connect/token"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(
                        "grant_type=password&client_id=" + CLIENT_ID + "&username=" + USER + "&password=" + PASSWORD))
                .build();
        var response = HTTP.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(), response.body());
        return new JsonObject(response.body()).getString("access_token");
    }

    private static String adminToken() throws Exception {
        var request = HttpRequest.newBuilder(URI.create(base + "/realms/master/protocol/openid-connect/token"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(
                        "grant_type=password&client_id=admin-cli&username=" + ADMIN + "&password=" + ADMIN))
                .build();
        var response = HTTP.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(), response.body());
        return new JsonObject(response.body()).getString("access_token");
    }

    /** Adds a generated RSA signing key; the highest priority key signs new tokens. */
    private static void addSigningKey(String admin, String name, int priority) throws Exception {
        send("POST", "/admin/realms/" + REALM + "/components", admin, new JsonObject()
                .put("name", name)
                .put("providerId", "rsa-generated")
                .put("providerType", "org.keycloak.keys.KeyProvider")
                .put("parentId", realmId)
                .put("config", new JsonObject()
                        .put("priority", new JsonArray().add(Integer.toString(priority)))
                        .put("enabled", new JsonArray().add("true"))
                        .put("active", new JsonArray().add("true"))
                        .put("keySize", new JsonArray().add("2048"))));
    }

    private static void removeSigningKey(String admin, String name) throws Exception {
        var components = new JsonArray(send(
                "GET", "/admin/realms/" + REALM + "/components?type=org.keycloak.keys.KeyProvider&name=" + name, admin, null));
        assertEquals(1, components.size(), "Exactly one key provider named " + name);
        send("DELETE", "/admin/realms/" + REALM + "/components/" + components.getJsonObject(0).getString("id"), admin, null);
    }

    private static String send(String method, String path, String bearer, JsonObject body) throws Exception {
        var builder = HttpRequest.newBuilder(URI.create(base + path))
                .header("Authorization", "Bearer " + bearer)
                .header("Content-Type", "application/json");
        builder.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body.encode()));
        var response = HTTP.send(builder.build(), HttpResponse.BodyHandlers.ofString());
        assertTrue(response.statusCode() / 100 == 2, method + " " + path + " -> " + response.statusCode() + " " + response.body());
        return response.body();
    }

    @OAuth2Options(
            wellKnownProvider = WellKnownProvider.OPENID_CONNECT,
            flow = OAuth2Flow.PASSWORD,
            clientId = CLIENT_ID)
    public static class Options {}

    public static class Fixture implements IGuiceDiscovery<Fixture> {
        @Override
        public List<Class<?>> classes() {
            return Boolean.getBoolean("GUICEDEE_JWT_JWKS_ROTATION_FIXTURE")
                    ? List.of(Options.class, OAuth2AuthenticationProvider.class)
                    : List.of();
        }
    }
}

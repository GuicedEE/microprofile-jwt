// SPDX-License-Identifier: Apache-2.0
package com.guicedee.microprofile.jwt.test;

import com.guicedee.microprofile.jwt.auth.JwtRouterConfigurator;
import com.guicedee.microprofile.jwt.auth.JwtSettings;
import io.vertx.core.Vertx;
import io.vertx.core.http.HttpServer;
import io.vertx.ext.web.Router;
import org.eclipse.microprofile.jwt.JsonWebToken;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.time.Instant;
import java.util.Base64;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Drives the authentication route over real HTTP with disposable keys, and shows that an invalid credential (HTTP 401)
 * stays distinguishable from a role denial (HTTP 403) made by a resource after authentication.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class JwtRouterConfiguratorTest {
    private static final Base64.Encoder URL = Base64.getUrlEncoder().withoutPadding();
    private Vertx vertx;
    private HttpServer server;
    private HttpClient client;
    private KeyPair signer;
    private KeyPair stranger;

    @BeforeAll
    void start() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        signer = generator.generateKeyPair();
        stranger = generator.generateKeyPair();
        System.setProperty(JwtSettings.PUBLIC_KEY, "-----BEGIN PUBLIC KEY-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(signer.getPublic().getEncoded())
                + "\n-----END PUBLIC KEY-----");
        System.setProperty(JwtSettings.ISSUER, "https://issuer.test");
        JwtSettings.reset();

        vertx = Vertx.vertx();
        Router router = Router.router(vertx);
        new JwtRouterConfigurator().builder(router);
        router.get("/who").handler(context -> {
            Object token = context.get(JwtRouterConfigurator.TOKEN_KEY);
            context.response().end(token instanceof JsonWebToken jwt ? jwt.getName() : "anonymous");
        });
        router.get("/admin").handler(context -> {
            if (context.user() == null) {
                context.response().setStatusCode(401).end();
            } else if (!(context.get(JwtRouterConfigurator.TOKEN_KEY) instanceof JsonWebToken jwt)
                    || !jwt.getGroups().contains("admin")) {
                context.response().setStatusCode(403).end();
            } else {
                context.response().end("admin");
            }
        });
        server = vertx.createHttpServer().requestHandler(router).listen(0, "127.0.0.1").toCompletionStage()
                .toCompletableFuture().get(10, TimeUnit.SECONDS);
        client = HttpClient.newHttpClient();
    }

    @AfterAll
    void stop() throws Exception {
        client.close();
        server.close().toCompletionStage().toCompletableFuture().get(10, TimeUnit.SECONDS);
        vertx.close().toCompletionStage().toCompletableFuture().get(10, TimeUnit.SECONDS);
        System.clearProperty(JwtSettings.PUBLIC_KEY);
        System.clearProperty(JwtSettings.ISSUER);
        JwtSettings.reset();
    }

    private HttpResponse<String> get(String path, String authorization) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.actualPort() + path));
        if (authorization != null) request.header("Authorization", authorization);
        return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static String token(PrivateKey key, long expiry, String issuer, String groups) throws Exception {
        String header = URL.encodeToString("{\"alg\":\"RS256\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
        String claims = "{\"iss\":\"" + issuer + "\",\"upn\":\"alice\",\"exp\":" + expiry + ",\"iat\":"
                + Instant.now().getEpochSecond() + ",\"groups\":" + groups + "}";
        String payload = URL.encodeToString(claims.getBytes(StandardCharsets.UTF_8));
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(key);
        signature.update((header + "." + payload).getBytes(StandardCharsets.US_ASCII));
        return header + "." + payload + "." + URL.encodeToString(signature.sign());
    }

    private static long later() {
        return Instant.now().getEpochSecond() + 300;
    }

    @Test
    void aValidTokenAuthenticatesAndRequestsWithoutOneStayAnonymous() throws Exception {
        String token = token(signer.getPrivate(), later(), "https://issuer.test", "[\"user\"]");
        var authenticated = get("/who", "Bearer " + token);
        assertEquals(200, authenticated.statusCode());
        assertEquals("alice", authenticated.body());
        assertEquals("anonymous", get("/who", null).body());
        assertEquals("anonymous", get("/who", "Basic YWxpY2U6c2VjcmV0").body());
    }

    @Test
    void anInvalidSignatureAnExpiredTokenAndAWrongIssuerAreAnsweredWith401() throws Exception {
        assertEquals(401, get("/who", "Bearer " + token(stranger.getPrivate(), later(), "https://issuer.test", "[]")).statusCode());
        assertEquals(401, get("/who", "Bearer " + token(signer.getPrivate(), Instant.now().getEpochSecond() - 3600,
                "https://issuer.test", "[]")).statusCode());
        assertEquals(401, get("/who", "Bearer " + token(signer.getPrivate(), later(), "https://other.test", "[]")).statusCode());
        assertEquals(401, get("/who", "Bearer not-a-token").statusCode());
    }

    @Test
    void aMissingRoleIsDeniedWith403WhileAnInvalidCredentialIsRejectedWith401() throws Exception {
        String user = token(signer.getPrivate(), later(), "https://issuer.test", "[\"user\"]");
        String admin = token(signer.getPrivate(), later(), "https://issuer.test", "[\"admin\"]");
        assertEquals(401, get("/admin", null).statusCode());
        assertEquals(401, get("/admin", "Bearer " + token(stranger.getPrivate(), later(), "https://issuer.test", "[\"admin\"]")).statusCode());
        assertEquals(403, get("/admin", "Bearer " + user).statusCode());
        var allowed = get("/admin", "Bearer " + admin);
        assertEquals(200, allowed.statusCode());
        assertTrue(allowed.body().contains("admin"));
    }
}

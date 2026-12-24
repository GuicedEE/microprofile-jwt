// SPDX-License-Identifier: Apache-2.0
package com.guicedee.microprofile.jwt.auth;

import com.guicedee.microprofile.jwt.VertxJsonWebToken;
import com.guicedee.vertx.web.spi.VertxRouterConfigurator;
import io.vertx.core.Future;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.auth.User;
import io.vertx.ext.auth.authorization.Authorization;
import io.vertx.ext.auth.authorization.RoleBasedAuthorization;
import io.vertx.ext.web.Router;
import io.vertx.ext.web.RoutingContext;
import io.vertx.ext.web.handler.HttpException;
import io.vertx.ext.web.handler.SimpleAuthenticationHandler;
import lombok.extern.log4j.Log4j2;

import java.security.Principal;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Authenticates every request that carries a MicroProfile JWT.
 * <p>
 * A request without a token continues unauthenticated, so that {@code @PermitAll} resources and the resource
 * authorization still decide the outcome. A request whose token is present but invalid is answered with HTTP 401,
 * including on resources that need no authentication. The accepted token is published as the Vert.x user, as the
 * {@link Principal} of the request, and as the current {@link org.eclipse.microprofile.jwt.JsonWebToken}.
 */
@Log4j2
public class JwtRouterConfigurator implements VertxRouterConfigurator<JwtRouterConfigurator> {
    /** The routing context key holding the {@link VertxJsonWebToken} of the request. */
    public static final String TOKEN_KEY = "com.guicedee.microprofile.jwt.token";
    /** The routing context key a security context reads to find the authenticated principal. */
    public static final String PRINCIPAL_KEY = Principal.class.getName();

    private static final int ORDER = -100;

    @Override
    public Router builder(Router router) {
        SimpleAuthenticationHandler authentication = SimpleAuthenticationHandler.create()
                .authenticate(JwtRouterConfigurator::authenticate);
        router.route().order(ORDER).handler(context -> {
            JwtSettings settings = JwtSettings.current();
            if (!settings.verifies() || extract(context, settings) == null) {
                context.next();
            } else {
                authentication.handle(context);
            }
        });
        return router;
    }

    @Override
    public Integer sortOrder() {
        return 50;
    }

    private static Future<User> authenticate(RoutingContext context) {
        JwtSettings settings = JwtSettings.current();
        String token = extract(context, settings);
        JwtKeyStore keys = JwtSettings.keyStore();
        return context.vertx()
                .<JwtValidator.ValidatedToken>executeBlocking(() -> JwtValidator.validate(token, settings, keys), false)
                .map(validated -> accept(context, validated))
                .recover(failure -> {
                    return Future.failedFuture(new HttpException(401, "invalid_token"));
                });
    }

    private static String extract(RoutingContext context, JwtSettings settings) {
        if ("Cookie".equalsIgnoreCase(settings.tokenHeader())) {
            var cookie = context.request().getCookie(settings.tokenCookie());
            return cookie == null || cookie.getValue().isBlank() ? null : cookie.getValue();
        }
        String header = context.request().getHeader(settings.tokenHeader());
        if (header == null) return null;
        String value = header.strip();
        if (value.length() > 7 && value.substring(0, 7).toLowerCase(Locale.ROOT).equals("bearer ")) {
            String token = value.substring(7).strip();
            return token.isEmpty() ? null : token;
        }
        return null;
    }

    private static User accept(RoutingContext context, JwtValidator.ValidatedToken validated) {
        JsonObject claims = validated.claims();
        User user = User.create(claims);
        Set<Authorization> roles = new LinkedHashSet<>();
        Object groups = claims.getValue("groups");
        if (groups instanceof JsonArray array) {
            array.forEach(group -> roles.add(RoleBasedAuthorization.create(String.valueOf(group))));
        } else if (groups instanceof String single) {
            roles.add(RoleBasedAuthorization.create(single));
        }
        if (!roles.isEmpty()) {
            user.authorizations().put("mp-jwt", roles);
        }
        VertxJsonWebToken token = new VertxJsonWebToken(user);
        context.put(TOKEN_KEY, token);
        context.put(PRINCIPAL_KEY, token);
        return user;
    }
}

// SPDX-License-Identifier: Apache-2.0
import com.guicedee.client.services.lifecycle.IGuiceModule;
import com.guicedee.client.services.lifecycle.IGuicePreDestroy;
import com.guicedee.client.services.lifecycle.IGuicePreStartup;
import com.guicedee.microprofile.jwt.implementations.*;

module com.guicedee.microprofile.jwt {
    requires transitive com.guicedee.guicedinjection;
    requires transitive io.vertx.auth.jwt; // optional at runtime — accessed via reflection when present
    requires static lombok;
    requires java.net.http;
    requires transitive com.guicedee.vertx.web;
    requires static com.guicedee.microprofile.config;

    exports com.guicedee.microprofile.jwt;
    exports com.guicedee.microprofile.jwt.auth;
    exports com.guicedee.microprofile.jwt.implementations;

    // MP JWT API re-export
    requires transitive microprofile.jwt.auth.api;
    requires transitive jakarta.json;

    opens com.guicedee.microprofile.jwt to
            com.google.guice,
            com.guicedee.client,
            com.guicedee.guicedinjection,
            tools.jackson.databind;
    opens com.guicedee.microprofile.jwt.auth to
            com.google.guice,
            com.guicedee.client,
            com.guicedee.guicedinjection;
    opens com.guicedee.microprofile.jwt.implementations to
            com.google.guice,
            com.guicedee.client,
            com.guicedee.guicedinjection;

    provides IGuiceModule with
            MicroProfileJwtModule;
    provides IGuicePreStartup with
            MicroProfileJwtPreStartup;
    provides IGuicePreDestroy with
            MicroProfileJwtPreStartup;
    provides com.guicedee.vertx.web.spi.VertxRouterConfigurator with
            com.guicedee.microprofile.jwt.auth.JwtRouterConfigurator;

    // SPI registrations for @Claim as injectable annotation
    provides com.google.inject.gee.InjectionPointProvider with
            ClaimInjectionPointProvider;
    provides com.google.inject.gee.NamedAnnotationProvider with
            ClaimNamedAnnotationProvider;
    provides com.google.inject.gee.BindingAnnotationProvider with
            ClaimBindingAnnotationProvider;
}

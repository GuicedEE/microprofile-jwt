// SPDX-License-Identifier: Apache-2.0
package com.guicedee.microprofile.jwt.auth;

/** A token that cannot be accepted. The caller answers HTTP 401. */
public class JwtValidationException extends Exception {
    private static final long serialVersionUID = 1L;

    public JwtValidationException(String message) {
        super(message);
    }

    public JwtValidationException(String message, Throwable cause) {
        super(message, cause);
    }
}

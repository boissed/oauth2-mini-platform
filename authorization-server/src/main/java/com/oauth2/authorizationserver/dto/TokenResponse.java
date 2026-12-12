package com.oauth2.authorizationserver.dto;

public record TokenResponse(
    String accessToken,
    String tokenType,
    long expiresIn
) {
    public static final String DEFAULT_TOKEN_TYPE = "Bearer";

    public static TokenResponse of(String accessToken, long expiresIn) {
        return new TokenResponse(accessToken, DEFAULT_TOKEN_TYPE, expiresIn);
    }
}

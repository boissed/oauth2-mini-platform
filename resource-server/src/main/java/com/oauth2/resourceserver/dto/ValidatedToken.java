package com.oauth2.resourceserver.dto;

import java.time.Instant;

public record ValidatedToken(
        String subject,
        String kid,
        Instant issuedAt,
        Instant expiresAt
) {
}
package com.oauth2.authorizationserver.dto;

import jakarta.validation.constraints.NotBlank;

public record TokenRequest(
        @NotBlank(message = "subject must not be blank")
        String subject
) {}
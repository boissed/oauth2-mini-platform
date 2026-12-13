package com.oauth2.authorizationserver.controller;

import com.oauth2.authorizationserver.dto.TokenRequest;
import com.oauth2.authorizationserver.dto.TokenResponse;
import com.oauth2.authorizationserver.service.TokenService;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class TokenController {

    private final TokenService tokenService;

    public TokenController(TokenService tokenService) {
        this.tokenService = tokenService;
    }

    @PostMapping("/token")
    public ResponseEntity<TokenResponse> createToken(@Valid @RequestBody TokenRequest request) {
        TokenResponse response = tokenService.issueToken(request.subject());
        return ResponseEntity.ok(response);
    }
}
package com.oauth2.authorizationserver.controller;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.SignedJWT;
import com.oauth2.authorizationserver.dto.TokenRequest;
import com.oauth2.authorizationserver.key.KeyManager;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.security.interfaces.RSAPublicKey;
import java.util.Date;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class TokenControllerIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Autowired
    private KeyManager keyManager;

    @Test
    @DisplayName("POST /token returns signed JWT with valid claims and kid header")
    void shouldIssueValidJwtToken() throws Exception {
        // Given: a valid token request with a specific subject
        String subject = "user-123";
        TokenRequest request = new TokenRequest(subject);

        // When: sending a POST request to /token
        MvcResult result = mockMvc.perform(post("/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.expiresIn").value(3600))
                .andReturn();

        // Then: the issued JWT must have the correct headers, claims, and valid RSA signature
        JsonNode responseJson = objectMapper.readTree(result.getResponse().getContentAsString());
        String tokenString = responseJson.get("accessToken").asText();

        SignedJWT signedJWT = SignedJWT.parse(tokenString);

        // 1. Verify JWS Header (RS256 algorithm and active kid)
        assertThat(signedJWT.getHeader().getAlgorithm().getName()).isEqualTo("RS256");
        String keyId = signedJWT.getHeader().getKeyID();
        assertThat(keyId).isEqualTo(keyManager.getActiveKeyId());

        // 2. Verify Claims (sub, iat, exp)
        assertThat(signedJWT.getJWTClaimsSet().getSubject()).isEqualTo(subject);
        assertThat(signedJWT.getJWTClaimsSet().getIssueTime()).isNotNull();
        assertThat(signedJWT.getJWTClaimsSet().getExpirationTime()).isAfter(new Date());

        // 3. Cryptographically verify signature using the matching public key
        RSAPublicKey publicKey = keyManager.getKey(keyId).publicKey();
        RSASSAVerifier verifier = new RSASSAVerifier(publicKey);
        assertThat(signedJWT.verify(verifier)).isTrue();
    }

    @Test
    @DisplayName("POST /token with blank subject returns 400 Bad Request")
    void shouldReturnBadRequestWhenSubjectIsBlank() throws Exception {
        // Given: a token request with a blank subject
        TokenRequest invalidRequest = new TokenRequest("   ");

        // When & Then: sending a POST request returns 400 Bad Request
        mockMvc.perform(post("/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(invalidRequest)))
                .andExpect(status().isBadRequest());
    }

    @Test
    @DisplayName("Simulate key rotation: switching active key produces new kid and verifies with new public key")
    void shouldSupportKeyRotation() throws Exception {
        // Given: active key rotated to key-2
        keyManager.setActiveKeyId("key-2");
        TokenRequest request = new TokenRequest("user-rotated");

        try {
            // When: issuing a token with the new active key
            MvcResult result = mockMvc.perform(post("/token")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(request)))
                    .andExpect(status().isOk())
                    .andReturn();

            // Then: the token's kid is key-2 and verifies only with key-2 public key
            JsonNode responseJson = objectMapper.readTree(result.getResponse().getContentAsString());
            String tokenString = responseJson.get("accessToken").asText();

            SignedJWT signedJWT = SignedJWT.parse(tokenString);
            assertThat(signedJWT.getHeader().getKeyID()).isEqualTo("key-2");

            RSAPublicKey key2Public = keyManager.getKey("key-2").publicKey();
            assertThat(signedJWT.verify(new RSASSAVerifier(key2Public))).isTrue();
        } finally {
            // Teardown: reset active key back to default
            keyManager.setActiveKeyId("key-1");
        }
    }

    @Test
    @DisplayName("GET /public-keys/{kid} returns Base64 encoded public key")
    void shouldReturnPublicKeyByKid() throws Exception {
        // Given: an existing key ID and its expected Base64-encoded public key
        String kid = "key-1";
        String expectedPublicKey = keyManager.getPublicKeyAsBase64(kid);

        // When & Then: fetching the public key returns 200 OK with matching kid and exact key payload
        mockMvc.perform(get("/public-keys/" + kid))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.kid").value(kid))
                .andExpect(jsonPath("$.publicKey").value(expectedPublicKey));
    }
}
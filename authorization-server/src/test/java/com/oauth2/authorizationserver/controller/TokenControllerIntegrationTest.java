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
        String subject = "user-123";
        TokenRequest request = new TokenRequest(subject);

        MvcResult result = mockMvc.perform(post("/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.expiresIn").value(3600))
                .andReturn();

        JsonNode responseJson = objectMapper.readTree(result.getResponse().getContentAsString());
        String tokenString = responseJson.get("accessToken").asText();

        // Parse and inspect JWT
        SignedJWT signedJWT = SignedJWT.parse(tokenString);

        // 1. Verify JWS Header contains RS256 algorithm and kid matching active key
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
        TokenRequest invalidRequest = new TokenRequest("   ");

        mockMvc.perform(post("/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(invalidRequest)))
                .andExpect(status().isBadRequest());
    }

    @Test
    @DisplayName("Simulate key rotation: switching active key produces new kid and verifies with new public key")
    void shouldSupportKeyRotation() throws Exception {
        // Switch active key to key-2
        keyManager.setActiveKeyId("key-2");

        TokenRequest request = new TokenRequest("user-rotated");

        MvcResult result = mockMvc.perform(post("/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andReturn();

        JsonNode responseJson = objectMapper.readTree(result.getResponse().getContentAsString());
        String tokenString = responseJson.get("accessToken").asText();

        SignedJWT signedJWT = SignedJWT.parse(tokenString);
        assertThat(signedJWT.getHeader().getKeyID()).isEqualTo("key-2");

        // Verify with key-2 public key
        RSAPublicKey key2Public = keyManager.getKey("key-2").publicKey();
        assertThat(signedJWT.verify(new RSASSAVerifier(key2Public))).isTrue();

        // Reset back to key-1
        keyManager.setActiveKeyId("key-1");
    }

    @Test
    @DisplayName("GET /public-keys/{kid} returns Base64 encoded public key")
    void shouldReturnPublicKeyByKid() throws Exception {
        mockMvc.perform(get("/public-keys/key-1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.kid").value("key-1"))
                .andExpect(jsonPath("$.publicKey").isNotEmpty());
    }
}
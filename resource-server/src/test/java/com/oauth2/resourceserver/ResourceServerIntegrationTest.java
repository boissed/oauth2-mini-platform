package com.oauth2.resourceserver;

import com.oauth2.resourceserver.service.PublicKeyService;
import com.oauth2.resourceserver.testutil.TestJwtHelper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.security.test.context.support.WithAnonymousUser;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.security.KeyPair;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;

import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class ResourceServerIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private PublicKeyService publicKeyService;

    @Test
    @WithAnonymousUser
    void shouldReturn401WhenNoAuthorizationHeader() throws Exception {
        // given (no Authorization header present)

        // when / then:
        // 1. AuthorizationFilter detects the anonymous user and throws AccessDeniedException.
        // 2. ExceptionTranslationFilter catches it and invokes AuthenticationEntryPoint (from SecurityConfig).
        // 3. AuthenticationEntryPoint writes HTTP 401 Unauthorized to the response.
        mockMvc.perform(get("/hello"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void shouldReturn401WhenInvalidBearerToken() throws Exception {
        // given
        String invalidToken = "Bearer invalid.jwt.token";

        // when / then:
        // 1. JwtAuthenticationFilter attempts verification, fails (BadCredentialsException), and clears the SecurityContext.
        // 2. AnonymousAuthenticationFilter marks the unauthenticated request as anonymous.
        // 3. AuthorizationFilter rejects the anonymous user and throws AccessDeniedException.
        // 4. ExceptionTranslationFilter catches it and triggers AuthenticationEntryPoint (from SecurityConfig) to return 401.
        mockMvc.perform(get("/hello")
                        .header(HttpHeaders.AUTHORIZATION, invalidToken))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void shouldAuthenticateValidTokenOnHelloEndpoint() throws Exception {
        // given
        KeyPair keyPair = TestJwtHelper.generateRsaKeyPair();
        String kid = "key-1";
        String token = TestJwtHelper.createSignedJwt(kid, "bob", (RSAPrivateKey) keyPair.getPrivate(), false);

        when(publicKeyService.getPublicKey(kid)).thenReturn((RSAPublicKey) keyPair.getPublic());

        // when / then
        mockMvc.perform(get("/hello")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Hello from resource server!"))
                .andExpect(jsonPath("$.user").value("bob"));
    }

    @Test
    void shouldSupportKeyRotationWithNewKid() throws Exception {
        // given: Token 1 signed with key-1
        KeyPair keyPair1 = TestJwtHelper.generateRsaKeyPair();
        String tokenKey1 = TestJwtHelper.createSignedJwt("key-1", "alice", (RSAPrivateKey) keyPair1.getPrivate(), false);
        when(publicKeyService.getPublicKey("key-1")).thenReturn((RSAPublicKey) keyPair1.getPublic());

        // when / then (Token 1)
        mockMvc.perform(get("/message")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokenKey1))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.user").value("alice"));

        // given: Token 2 signed with key-2 (Key Rotation)
        KeyPair keyPair2 = TestJwtHelper.generateRsaKeyPair();
        String tokenKey2 = TestJwtHelper.createSignedJwt("key-2", "charlie", (RSAPrivateKey) keyPair2.getPrivate(), false);
        when(publicKeyService.getPublicKey("key-2")).thenReturn((RSAPublicKey) keyPair2.getPublic());

        // when / then (Token 2)
        mockMvc.perform(get("/message")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokenKey2))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.user").value("charlie"));
    }
}
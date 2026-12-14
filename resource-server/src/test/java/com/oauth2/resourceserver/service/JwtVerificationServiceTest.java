package com.oauth2.resourceserver.service;

import com.oauth2.resourceserver.dto.ValidatedToken;
import com.oauth2.resourceserver.testutil.TestJwtHelper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.BadCredentialsException;

import java.security.KeyPair;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class JwtVerificationServiceTest {

    @Mock
    private PublicKeyService publicKeyService;

    private JwtVerificationService jwtVerificationService;

    @BeforeEach
    void setUp() {
        jwtVerificationService = new JwtVerificationService(publicKeyService);
    }

    @Test
    void shouldVerifyValidTokenSuccessfully() {
        // given
        KeyPair keyPair = TestJwtHelper.generateRsaKeyPair();
        String kid = "key-1";
        String subject = "alice";
        String token = TestJwtHelper.createSignedJwt(kid, subject, (RSAPrivateKey) keyPair.getPrivate(), false);

        when(publicKeyService.getPublicKey(kid)).thenReturn((RSAPublicKey) keyPair.getPublic());

        // when
        ValidatedToken validatedToken = jwtVerificationService.verifyToken(token);

        // then
        assertThat(validatedToken).isNotNull();
        assertThat(validatedToken.subject()).isEqualTo("alice");
        assertThat(validatedToken.kid()).isEqualTo("key-1");
    }

    @Test
    void shouldRejectExpiredToken() {
        // given
        KeyPair keyPair = TestJwtHelper.generateRsaKeyPair();
        String kid = "key-1";
        String expiredToken = TestJwtHelper.createSignedJwt(kid, "alice", (RSAPrivateKey) keyPair.getPrivate(), true);

        when(publicKeyService.getPublicKey(kid)).thenReturn((RSAPublicKey) keyPair.getPublic());

        // when / then
        assertThatThrownBy(() -> jwtVerificationService.verifyToken(expiredToken))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessageContaining("expired");
    }

    @Test
    void shouldRejectTokenWithMismatchedSignature() {
        // given
        KeyPair keyPairA = TestJwtHelper.generateRsaKeyPair();
        KeyPair keyPairB = TestJwtHelper.generateRsaKeyPair();

        String kid = "key-1";
        // Token signed with keyPairA
        String tokenSignedByA = TestJwtHelper.createSignedJwt(kid, "alice", (RSAPrivateKey) keyPairA.getPrivate(), false);

        // Public key returned is from keyPairB
        when(publicKeyService.getPublicKey(kid)).thenReturn((RSAPublicKey) keyPairB.getPublic());

        // when / then
        assertThatThrownBy(() -> jwtVerificationService.verifyToken(tokenSignedByA))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessageContaining("signature");
    }

    @Test
    void shouldRejectTokenWithoutKidHeader() {
        // given
        KeyPair keyPair = TestJwtHelper.generateRsaKeyPair();
        String tokenWithoutKid = TestJwtHelper.createSignedJwt(null, "alice", (RSAPrivateKey) keyPair.getPrivate(), false);

        // when / then
        assertThatThrownBy(() -> jwtVerificationService.verifyToken(tokenWithoutKid))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessageContaining("Missing 'kid'");
    }
}

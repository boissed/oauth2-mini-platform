package com.oauth2.resourceserver.service;

import com.oauth2.resourceserver.dto.PublicKeyResponse;
import com.oauth2.resourceserver.testutil.TestJwtHelper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.web.client.RestClient;

import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class PublicKeyServiceTest {

    @Mock
    private RestClient restClient;

    @Mock
    private RestClient.RequestHeadersUriSpec requestHeadersUriSpec;

    @Mock
    private RestClient.RequestHeadersSpec requestHeadersSpec;

    @Mock
    private RestClient.ResponseSpec responseSpec;

    private PublicKeyService publicKeyService;

    @BeforeEach
    void setUp() {
        publicKeyService = new PublicKeyService(restClient, "http://localhost:8081/public-keys/{kid}");
    }

    @Test
    void shouldFetchAndCachePublicKey() {
        // given
        KeyPair keyPair = TestJwtHelper.generateRsaKeyPair();
        RSAPublicKey expectedPublicKey = (RSAPublicKey) keyPair.getPublic();
        String base64Key = TestJwtHelper.toBase64X509(expectedPublicKey);

        when(restClient.get()).thenReturn(requestHeadersUriSpec);
        when(requestHeadersUriSpec.uri(any(String.class), eq("key-1"))).thenReturn(requestHeadersSpec);
        when(requestHeadersSpec.retrieve()).thenReturn(responseSpec);
        when(responseSpec.body(PublicKeyResponse.class)).thenReturn(new PublicKeyResponse("key-1", base64Key));

        // when (first call - fetches and caches)
        RSAPublicKey keyFirstCall = publicKeyService.getPublicKey("key-1");

        // then
        assertThat(keyFirstCall).isNotNull();
        assertThat(keyFirstCall.getModulus()).isEqualTo(expectedPublicKey.getModulus());

        // when (second call - should hit cache)
        RSAPublicKey keySecondCall = publicKeyService.getPublicKey("key-1");

        // then
        assertThat(keySecondCall).isSameAs(keyFirstCall);
        verify(restClient, times(1)).get();
    }

    @Test
    void shouldThrowExceptionForBlankKid() {
        // given
        String blankKid = "   ";

        // when / then
        assertThatThrownBy(() -> publicKeyService.getPublicKey(blankKid))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("Key ID (kid) must not be null or blank");
    }
}
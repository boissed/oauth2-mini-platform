package com.oauth2.resourceserver.service;

import com.oauth2.resourceserver.dto.PublicKeyResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

import java.security.KeyFactory;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class PublicKeyService {

    private static final Logger log = LoggerFactory.getLogger(PublicKeyService.class);

    private final RestClient restClient;
    private final String publicKeyUrlTemplate;
    private final Map<String, RSAPublicKey> keyCache = new ConcurrentHashMap<>();

    public PublicKeyService(RestClient restClient,
                            @Value("${auth.server.public-key-url:http://localhost:8081/public-keys/{kid}}") String publicKeyUrlTemplate) {
        this.restClient = restClient;
        this.publicKeyUrlTemplate = publicKeyUrlTemplate;
    }

    /**
     * Resolves an RSAPublicKey for the given key ID (kid).
     * If not found in the local cache, it fetches it from authorization-server and caches it.
     */
    public RSAPublicKey getPublicKey(String kid) {
        if (kid == null || kid.isBlank()) {
            throw new IllegalArgumentException("Key ID (kid) must not be null or blank");
        }
        return keyCache.computeIfAbsent(kid, this::fetchAndParsePublicKey);
    }

    private RSAPublicKey fetchAndParsePublicKey(String kid) {
        log.info("Fetching public key for kid='{}' from authorization server...", kid);
        PublicKeyResponse response = restClient.get()
                .uri(publicKeyUrlTemplate, kid)
                .retrieve()
                .body(PublicKeyResponse.class);

        if (response == null || response.publicKey() == null || response.publicKey().isBlank()) {
            throw new IllegalStateException("Failed to retrieve valid public key for kid: " + kid);
        }

        return parseX509RsaPublicKey(response.publicKey());
    }

    private RSAPublicKey parseX509RsaPublicKey(String base64PublicKey) {
        try {
            byte[] keyBytes = Base64.getDecoder().decode(base64PublicKey);
            X509EncodedKeySpec keySpec = new X509EncodedKeySpec(keyBytes);
            KeyFactory keyFactory = KeyFactory.getInstance("RSA");
            return (RSAPublicKey) keyFactory.generatePublic(keySpec);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to parse X.509 RSA public key", e);
        }
    }
}

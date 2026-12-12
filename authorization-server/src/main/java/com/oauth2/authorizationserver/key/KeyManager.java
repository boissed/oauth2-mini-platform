package com.oauth2.authorizationserver.key;

import org.springframework.stereotype.Component;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Component
public class KeyManager {

    public record KeyHolder(String keyId, RSAPublicKey publicKey, RSAPrivateKey privateKey) {}

    private final Map<String, KeyHolder> keys = new ConcurrentHashMap<>();
    private volatile String activeKeyId = "key-1";

    public KeyManager() {
        // Pre-create key-1 (default active) and key-2 (available for rotation)
        createKeyPair("key-1");
        createKeyPair("key-2");
    }

    public KeyHolder getActiveKey() {
        return keys.get(activeKeyId);
    }

    public KeyHolder getKey(String keyId) {
        return keys.get(keyId);
    }

    public Map<String, String> getAllPublicKeysAsBase64() {
        Map<String, String> publicKeys = new ConcurrentHashMap<>();
        keys.forEach((kid, holder) ->
                publicKeys.put(kid, Base64.getEncoder().encodeToString(holder.publicKey().getEncoded()))
        );
        return publicKeys;
    }

    public String getPublicKeyAsBase64(String keyId) {
        KeyHolder holder = keys.get(keyId);
        if (holder == null) {
            return null;
        }
        return Base64.getEncoder().encodeToString(holder.publicKey().getEncoded());
    }

    public KeyHolder createKeyPair(String keyId) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            KeyPair keyPair = generator.generateKeyPair();
            KeyHolder holder = new KeyHolder(
                    keyId,
                    (RSAPublicKey) keyPair.getPublic(),
                    (RSAPrivateKey) keyPair.getPrivate()
            );
            keys.put(keyId, holder);
            return holder;
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("Failed to generate RSA key pair", e);
        }
    }

    public void setActiveKeyId(String keyId) {
        if (!keys.containsKey(keyId)) {
            throw new IllegalArgumentException("Key with id " + keyId + " does not exist");
        }
        this.activeKeyId = keyId;
    }

    public String getActiveKeyId() {
        return activeKeyId;
    }
}
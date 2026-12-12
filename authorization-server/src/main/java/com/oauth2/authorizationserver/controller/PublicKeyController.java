package com.oauth2.authorizationserver.controller;

import com.oauth2.authorizationserver.key.KeyManager;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
public class PublicKeyController {

    private final KeyManager keyManager;

    public PublicKeyController(KeyManager keyManager) {
        this.keyManager = keyManager;
    }

    @GetMapping("/public-keys")
    public Map<String, String> getAllPublicKeys() {
        return keyManager.getAllPublicKeysAsBase64();
    }

    @GetMapping("/public-keys/{kid}")
    public ResponseEntity<Map<String, String>> getPublicKey(@PathVariable String kid) {
        String publicKeyBase64 = keyManager.getPublicKeyAsBase64(kid);
        if (publicKeyBase64 == null) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok(Map.of("kid", kid, "publicKey", publicKeyBase64));
    }
}

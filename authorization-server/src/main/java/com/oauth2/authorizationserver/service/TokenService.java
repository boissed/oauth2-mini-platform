package com.oauth2.authorizationserver.service;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.oauth2.authorizationserver.dto.TokenResponse;
import com.oauth2.authorizationserver.key.KeyManager;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.Date;

@Service
public class TokenService {

    private static final long DEFAULT_EXPIRATION_SECONDS = 3600L; // 1 hour

    private final KeyManager keyManager;

    public TokenService(KeyManager keyManager) {
        this.keyManager = keyManager;
    }

    public TokenResponse issueToken(String subject) {
        KeyManager.KeyHolder activeKey = keyManager.getActiveKey();
        if (activeKey == null) {
            throw new IllegalStateException("No active RSA key found for token signing");
        }

        Instant now = Instant.now();
        Instant expiresAt = now.plusSeconds(DEFAULT_EXPIRATION_SECONDS);

        // 1. Build JWT Claims Set (sub, iat, exp)
        JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                .subject(subject)
                .issueTime(Date.from(now))
                .expirationTime(Date.from(expiresAt))
                .build();

        // 2. Build JWS Header with RS256 and matching key ID (kid)
        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                .keyID(activeKey.keyId())
                .build();

        // 3. Sign the JWT using the active private key
        SignedJWT signedJWT = new SignedJWT(header, claimsSet);
        try {
            RSASSASigner signer = new RSASSASigner(activeKey.privateKey());
            signedJWT.sign(signer);
        } catch (JOSEException e) {
            throw new IllegalStateException("Failed to sign JWT with RSA private key", e);
        }

        // 4. Return serialized token
        return TokenResponse.of(signedJWT.serialize(), DEFAULT_EXPIRATION_SECONDS);
    }
}

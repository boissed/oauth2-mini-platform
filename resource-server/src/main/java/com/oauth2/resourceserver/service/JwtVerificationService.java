package com.oauth2.resourceserver.service;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.oauth2.resourceserver.dto.ValidatedToken;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.stereotype.Service;

import java.security.interfaces.RSAPublicKey;
import java.util.Date;

@Service
public class JwtVerificationService {

    private static final Logger log = LoggerFactory.getLogger(JwtVerificationService.class);

    private final PublicKeyService publicKeyService;

    public JwtVerificationService(PublicKeyService publicKeyService) {
        this.publicKeyService = publicKeyService;
    }

    /**
     * Parses and verifies an incoming RS256 JWT string.
     *
     * @param tokenString raw Bearer JWT
     * @return ValidatedToken with validated claims
     * @throws BadCredentialsException if token is malformed, signature is invalid, or expired
     */
    public ValidatedToken verifyToken(String tokenString) {
        try {
            SignedJWT signedJwt = SignedJWT.parse(tokenString);

            // 1. Validate Algorithm
            if (!JWSAlgorithm.RS256.equals(signedJwt.getHeader().getAlgorithm())) {
                throw new BadCredentialsException("Unsupported JWT algorithm: " + signedJwt.getHeader().getAlgorithm());
            }

            // 2. Extract Key ID (kid) from header
            String kid = signedJwt.getHeader().getKeyID();
            if (kid == null || kid.isBlank()) {
                throw new BadCredentialsException("Missing 'kid' in JWT header");
            }

            // 3. Retrieve RSA Public Key (cached or fetched dynamically for key rotation)
            RSAPublicKey publicKey = publicKeyService.getPublicKey(kid);

            // 4. Verify RS256 signature
            RSASSAVerifier verifier = new RSASSAVerifier(publicKey);
            if (!signedJwt.verify(verifier)) {
                throw new BadCredentialsException("Invalid JWT signature for kid: " + kid);
            }

            // 5. Validate standard claims
            JWTClaimsSet claimsSet = signedJwt.getJWTClaimsSet();
            Date expirationTime = claimsSet.getExpirationTime();
            if (expirationTime == null || expirationTime.before(new Date())) {
                throw new BadCredentialsException("JWT is expired or missing 'exp' claim");
            }

            String subject = claimsSet.getSubject();
            if (subject == null || subject.isBlank()) {
                throw new BadCredentialsException("Missing 'sub' claim in JWT");
            }

            Date issueTime = claimsSet.getIssueTime();

            return new ValidatedToken(
                    subject,
                    kid,
                    issueTime != null ? issueTime.toInstant() : null,
                    expirationTime.toInstant()
            );

        } catch (BadCredentialsException e) {
            log.warn("JWT validation failed: {}", e.getMessage());
            throw e;
        } catch (Exception e) {
            log.error("Failed to parse or verify JWT: {}", e.getMessage());
            throw new BadCredentialsException("Malformed or invalid JWT", e);
        }
    }
}

# OAuth2 Mini Platform

[![Java 21](https://img.shields.io/badge/Java-21-ED8B00?style=for-the-badge&logo=openjdk&logoColor=white)](https://openjdk.org/projects/jdk/21/)
[![Spring Boot](https://img.shields.io/badge/Spring_Boot-4.2.0-6DB33F?style=for-the-badge&logo=springboot&logoColor=white)](https://spring.io/projects/spring-boot)
[![Spring Security](https://img.shields.io/badge/Spring_Security-Stateless_JWT-6DB33F?style=for-the-badge&logo=springsecurity&logoColor=white)](https://spring.io/projects/spring-security)
[![Nimbus JOSE+JWT](https://img.shields.io/badge/Nimbus_JOSE+JWT-RS256-blue?style=for-the-badge)](https://connect2id.com/products/nimbus-jose-jwt)
[![Maven](https://img.shields.io/badge/Maven-Multi_Module-C71A36?style=for-the-badge&logo=apachemaven&logoColor=white)](https://maven.apache.org/)

A lightweight, multi-module OAuth2 / JWT platform built with **Java 21**, **Spring Boot 4.2.0**, and **Spring Security**. It demonstrates decoupled microservice authentication using asymmetric **RSA (RS256)** digital signatures, dynamic **public key lookup (`kid`)**, in-memory public key caching, and seamless **cryptographic key rotation**.

---

## Table of Contents

- [Overview & Architecture](#overview--architecture)
  - [Authentication & Verification Flow](#authentication--verification-flow)
  - [Dynamic Public Key Lookup & Key Rotation](#dynamic-public-key-lookup--key-rotation)
- [Module Breakdown](#module-breakdown)
  - [1. Authorization Server](#1-authorization-server)
  - [2. Resource Server](#2-resource-server)
- [Project Directory Structure](#project-directory-structure)
- [Technical Stack](#technical-stack)
- [Getting Started](#getting-started)
  - [Prerequisites](#prerequisites)
  - [Build the Project](#build-the-project)
  - [Run the Services](#run-the-services)
- [API Reference & Usage Examples](#api-reference--usage-examples)
  - [1. Issue Access Token](#1-issue-access-token)
  - [2. Public Key Discovery](#2-public-key-discovery)
  - [3. Access Protected Resource Server Endpoints](#3-access-protected-resource-server-endpoints)
- [Key Rotation Demonstration](#key-rotation-demonstration)
- [Running Tests](#running-tests)

---

## Overview & Architecture

The platform separates authorization and resource access into two independent Spring Boot services:

1. **`authorization-server` (`:8081`)**: Issues RS256-signed JSON Web Tokens (JWTs) using an active RSA private key, embeds the corresponding Key ID (`kid`) in the JWT header, and provides public key lookup endpoints.
2. **`resource-server` (`:8082`)**: Intercepts requests with `JwtAuthenticationFilter`, inspects the `kid` from the token header, dynamically fetches and caches the matching RSA public key from the authorization server, validates the token signature/claims (`sub`, `iat`, `exp`), and populates the `SecurityContextHolder`.

### Authentication & Verification Flow

1. **Token Issuance**: Client sends `POST /token` with `{"subject": "alice"}` to the Authorization Server (`:8081`).
2. **Token Signing**: Authorization Server signs an RS256 JWT using its active RSA private key (header: `kid: "key-1"`) and returns the `accessToken` with a 1-hour expiration.
3. **Resource Request**: Client passes `Authorization: Bearer <accessToken>` in a `GET /hello` request to the Resource Server (`:8082`).
4. **Header Extraction**: Resource Server's `JwtAuthenticationFilter` extracts the `kid` (`"key-1"`) from the JWT header.
5. **Key Resolution**: If `"key-1"` is not in the in-memory cache, Resource Server calls `GET http://localhost:8081/public-keys/key-1` to fetch and cache the Base64 X.509 RSA public key.
6. **Verification & Context**: Resource Server cryptographically validates the RS256 signature and `exp`/`sub` claims, sets the `Authentication` in `SecurityContextHolder`, and returns `200 OK` with the authenticated subject.

### Dynamic Public Key Lookup & Key Rotation

- **Zero-Downtime Rotation**: When the authorization server switches its active key (e.g., from `key-1` to `key-2`), new tokens are signed with the private key of `key-2` and tagged with `kid: "key-2"`.
- **Lazy Fetch & Cache**: Upon encountering `key-2`, the `resource-server`'s `PublicKeyService` detects a cache miss, calls `GET /public-keys/key-2`, parses the X.509 RSA public key, and stores it in a thread-safe `ConcurrentHashMap`.
- **Dual Verification**: Tokens issued prior to rotation (`kid: "key-1"`) remain valid until their expiration (`exp`), verified against the cached `key-1` public key.

---

## Module Breakdown

### 1. Authorization Server
- **Base Package**: `com.oauth2.authorizationserver`
- **Default Port**: `8081`
- **Core Components**:
  - `KeyManager`: Generates and manages 2048-bit RSA key pairs (`key-1`, `key-2`). Tracks the active signing key and exports Base64 X.509 public keys.
  - `TokenService`: Builds and signs RS256 JWTs containing `sub`, `iat`, `exp` (1 hour duration), and sets the `kid` header matching `KeyManager.getActiveKeyId()`.
  - `TokenController`: Exposes `POST /token` for token issuance.
  - `PublicKeyController`: Exposes `GET /public-keys` and `GET /public-keys/{kid}` for public key distribution.

### 2. Resource Server
- **Base Package**: `com.oauth2.resourceserver`
- **Default Port**: `8082`
- **Core Components**:
  - `SecurityConfig`: Configures stateless HTTP session management, disables CSRF, restricts all endpoints to authenticated principals, returns `401 Unauthorized` for failed authentications, and registers `JwtAuthenticationFilter`.
  - `JwtAuthenticationFilter`: Extracts the `Bearer` token from the `Authorization` header, invokes `JwtVerificationService`, and populates `UsernamePasswordAuthenticationToken` with `ROLE_USER`.
  - `JwtVerificationService`: Validates JWS algorithm (`RS256`), extracts `kid`, delegates public key resolution to `PublicKeyService`, verifies cryptographic signature, checks validity (`exp`, `sub`), and returns a `ValidatedToken`.
  - `PublicKeyService`: Encapsulates a `ConcurrentHashMap` cache and uses Spring's `RestClient` to query `http://localhost:8081/public-keys/{kid}` on cache misses.
  - `MessageController`: Protected endpoints (`GET /hello` and `GET /message`) returning authenticated subject information via `@AuthenticationPrincipal`.

---

## Project Directory Structure

oauth2-mini-platform/
├── pom.xml                                   # Root Aggregator POM
│
├── authorization-server/                     # Authorization Server Module
│   ├── pom.xml
│   └── src/
│       ├── main/
│       │   ├── java/com/oauth2/authorizationserver/
│       │   │   ├── AuthorizationServerApplication.java
│       │   │   ├── controller/
│       │   │   │   ├── PublicKeyController.java   # GET /public-keys, GET /public-keys/{kid}
│       │   │   │   └── TokenController.java       # POST /token
│       │   │   ├── dto/
│       │   │   │   ├── TokenRequest.java          # Validated subject request payload
│       │   │   │   └── TokenResponse.java         # Token, type, and expiration response
│       │   │   ├── key/
│       │   │   │   └── KeyManager.java            # RSA Key pair generation & active key management
│       │   │   └── service/
│       │   │       └── TokenService.java          # Nimbus JWT creation & RS256 signing
│       │   └── resources/
│       │       └── application.properties         # Server port 8081 configuration
│       └── test/
│           └── java/com/oauth2/authorizationserver/
│               ├── AuthorizationServerApplicationTests.java
│               └── controller/
│                   └── TokenControllerIntegrationTest.java
│
└── resource-server/                          # Resource Server Module
    ├── pom.xml
    └── src/
        ├── main/
        │   ├── java/com/oauth2/resourceserver/
        │   │   ├── ResourceServerApplication.java
        │   │   ├── config/
        │   │   │   ├── ClientConfig.java          # Spring RestClient Bean configuration
        │   │   │   └── SecurityConfig.java        # SecurityFilterChain & exception handling
        │   │   ├── controller/
        │   │   │   └── MessageController.java     # GET /hello, GET /message
        │   │   ├── dto/
        │   │   │   ├── MessageResponse.java       # Response record (message, user)
        │   │   │   ├── PublicKeyResponse.java     # DTO for public key lookup
        │   │   │   └── ValidatedToken.java        # Parsed JWT claims container
        │   │   ├── security/
        │   │   │   └── JwtAuthenticationFilter.java # OncePerRequestFilter for Bearer auth
        │   │   └── service/
        │   │       ├── JwtVerificationService.java  # Token parsing, signature & claims validation
        │   │       └── PublicKeyService.java        # Key caching and REST lookup adapter
        │   └── resources/
        │       └── application.properties         # Server port 8082 & auth server URL
        └── test/
            └── java/com/oauth2/resourceserver/
                ├── ResourceServerApplicationTests.java
                ├── ResourceServerIntegrationTest.java
                └── service/
                    ├── JwtVerificationServiceTest.java
                    └── PublicKeyServiceTest.java

---

## Technical Stack

| Component | Technology | Version / Details |
| :--- | :--- | :--- |
| **Language** | Java | OpenJDK 21 (Records, Pattern Matching) |
| **Framework** | Spring Boot | 4.2.0 |
| **Security** | Spring Security | 6.x / Spring Boot Starter Security (Stateless filter chain) |
| **Web** | Spring Web MVC | RestClient and @RestController |
| **JWT Library** | Nimbus JOSE+JWT | com.nimbusds:nimbus-jose-jwt:9.48 |
| **Validation** | Jakarta Validation | spring-boot-starter-validation (@NotBlank, @Valid) |
| **Testing** | JUnit 5, AssertJ, Mockito | Spring Boot Test slices & MockMvc integration tests |
| **Build Tool** | Apache Maven | Multi-module reactor build |

---

## Getting Started

### Prerequisites

- **Java Development Kit (JDK) 21+** configured (`JAVA_HOME`)
- **Apache Maven 3.8+** (or use the included `./mvnw` wrapper)

### Build the Project

From the project root directory, clean and package both modules:

    mvn clean package

### Run the Services

Start both services in separate terminal windows:

#### 1. Start Authorization Server (Port 8081)
    cd authorization-server
    mvn spring-boot:run

#### 2. Start Resource Server (Port 8082)
    cd resource-server
    mvn spring-boot:run

---

## API Reference & Usage Examples

### 1. Issue Access Token

Issue a signed JWT for a given subject identifier:

    curl -X POST http://localhost:8081/token \
      -H "Content-Type: application/json" \
      -d '{"subject": "alice"}'

**Response (`200 OK`):**

    {
      "accessToken": "eyJraWQiOiJrZXktMSIsImFsZyI6IlJTMjU2In0.eyJzdWIiOiJhbGljZSIsImV4cCI6MTc2NzczOTIwMCwiaWF0IjoxNzY3NzM1NjAwfQ...",
      "tokenType": "Bearer",
      "expiresIn": 3600
    }

---

### 2. Public Key Discovery

Fetch all public keys or look up a key by its Key ID (`kid`):

#### Get Public Key by Key ID
    curl -X GET http://localhost:8081/public-keys/key-1

**Response (`200 OK`):**

    {
      "kid": "key-1",
      "publicKey": "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA..."
    }

#### Get All Public Keys
    curl -X GET http://localhost:8081/public-keys

**Response (`200 OK`):**

    {
      "key-1": "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA...",
      "key-2": "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA..."
    }

---

### 3. Access Protected Resource Server Endpoints

Use the acquired `accessToken` in the `Authorization: Bearer <token>` header:

#### Call `/hello`
    curl -X GET http://localhost:8082/hello \
      -H "Authorization: Bearer <YOUR_ACCESS_TOKEN>"

**Response (`200 OK`):**

    {
      "message": "Hello from resource server!",
      "user": "alice"
    }

#### Call `/message`
    curl -X GET http://localhost:8082/message \
      -H "Authorization: Bearer <YOUR_ACCESS_TOKEN>"

**Response (`200 OK`):**

    {
      "message": "Secure message payload",
      "user": "alice"
    }

#### Unauthenticated / Invalid Token Response
Calling any protected endpoint without a valid token returns `401 Unauthorized`:

    curl -i -X GET http://localhost:8082/hello

**Response (`401 Unauthorized`):**

    HTTP/1.1 401 Unauthorized

---

## Key Rotation Demonstration

The platform is designed to handle key rotation without requiring restarts or configuration changes on the `resource-server`.

1. **Initial State (`key-1`)**:
   - `authorization-server` initializes with `key-1` as its active signing key.
   - Tokens requested via `POST /token` contain the header `{"alg": "RS256", "kid": "key-1"}`.
   - When calling `resource-server`, it resolves `key-1` via `GET /public-keys/key-1` and caches the public key.

2. **Simulating Key Rotation (`key-2`)**:
   - In `KeyManager`, calling `setActiveKeyId("key-2")` transitions the active signing key.
   - Subsequent calls to `POST /token` issue JWTs signed by `key-2` with header `{"alg": "RS256", "kid": "key-2"}`.
   - This key rotation behavior is verified by the integration test `TokenControllerIntegrationTest.shouldSupportKeyRotation()`.

3. **Dynamic Resolution on Resource Server**:
   - When a client presents a token signed with `key-2`, `resource-server` identifies `kid: "key-2"`.
   - As `key-2` is not yet in `keyCache`, `PublicKeyService` fetches `GET http://localhost:8081/public-keys/key-2`, decodes the RSA public key, caches it, and validates the token successfully.
   - Existing tokens signed with `key-1` continue to validate against the cached `key-1` public key until expiration.

---

## Running Tests

Execute the complete test suite across all modules (including integration tests and MockMvc slice tests):

    mvn clean test

### Key Test Suites Included:
- **`TokenControllerIntegrationTest`**: Verifies JWT claim creation, cryptographic signature verification with RSASSAVerifier, validation constraints, and key rotation scenarios on `authorization-server`.
- **`ResourceServerIntegrationTest`**: Verifies anonymous rejection (401), invalid bearer token handling, successful token verification, and multi-key rotation validation (`key-1` and `key-2`) on `resource-server`.
- **`PublicKeyServiceTest` & `JwtVerificationServiceTest`**: Unit and Mockito tests covering key caching, error handling, signature mismatches, algorithm restrictions, and token expiration.
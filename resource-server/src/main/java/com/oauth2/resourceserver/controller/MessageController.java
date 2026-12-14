package com.oauth2.resourceserver.controller;

import com.oauth2.resourceserver.dto.MessageResponse;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class MessageController {

    @GetMapping("/hello")
    public ResponseEntity<MessageResponse> hello(@AuthenticationPrincipal String subject) {
        return ResponseEntity.ok(new MessageResponse("Hello from resource server!", subject));
    }

    @GetMapping("/message")
    public ResponseEntity<MessageResponse> message(@AuthenticationPrincipal String subject) {
        return ResponseEntity.ok(new MessageResponse("Secure message payload", subject));
    }
}
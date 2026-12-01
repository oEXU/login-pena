package com.penapay.auth.web;

import com.penapay.auth.service.InviteService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.Map;
import java.util.Locale;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/admin")
public class AdminController {
    private final InviteService invites;
    public AdminController(InviteService invites) { this.invites = invites; }

    @PostMapping("/invites")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public Map<String, String> invite(@Valid @RequestBody InviteRequest request,
                                      @AuthenticationPrincipal Jwt jwt, HttpServletRequest http) {
        invites.invite(request.email(), http.getRemoteAddr(), UUID.fromString(jwt.getSubject()));
        return Map.of("message", "Convite enviado.");
    }

    @PostMapping("/users/{userId}/recover-2fa")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public Map<String, String> recover(@PathVariable UUID userId,
                                       @AuthenticationPrincipal Jwt jwt, HttpServletRequest http) {
        invites.resetAndInvite(userId, http.getRemoteAddr(), UUID.fromString(jwt.getSubject()));
        return Map.of("message", "A recuperação foi aprovada e um novo convite foi enviado.");
    }

    public record InviteRequest(@NotBlank @Email @Size(max = 254) String email) {
        public InviteRequest { if (email != null) email = email.trim().toLowerCase(Locale.ROOT); }
    }
}

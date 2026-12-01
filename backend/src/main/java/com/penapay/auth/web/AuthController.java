package com.penapay.auth.web;

import com.penapay.auth.domain.UserEntity;
import com.penapay.auth.repository.UserRepository;
import com.penapay.auth.service.AuthService;
import com.penapay.auth.service.TokenService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.util.Map;
import java.util.Locale;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/auth")
public class AuthController {
    private final AuthService auth;
    private final TokenService tokens;
    private final UserRepository users;

    public AuthController(AuthService auth, TokenService tokens, UserRepository users) {
        this.auth = auth; this.tokens = tokens; this.users = users;
    }

    @PostMapping("/identify")
    public AuthService.IdentifyResult identify(@Valid @RequestBody IdentifyRequest request, HttpServletRequest http) {
        return auth.identify(request.email(), http.getRemoteAddr());
    }

    @PostMapping("/verify-2fa")
    public Map<String, String> verify(@Valid @RequestBody VerifyRequest request, HttpServletRequest http,
                                      HttpServletResponse response) {
        UserEntity user = auth.verify(request.challengeId(), request.code(), http.getRemoteAddr());
        tokens.issue(user, response, http.getRemoteAddr());
        return Map.of("message", "Autenticação concluída.");
    }

    @PostMapping("/refresh")
    public Map<String, String> refresh(@CookieValue(name = "PENA_REFRESH", required = false) String refreshToken,
                                      HttpServletRequest request, HttpServletResponse response) {
        tokens.rotate(refreshToken, response, request.getRemoteAddr());
        return Map.of("message", "Sessão atualizada.");
    }

    @PostMapping("/logout")
    public Map<String, String> logout(@CookieValue(name = "PENA_REFRESH", required = false) String refreshToken,
                                     HttpServletRequest request, HttpServletResponse response) {
        tokens.logout(refreshToken, response, request.getRemoteAddr());
        return Map.of("message", "Sessão encerrada.");
    }

    @GetMapping("/me")
    public MeResponse me(@AuthenticationPrincipal Jwt jwt) {
        UserEntity user = users.findById(UUID.fromString(jwt.getSubject()))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED));
        return new MeResponse(user.getId(), user.getEmail(), user.getRole());
    }

    public record IdentifyRequest(@NotBlank @Email @Size(max = 254) String email) {
        public IdentifyRequest { if (email != null) email = email.trim().toLowerCase(Locale.ROOT); }
    }
    public record VerifyRequest(@NotBlank @Size(max = 32) @Pattern(regexp = "[A-Za-z0-9_-]{6,32}") String code,
                                @jakarta.validation.constraints.NotNull UUID challengeId) { }
    public record MeResponse(UUID id, String email, String role) { }
}

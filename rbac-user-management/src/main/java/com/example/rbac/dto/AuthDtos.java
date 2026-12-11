package com.example.rbac.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.Set;

public final class AuthDtos {
    private AuthDtos() {}

    public record LoginRequest(
        @NotBlank @Email String email,
        @NotBlank String password
    ) {}

    public record RegisterRequest(
        @NotBlank @Email String email,
        @NotBlank @Size(min = 2, max = 120) String displayName,
        @NotBlank @Size(min = 8, max = 100) String password
    ) {}

    public record AuthResponse(
        String token,
        String tokenType,
        Long userId,
        String email,
        String displayName,
        Set<String> roles,
        Set<String> directPermissions,
        Set<String> effectivePermissions
    ) {}
}

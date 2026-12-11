package com.example.rbac.dto;

import com.example.rbac.entity.UserStatus;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Size;

import java.time.Instant;
import java.util.List;
import java.util.Set;

public final class UserDtos {
    private UserDtos() {}

    public record CreateUserRequest(
        @NotBlank @Email String email,
        @NotBlank @Size(min = 2, max = 120) String displayName,
        @NotBlank @Size(min = 8, max = 100) String password,
        Set<String> roleSlugs,
        Set<String> permissionCodes,
        @Min(1) Long durationMinutes,
        Boolean confirmSensitive
    ) {}

    public record UpdateUserRequest(
        @Size(min = 2, max = 120) String displayName,
        UserStatus status
    ) {}

    public record AssignRolesRequest(
        @NotEmpty Set<String> roleSlugs
    ) {}

    public record UpdateUserPermissionsRequest(
        Set<String> permissionCodes,
        @Min(1) Long durationMinutes,
        Boolean confirmSensitive
    ) {}

    public record GrantPermissionRequest(
        @NotBlank String permissionCode,
        @Min(1) Long durationMinutes,
        Boolean confirmSensitive
    ) {}

    public record ActiveDirectGrantView(
        String permissionCode,
        String grantedByEmail,
        Instant grantedAt,
        Instant expiresAt
    ) {}

    public record UserResponse(
        Long id,
        String email,
        String displayName,
        UserStatus status,
        Set<String> directRoles,
        Set<String> directPermissions,
        List<ActiveDirectGrantView> activeDirectGrants,
        Set<String> effectivePermissions,
        Instant createdAt,
        Instant updatedAt
    ) {}
}

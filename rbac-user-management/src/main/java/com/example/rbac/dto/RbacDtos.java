package com.example.rbac.dto;

import com.example.rbac.entity.AuditAction;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.time.Instant;
import java.util.Set;

public final class RbacDtos {
    private RbacDtos() {}

    public record CreatePermissionRequest(
        @NotBlank @Pattern(regexp = "^[a-z0-9_]+:[a-z0-9_]+$", message = "Code must match 'resource:action'")
        String code,
        @NotBlank @Size(max = 60) String resource,
        @NotBlank @Size(max = 60) String action,
        @Size(max = 500) String description
    ) {}

    public record PermissionResponse(
        Long id,
        String code,
        String resource,
        String action,
        String description
    ) {}

    public record CreateRoleRequest(
        @NotBlank @Pattern(regexp = "^[a-z0-9_]+$", message = "Slug must be lowercase letters, numbers, or underscores")
        String slug,
        @NotBlank @Size(max = 120) String name,
        @Size(max = 500) String description,
        Set<String> permissionCodes,
        Set<String> parentRoleSlugs
    ) {}

    public record UpdateRolePermissionsRequest(
        Set<String> permissionCodes
    ) {}

    public record UpdateRoleParentsRequest(
        Set<String> parentRoleSlugs
    ) {}

    public record RoleResponse(
        Long id,
        String slug,
        String name,
        String description,
        boolean systemRole,
        Set<String> directPermissions,
        Set<String> parentRoles,
        Set<String> effectivePermissions,
        Instant createdAt
    ) {}

    public record AuditLogResponse(
        Long id,
        Instant occurredAt,
        String actorEmail,
        Long targetUserId,
        String targetEmail,
        AuditAction action,
        String detail,
        String previousState,
        String newState,
        boolean reverted,
        Instant revertedAt,
        String revertedBy
    ) {}
}

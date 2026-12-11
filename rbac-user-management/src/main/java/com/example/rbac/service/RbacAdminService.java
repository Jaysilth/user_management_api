package com.example.rbac.service;

import com.example.rbac.dto.RbacDtos.*;
import com.example.rbac.entity.Permission;
import com.example.rbac.entity.Role;
import com.example.rbac.exception.BadRequestException;
import com.example.rbac.exception.ResourceNotFoundException;
import com.example.rbac.repository.PermissionRepository;
import com.example.rbac.repository.RoleRepository;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.*;
import java.util.stream.Collectors;

@Service
public class RbacAdminService {

    private static final Set<String> NON_TRANSFERABLE_DELEGATION_PERMISSIONS = Set.of(
        "roles:assign",
        "roles:manage"
    );

    private final RoleRepository roleRepository;
    private final PermissionRepository permissionRepository;
    private final RbacResolverService rbacResolverService;

    public RbacAdminService(
        RoleRepository roleRepository,
        PermissionRepository permissionRepository,
        RbacResolverService rbacResolverService
    ) {
        this.roleRepository = roleRepository;
        this.permissionRepository = permissionRepository;
        this.rbacResolverService = rbacResolverService;
    }

    @Transactional(readOnly = true)
    public List<PermissionResponse> listPermissions() {
        return permissionRepository.findAllByOrderByCodeAsc().stream()
            .map(this::toPermissionResponse)
            .toList();
    }

    @Transactional
    public PermissionResponse createPermission(CreatePermissionRequest request) {
        if (permissionRepository.existsByCode(request.code())) {
            throw new BadRequestException("Permission already exists: " + request.code());
        }
        Permission permission = new Permission(
            request.code().trim(),
            request.resource().trim().toLowerCase(),
            request.action().trim().toLowerCase(),
            request.description()
        );
        return toPermissionResponse(permissionRepository.save(permission));
    }

    @Transactional(readOnly = true)
    public List<RoleResponse> listRoles() {
        return roleRepository.findAllByOrderByIdAsc().stream()
            .map(this::toRoleResponse)
            .toList();
    }

    @Transactional(readOnly = true)
    public RoleResponse getRole(Long id) {
        Role role = roleRepository.findWithDetailsById(id)
            .orElseThrow(() -> new ResourceNotFoundException("Role not found with id: " + id));
        return toRoleResponse(role);
    }

    @Transactional
    public RoleResponse createRole(CreateRoleRequest request) {
        if (roleRepository.existsBySlug(request.slug())) {
            throw new BadRequestException("Role slug already exists: " + request.slug());
        }

        Role role = new Role(request.slug().trim(), request.name().trim(), request.description(), false);

        if (request.permissionCodes() != null && !request.permissionCodes().isEmpty()) {
            role.setPermissions(resolvePermissions(request.permissionCodes()));
        }

        if (request.parentRoleSlugs() != null && !request.parentRoleSlugs().isEmpty()) {
            role.setParentRoles(resolveRoles(request.parentRoleSlugs()));
        }

        enforceRoleDoesNotCarryNonTransferablePermissions(role, role.getPermissions(), role.getParentRoles());

        return toRoleResponse(roleRepository.save(role));
    }

    @Transactional
    public RoleResponse setRolePermissions(Long roleId, Set<String> permissionCodes) {
        Role role = roleRepository.findWithDetailsById(roleId)
            .orElseThrow(() -> new ResourceNotFoundException("Role not found with id: " + roleId));

        Set<Permission> resolved = permissionCodes == null ? Set.of() : resolvePermissions(permissionCodes);
        enforceRoleDoesNotCarryNonTransferablePermissions(role, resolved, role.getParentRoles());

        role.getPermissions().clear();
        role.getPermissions().addAll(resolved);

        return toRoleResponse(roleRepository.save(role));
    }

    @Transactional
    public RoleResponse setRoleParents(Long roleId, Set<String> parentRoleSlugs) {
        Role role = roleRepository.findWithDetailsById(roleId)
            .orElseThrow(() -> new ResourceNotFoundException("Role not found with id: " + roleId));

        Set<Role> candidateParents = parentRoleSlugs == null ? Set.of() : resolveRoles(parentRoleSlugs);
        if (rbacResolverService.wouldCreateCycle(role.getId(), candidateParents)) {
            throw new BadRequestException("Invalid role hierarchy: circular inheritance detected");
        }

        enforceRoleDoesNotCarryNonTransferablePermissions(role, role.getPermissions(), candidateParents);

        role.getParentRoles().clear();
        role.getParentRoles().addAll(candidateParents);

        return toRoleResponse(roleRepository.save(role));
    }

    @Transactional
    public void deleteRole(Long roleId) {
        Role role = roleRepository.findById(roleId)
            .orElseThrow(() -> new ResourceNotFoundException("Role not found with id: " + roleId));
        if (role.isSystemRole()) {
            throw new BadRequestException("System roles cannot be deleted: " + role.getSlug());
        }
        roleRepository.delete(role);
    }

    private void enforceRoleDoesNotCarryNonTransferablePermissions(
        Role targetRole,
        Set<Permission> directPermissions,
        Set<Role> parentRoles
    ) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated()) {
            return;
        }
        boolean isAdmin = auth.getAuthorities().stream()
            .map(GrantedAuthority::getAuthority)
            .anyMatch("ROLE_ADMIN"::equals);
        if (isAdmin) {
            return;
        }

        for (Permission perm : directPermissions) {
            if (NON_TRANSFERABLE_DELEGATION_PERMISSIONS.contains(perm.getCode())) {
                throw new AccessDeniedException("Permission '" + perm.getCode() + "' is non-transferable and cannot be attached to a role by non-admins");
            }
        }

        if (parentRoles != null && !parentRoles.isEmpty()) {
            Set<String> inheritedPermissions = rbacResolverService.resolveEffectivePermissionsForRoles(parentRoles);
            for (String restricted : NON_TRANSFERABLE_DELEGATION_PERMISSIONS) {
                if (inheritedPermissions.contains(restricted)) {
                    throw new AccessDeniedException("Role '" + targetRole.getSlug() + "' cannot inherit non-transferable permission '" + restricted + "'");
                }
            }
        }
    }

    private Set<Permission> resolvePermissions(Set<String> codes) {
        Set<Permission> result = new HashSet<>();
        for (String code : codes) {
            Permission permission = permissionRepository.findByCode(code.trim())
                .orElseThrow(() -> new BadRequestException("Unknown permission code: " + code));
            result.add(permission);
        }
        return result;
    }

    private Set<Role> resolveRoles(Set<String> slugs) {
        Set<Role> result = new HashSet<>();
        for (String slug : slugs) {
            Role role = roleRepository.findBySlug(slug.trim())
                .orElseThrow(() -> new BadRequestException("Unknown role slug: " + slug));
            result.add(role);
        }
        return result;
    }

    private PermissionResponse toPermissionResponse(Permission p) {
        return new PermissionResponse(p.getId(), p.getCode(), p.getResource(), p.getAction(), p.getDescription());
    }

    private RoleResponse toRoleResponse(Role role) {
        Set<String> directPermissions = role.getPermissions().stream()
            .map(Permission::getCode)
            .collect(Collectors.toCollection(TreeSet::new));
        Set<String> parentRoles = role.getParentRoles().stream()
            .map(Role::getSlug)
            .collect(Collectors.toCollection(TreeSet::new));
        Set<String> effectivePermissions = rbacResolverService.resolveEffectivePermissionsForRoles(List.of(role));

        return new RoleResponse(
            role.getId(),
            role.getSlug(),
            role.getName(),
            role.getDescription(),
            role.isSystemRole(),
            directPermissions,
            parentRoles,
            effectivePermissions,
            role.getCreatedAt()
        );
    }
}

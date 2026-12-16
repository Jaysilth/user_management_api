package com.example.rbac.service;

import com.example.rbac.dto.UserDtos.*;
import com.example.rbac.entity.*;
import com.example.rbac.exception.BadRequestException;
import com.example.rbac.exception.ResourceNotFoundException;
import com.example.rbac.exception.SensitivePermissionConfirmationException;
import com.example.rbac.repository.PermissionRepository;
import com.example.rbac.repository.RoleRepository;
import com.example.rbac.repository.UserPermissionGrantRepository;
import com.example.rbac.repository.UserRepository;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.*;
import java.util.stream.Collectors;

@Service
public class UserService {

    private static final Set<String> NON_TRANSFERABLE_DELEGATION_PERMISSIONS = Set.of(
            "roles:assign",
            "roles:manage"
    );

    private static final Set<String> HIGH_SEVERITY_PERMISSIONS = Set.of(
            "roles:manage",
            "roles:assign",
            "users:delete"
    );

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PermissionRepository permissionRepository;
    private final UserPermissionGrantRepository grantRepository;
    private final RbacResolverService rbacResolverService;
    private final PermissionExpirationService expirationService;
    private final AuditService auditService;
    private final PasswordEncoder passwordEncoder;

    public UserService(
            UserRepository userRepository,
            RoleRepository roleRepository,
            PermissionRepository permissionRepository,
            UserPermissionGrantRepository grantRepository,
            RbacResolverService rbacResolverService,
            PermissionExpirationService expirationService,
            AuditService auditService,
            PasswordEncoder passwordEncoder
    ) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.permissionRepository = permissionRepository;
        this.grantRepository = grantRepository;
        this.rbacResolverService = rbacResolverService;
        this.expirationService = expirationService;
        this.auditService = auditService;
        this.passwordEncoder = passwordEncoder;
    }

    @Transactional
    public List<UserResponse> listUsers() {
        expirationService.purgeExpiredGrants(Instant.now());
        return userRepository.findAllByOrderByIdAsc().stream()
                .map(this::toResponse)
                .toList();
    }

    @Transactional
    public UserResponse getUser(Long id) {
        expirationService.purgeExpiredGrants(Instant.now());
        User user = userRepository.findWithAccessById(id)
                .orElseThrow(() -> new ResourceNotFoundException("User not found with id: " + id));
        return toResponse(user);
    }

    @Transactional
    public UserResponse getByEmail(String email) {
        expirationService.purgeExpiredGrants(Instant.now());
        User user = userRepository.findByEmailIgnoreCase(email)
                .orElseThrow(() -> new ResourceNotFoundException("User not found: " + email));
        return toResponse(user);
    }

    @Transactional
    public UserResponse createUser(CreateUserRequest request) {
        String normalizedEmail = request.email().trim().toLowerCase();
        if (userRepository.existsByEmailIgnoreCase(normalizedEmail)) {
            throw new BadRequestException("Email already exists: " + normalizedEmail);
        }

        User user = new User(
                normalizedEmail,
                request.displayName().trim(),
                passwordEncoder.encode(request.password()),
                UserStatus.ACTIVE
        );

        if (request.roleSlugs() != null && !request.roleSlugs().isEmpty()) {
            Set<Role> resolvedRoles = resolveRolesBySlugs(request.roleSlugs());
            enforceRoleAssignmentAllowed(null, resolvedRoles);
            user.setRoles(resolvedRoles);
        }

        Set<Permission> resolvedPerms = Set.of();
        if (request.permissionCodes() != null && !request.permissionCodes().isEmpty()) {
            resolvedPerms = resolvePermissionsByCodes(request.permissionCodes());
            Set<String> codes = resolvedPerms.stream().map(Permission::getCode).collect(Collectors.toSet());
            enforceDirectPermissionGrantAllowed(null, codes);
            enforceSensitiveGrantConfirmation(codes, request.confirmSensitive());
            user.setDirectPermissions(resolvedPerms);
        }

        User saved = userRepository.save(user);
        Instant expiresAt = request.durationMinutes() != null
                ? Instant.now().plus(request.durationMinutes(), ChronoUnit.MINUTES)
                : null;

        for (Permission perm : resolvedPerms) {
            upsertGrant(saved, perm, auditService.currentActorEmail(), expiresAt);
        }

        return toResponse(saved);
    }

    @Transactional
    public UserResponse updateUser(Long id, UpdateUserRequest request) {
        User user = userRepository.findWithAccessById(id)
                .orElseThrow(() -> new ResourceNotFoundException("User not found with id: " + id));

        if (request.displayName() != null && !request.displayName().isBlank()) {
            user.setDisplayName(request.displayName().trim());
        }
        if (request.status() != null) {
            user.setStatus(request.status());
        }

        return toResponse(userRepository.save(user));
    }

    @Transactional
    public UserResponse assignRoles(Long userId, Set<String> roleSlugs) {
        User targetUser = userRepository.findWithAccessById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found with id: " + userId));

        enforceAccountActiveForPermissionAssignment(targetUser, "assign roles");

        Set<Role> resolved = resolveRolesBySlugs(roleSlugs);
        enforceRoleAssignmentAllowed(targetUser, resolved);

        Set<String> prevRoles = targetUser.getRoles().stream()
                .map(Role::getSlug)
                .collect(Collectors.toCollection(TreeSet::new));

        targetUser.getRoles().clear();
        targetUser.getRoles().addAll(resolved);
        User saved = userRepository.save(targetUser);

        Set<String> newRoles = saved.getRoles().stream()
                .map(Role::getSlug)
                .collect(Collectors.toCollection(TreeSet::new));

        auditService.record(
                auditService.currentActorEmail(),
                saved,
                AuditAction.ROLES_ASSIGNED,
                "Assigned roles " + newRoles,
                "roles=" + prevRoles,
                "roles=" + newRoles
        );

        return toResponse(saved);
    }

    @Transactional
    public UserResponse setDirectPermissions(Long userId, Set<String> permissionCodes, Long durationMinutes, Boolean confirmSensitive) {
        expirationService.purgeExpiredGrants(Instant.now());
        User targetUser = userRepository.findWithAccessById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found with id: " + userId));

        Set<Permission> resolved = (permissionCodes == null || permissionCodes.isEmpty())
                ? new HashSet<>()
                : resolvePermissionsByCodes(permissionCodes);

        Set<String> existingCodes = targetUser.getDirectPermissions().stream()
                .map(Permission::getCode)
                .collect(Collectors.toSet());
        Set<String> newlyGrantedCodes = resolved.stream()
                .map(Permission::getCode)
                .filter(code -> !existingCodes.contains(code))
                .collect(Collectors.toSet());

        if (!newlyGrantedCodes.isEmpty()) {
            enforceAccountActiveForPermissionAssignment(targetUser, "assign direct permissions");
            enforceDirectPermissionGrantAllowed(targetUser, newlyGrantedCodes);
            enforceSensitiveGrantConfirmation(newlyGrantedCodes, confirmSensitive);
        }

        Set<String> prevDirect = targetUser.getDirectPermissions().stream()
                .map(Permission::getCode)
                .collect(Collectors.toCollection(TreeSet::new));

        targetUser.getDirectPermissions().clear();
        targetUser.getDirectPermissions().addAll(resolved);
        User saved = userRepository.save(targetUser);

        Instant expiresAt = durationMinutes != null
                ? Instant.now().plus(durationMinutes, ChronoUnit.MINUTES)
                : null;

        Set<String> resolvedCodes = resolved.stream().map(Permission::getCode).collect(Collectors.toSet());
        for (UserPermissionGrant existingGrant : grantRepository.findAllByUserId(saved.getId())) {
            if (!resolvedCodes.contains(existingGrant.getPermission().getCode())) {
                grantRepository.delete(existingGrant);
            }
        }
        for (Permission perm : resolved) {
            upsertGrant(saved, perm, auditService.currentActorEmail(), expiresAt);
        }

        Set<String> newDirect = saved.getDirectPermissions().stream()
                .map(Permission::getCode)
                .collect(Collectors.toCollection(TreeSet::new));

        auditService.record(
                auditService.currentActorEmail(),
                saved,
                AuditAction.DIRECT_PERMISSIONS_REPLACED,
                "Replaced direct permissions with " + newDirect + (durationMinutes != null ? " (durationMinutes=" + durationMinutes + ")" : ""),
                "directPermissions=" + prevDirect,
                "directPermissions=" + newDirect
        );

        return toResponse(saved);
    }

    @Transactional
    public UserResponse grantDirectPermission(Long userId, String permissionCode, Long durationMinutes, Boolean confirmSensitive) {
        expirationService.purgeExpiredGrants(Instant.now());
        User targetUser = userRepository.findWithAccessById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found with id: " + userId));

        enforceAccountActiveForPermissionAssignment(targetUser, "grant direct permissions");

        Permission permission = permissionRepository.findByCode(permissionCode.trim())
                .orElseThrow(() -> new BadRequestException("Unknown permission code: " + permissionCode));

        enforceDirectPermissionGrantAllowed(targetUser, Set.of(permission.getCode()));
        enforceSensitiveGrantConfirmation(Set.of(permission.getCode()), confirmSensitive);

        Set<String> prevDirect = targetUser.getDirectPermissions().stream()
                .map(Permission::getCode)
                .collect(Collectors.toCollection(TreeSet::new));

        targetUser.getDirectPermissions().add(permission);
        User saved = userRepository.save(targetUser);

        Instant expiresAt = durationMinutes != null
                ? Instant.now().plus(durationMinutes, ChronoUnit.MINUTES)
                : null;
        upsertGrant(saved, permission, auditService.currentActorEmail(), expiresAt);

        Set<String> newDirect = saved.getDirectPermissions().stream()
                .map(Permission::getCode)
                .collect(Collectors.toCollection(TreeSet::new));

        String detail = "Granted [" + permission.getCode() + "]" +
                (expiresAt != null ? " for " + durationMinutes + " min (expiresAt=" + expiresAt + ")" : " (no timer)");

        auditService.record(
                auditService.currentActorEmail(),
                saved,
                AuditAction.DIRECT_PERMISSION_GRANTED,
                detail,
                "directPermissions=" + prevDirect,
                "directPermissions=" + newDirect
        );

        return toResponse(saved);
    }

    @Transactional
    public UserResponse revokeDirectPermission(Long userId, String permissionCode) {
        expirationService.purgeExpiredGrants(Instant.now());
        User targetUser = userRepository.findWithAccessById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found with id: " + userId));

        Permission permission = permissionRepository.findByCode(permissionCode.trim())
                .orElseThrow(() -> new BadRequestException("Unknown permission code: " + permissionCode));

        enforceDirectPermissionRevokeAllowed(targetUser, permission.getCode());

        Set<String> prevDirect = targetUser.getDirectPermissions().stream()
                .map(Permission::getCode)
                .collect(Collectors.toCollection(TreeSet::new));

        targetUser.getDirectPermissions().remove(permission);
        grantRepository.deleteByUserIdAndPermissionCode(targetUser.getId(), permission.getCode());
        User saved = userRepository.save(targetUser);

        Set<String> newDirect = saved.getDirectPermissions().stream()
                .map(Permission::getCode)
                .collect(Collectors.toCollection(TreeSet::new));

        auditService.record(
                auditService.currentActorEmail(),
                saved,
                AuditAction.DIRECT_PERMISSION_REVOKED,
                "Revoked [" + permission.getCode() + "]",
                "directPermissions=" + prevDirect,
                "directPermissions=" + newDirect
        );

        return toResponse(saved);
    }

    @Transactional
    public void deleteUser(Long id) {
        User user = userRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("User not found with id: " + id));
        userRepository.delete(user);
    }

    private void enforceAccountActiveForPermissionAssignment(User targetUser, String actionDescription) {
        if (targetUser.getStatus() != UserStatus.ACTIVE) {
            throw new BadRequestException(
                    "Cannot " + actionDescription + " for account '" + targetUser.getEmail() +
                            "' because its status is " + targetUser.getStatus() + ". Only ACTIVE accounts can receive permissions."
            );
        }
    }

    private void enforceSensitiveGrantConfirmation(Set<String> permissionCodesToGrant, Boolean confirmSensitive) {
        List<String> matchedSensitive = permissionCodesToGrant.stream()
                .filter(HIGH_SEVERITY_PERMISSIONS::contains)
                .sorted()
                .toList();

        if (!matchedSensitive.isEmpty() && !Boolean.TRUE.equals(confirmSensitive)) {
            throw new SensitivePermissionConfirmationException(
                    "Warning: Assigning high-severity permission(s) " + matchedSensitive +
                            " carries elevated security risk (role/permission administration or destructive user deletion). " +
                            "All actions taken with these permissions are audited, and role escalation remains blocked.",
                    matchedSensitive,
                    "Resend the request with \"confirmSensitive\": true (and optional \"durationMinutes\") to confirm you intend to grant " + matchedSensitive
            );
        }
    }

    private void upsertGrant(User user, Permission permission, String actorEmail, Instant expiresAt) {
        UserPermissionGrant grant = grantRepository.findByUserIdAndPermissionCode(user.getId(), permission.getCode())
                .orElseGet(() -> new UserPermissionGrant(user, permission, actorEmail, expiresAt));
        grant.setGrantedByEmail(actorEmail);
        grant.setExpiresAt(expiresAt);
        grantRepository.save(grant);
    }

    private void enforceRoleAssignmentAllowed(User targetUser, Set<Role> targetRoles) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated()) {
            return;
        }
        if (isCallerAdmin(auth)) {
            return;
        }
        if (targetUser != null && targetUser.getEmail().equalsIgnoreCase(auth.getName())) {
            throw new AccessDeniedException("You cannot modify your own roles");
        }
        boolean assignsAdmin = targetRoles.stream().anyMatch(r -> "admin".equalsIgnoreCase(r.getSlug()));
        if (assignsAdmin) {
            throw new AccessDeniedException("Only an administrator can assign the 'admin' role");
        }
        Set<String> requestedRolePermissions = rbacResolverService.resolveEffectivePermissionsForRoles(targetRoles);
        for (String restricted : NON_TRANSFERABLE_DELEGATION_PERMISSIONS) {
            if (requestedRolePermissions.contains(restricted)) {
                throw new AccessDeniedException("Permission '" + restricted + "' is non-transferable and cannot be assigned via roles by non-admins");
            }
        }
        Set<String> callerPermissions = getCallerAuthorities(auth);
        if (!callerPermissions.containsAll(requestedRolePermissions)) {
            throw new AccessDeniedException("Cannot assign roles containing permissions you do not possess");
        }
    }

    private void enforceDirectPermissionGrantAllowed(User targetUser, Set<String> permissionCodesToGrant) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated()) {
            return;
        }
        if (isCallerAdmin(auth)) {
            return;
        }
        if (targetUser != null && targetUser.getEmail().equalsIgnoreCase(auth.getName())) {
            throw new AccessDeniedException("You cannot grant direct permissions to yourself");
        }
        Set<String> callerPermissions = getCallerAuthorities(auth);
        for (String code : permissionCodesToGrant) {
            if (NON_TRANSFERABLE_DELEGATION_PERMISSIONS.contains(code)) {
                throw new AccessDeniedException("Permission '" + code + "' is non-transferable and can only be granted by an administrator");
            }
            if (!callerPermissions.contains(code)) {
                throw new AccessDeniedException("Cannot grant permission '" + code + "' because you do not hold it");
            }
        }
    }

    private void enforceDirectPermissionRevokeAllowed(User targetUser, String permissionCode) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated()) {
            return;
        }
        if (isCallerAdmin(auth)) {
            return;
        }
        if (NON_TRANSFERABLE_DELEGATION_PERMISSIONS.contains(permissionCode)) {
            throw new AccessDeniedException("Only an administrator can revoke '" + permissionCode + "'");
        }
        Set<String> callerPermissions = getCallerAuthorities(auth);
        if (!callerPermissions.contains(permissionCode)) {
            throw new AccessDeniedException("Cannot revoke permission '" + permissionCode + "' because you do not hold it");
        }
    }

    private boolean isCallerAdmin(Authentication auth) {
        return auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .anyMatch("ROLE_ADMIN"::equals);
    }

    private Set<String> getCallerAuthorities(Authentication auth) {
        return auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toSet());
    }

    private Set<Role> resolveRolesBySlugs(Set<String> slugs) {
        Set<Role> roles = new HashSet<>();
        for (String slug : slugs) {
            Role role = roleRepository.findBySlug(slug.trim())
                    .orElseThrow(() -> new BadRequestException("Unknown role slug: " + slug));
            roles.add(role);
        }
        return roles;
    }

    private Set<Permission> resolvePermissionsByCodes(Set<String> codes) {
        Set<Permission> permissions = new HashSet<>();
        for (String code : codes) {
            Permission permission = permissionRepository.findByCode(code.trim())
                    .orElseThrow(() -> new BadRequestException("Unknown permission code: " + code));
            permissions.add(permission);
        }
        return permissions;
    }

    private UserResponse toResponse(User user) {
        Instant now = Instant.now();
        Set<String> roleSlugs = user.getRoles().stream()
                .map(Role::getSlug)
                .collect(Collectors.toCollection(TreeSet::new));

        Set<String> activeDirectCodes = rbacResolverService.resolveActiveDirectPermissionCodes(user, now);

        Map<String, UserPermissionGrant> grantMap = grantRepository.findAllByUserId(user.getId()).stream()
                .filter(g -> g.getPermission() != null && activeDirectCodes.contains(g.getPermission().getCode()))
                .collect(Collectors.toMap(g -> g.getPermission().getCode(), g -> g, (a, b) -> a));

        List<ActiveDirectGrantView> activeGrants = activeDirectCodes.stream()
                .map(code -> {
                    UserPermissionGrant g = grantMap.get(code);
                    return new ActiveDirectGrantView(
                            code,
                            g != null ? g.getGrantedByEmail() : null,
                            g != null ? g.getGrantedAt() : null,
                            g != null ? g.getExpiresAt() : null
                    );
                })
                .toList();

        Set<String> effectivePermissions = rbacResolverService.resolveEffectivePermissionsForUser(user);

        return new UserResponse(
                user.getId(),
                user.getEmail(),
                user.getDisplayName(),
                user.getStatus(),
                roleSlugs,
                activeDirectCodes,
                activeGrants,
                effectivePermissions,
                user.getCreatedAt(),
                user.getUpdatedAt()
        );
    }
}

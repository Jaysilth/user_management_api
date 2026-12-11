package com.example.rbac.service;

import com.example.rbac.entity.*;
import com.example.rbac.repository.RoleRepository;
import com.example.rbac.repository.UserPermissionGrantRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

@Service
public class RbacResolverService {

    private final RoleRepository roleRepository;
    private final UserPermissionGrantRepository grantRepository;

    public RbacResolverService(RoleRepository roleRepository, UserPermissionGrantRepository grantRepository) {
        this.roleRepository = roleRepository;
        this.grantRepository = grantRepository;
    }

    @Transactional(readOnly = true)
    public Set<String> resolveActiveDirectPermissionCodes(User user, Instant now) {
        if (user == null || user.getId() == null) {
            return Set.of();
        }

        List<UserPermissionGrant> grants = grantRepository.findAllByUserId(user.getId());
        Map<String, UserPermissionGrant> grantByCode = new HashMap<>();
        for (UserPermissionGrant g : grants) {
            if (g.getPermission() != null) {
                grantByCode.put(g.getPermission().getCode(), g);
            }
        }

        Set<String> activeDirect = new TreeSet<>();
        if (user.getDirectPermissions() != null) {
            for (Permission permission : user.getDirectPermissions()) {
                UserPermissionGrant grant = grantByCode.get(permission.getCode());
                if (grant != null && grant.isExpiredAt(now)) {
                    continue;
                }
                activeDirect.add(permission.getCode());
            }
        }

        return activeDirect;
    }

    @Transactional(readOnly = true)
    public Set<String> resolveEffectivePermissionsForUser(User user) {
        if (user.getStatus() != UserStatus.ACTIVE) {
            return Set.of();
        }

        Set<String> effectivePermissions = new TreeSet<>();

        if (!user.getRoles().isEmpty()) {
            effectivePermissions.addAll(resolveEffectivePermissionsForRoles(user.getRoles()));
        }

        effectivePermissions.addAll(resolveActiveDirectPermissionCodes(user, Instant.now()));

        return effectivePermissions;
    }

    @Transactional(readOnly = true)
    public Set<String> resolveEffectivePermissionsForRoles(Collection<Role> initialRoles) {
        Map<Long, Role> rolesById = roleRepository.findAllByOrderByIdAsc().stream()
            .collect(Collectors.toMap(Role::getId, r -> r));

        Set<Long> visitedRoleIds = new HashSet<>();
        Deque<Long> queue = new ArrayDeque<>();

        for (Role role : initialRoles) {
            if (role.getId() != null && visitedRoleIds.add(role.getId())) {
                queue.add(role.getId());
            }
        }

        Set<String> effectivePermissions = new TreeSet<>();
        while (!queue.isEmpty()) {
            Long currentId = queue.poll();
            Role current = rolesById.get(currentId);
            if (current == null) continue;

            for (Permission permission : current.getPermissions()) {
                effectivePermissions.add(permission.getCode());
            }

            for (Role parent : current.getParentRoles()) {
                if (parent.getId() != null && visitedRoleIds.add(parent.getId())) {
                    queue.add(parent.getId());
                }
            }
        }

        return effectivePermissions;
    }

    @Transactional(readOnly = true)
    public boolean wouldCreateCycle(Long targetRoleId, Collection<Role> candidateParents) {
        if (targetRoleId == null) return false;

        Map<Long, Role> rolesById = roleRepository.findAllByOrderByIdAsc().stream()
            .collect(Collectors.toMap(Role::getId, r -> r));

        Set<Long> visited = new HashSet<>();
        Deque<Long> queue = new ArrayDeque<>();

        for (Role parent : candidateParents) {
            if (Objects.equals(parent.getId(), targetRoleId)) {
                return true;
            }
            if (parent.getId() != null && visited.add(parent.getId())) {
                queue.add(parent.getId());
            }
        }

        while (!queue.isEmpty()) {
            Long currentId = queue.poll();
            Role current = rolesById.get(currentId);
            if (current == null) continue;

            for (Role ancestor : current.getParentRoles()) {
                if (Objects.equals(ancestor.getId(), targetRoleId)) {
                    return true;
                }
                if (ancestor.getId() != null && visited.add(ancestor.getId())) {
                    queue.add(ancestor.getId());
                }
            }
        }

        return false;
    }
}

package com.example.rbac.service;

import com.example.rbac.dto.RbacDtos.AuditLogResponse;
import com.example.rbac.entity.*;
import com.example.rbac.exception.BadRequestException;
import com.example.rbac.exception.ResourceNotFoundException;
import com.example.rbac.repository.PermissionRepository;
import com.example.rbac.repository.RbacAuditLogRepository;
import com.example.rbac.repository.RoleRepository;
import com.example.rbac.repository.UserPermissionGrantRepository;
import com.example.rbac.repository.UserRepository;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.*;

@Service
public class AuditService {

    private final RbacAuditLogRepository auditLogRepository;
    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PermissionRepository permissionRepository;
    private final UserPermissionGrantRepository grantRepository;

    public AuditService(
        RbacAuditLogRepository auditLogRepository,
        UserRepository userRepository,
        RoleRepository roleRepository,
        PermissionRepository permissionRepository,
        UserPermissionGrantRepository grantRepository
    ) {
        this.auditLogRepository = auditLogRepository;
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.permissionRepository = permissionRepository;
        this.grantRepository = grantRepository;
    }

    public String currentActorEmail() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth != null && auth.isAuthenticated() && auth.getName() != null) {
            return auth.getName();
        }
        return "system";
    }

    @Transactional
    public RbacAuditLog record(
        String actorEmail,
        User targetUser,
        AuditAction action,
        String detail,
        String previousState,
        String newState
    ) {
        RbacAuditLog logEntry = new RbacAuditLog(
            actorEmail,
            targetUser.getId(),
            targetUser.getEmail(),
            action,
            detail,
            previousState,
            newState
        );
        return auditLogRepository.save(logEntry);
    }

    @Transactional(readOnly = true)
    public List<AuditLogResponse> listLogs(String actorEmail, Long targetUserId) {
        List<RbacAuditLog> logs;
        if (actorEmail != null && !actorEmail.isBlank()) {
            logs = auditLogRepository.findByActorEmailIgnoreCaseOrderByIdDesc(actorEmail.trim());
        } else if (targetUserId != null) {
            logs = auditLogRepository.findByTargetUserIdOrderByIdDesc(targetUserId);
        } else {
            logs = auditLogRepository.findAllByOrderByIdDesc();
        }
        return logs.stream().map(this::toResponse).toList();
    }

    @Transactional
    public AuditLogResponse revertAuditLog(Long logId) {
        RbacAuditLog entry = auditLogRepository.findById(logId)
            .orElseThrow(() -> new ResourceNotFoundException("Audit log not found with id: " + logId));

        if (entry.isReverted()) {
            throw new BadRequestException("Audit log entry #" + logId + " has already been reverted");
        }

        User targetUser = userRepository.findWithAccessById(entry.getTargetUserId())
            .orElseThrow(() -> new ResourceNotFoundException("Target user not found with id: " + entry.getTargetUserId()));

        switch (entry.getAction()) {
            case DIRECT_PERMISSION_GRANTED -> {
                Set<String> codes = parseBracketedSet(entry.getDetail());
                for (String code : codes) {
                    targetUser.getDirectPermissions().removeIf(p -> p.getCode().equals(code));
                    grantRepository.deleteByUserIdAndPermissionCode(targetUser.getId(), code);
                }
                userRepository.save(targetUser);
            }
            case DIRECT_PERMISSION_REVOKED, DIRECT_PERMISSION_EXPIRED -> {
                Set<String> codes = parseBracketedSet(entry.getDetail());
                for (String code : codes) {
                    Permission perm = permissionRepository.findByCode(code)
                        .orElseThrow(() -> new BadRequestException("Permission no longer exists: " + code));
                    targetUser.getDirectPermissions().add(perm);
                }
                userRepository.save(targetUser);
            }
            case DIRECT_PERMISSIONS_REPLACED -> {
                Set<String> previousCodes = extractSetAfterPrefix(entry.getPreviousState(), "directPermissions=");
                Set<Permission> restored = new HashSet<>();
                for (String code : previousCodes) {
                    permissionRepository.findByCode(code).ifPresent(restored::add);
                }
                targetUser.getDirectPermissions().clear();
                targetUser.getDirectPermissions().addAll(restored);
                userRepository.save(targetUser);
            }
            case ROLES_ASSIGNED -> {
                Set<String> previousSlugs = extractSetAfterPrefix(entry.getPreviousState(), "roles=");
                Set<Role> restoredRoles = new HashSet<>();
                for (String slug : previousSlugs) {
                    roleRepository.findBySlug(slug).ifPresent(restoredRoles::add);
                }
                targetUser.getRoles().clear();
                targetUser.getRoles().addAll(restoredRoles);
                userRepository.save(targetUser);
            }
        }

        entry.setReverted(true);
        entry.setRevertedAt(Instant.now());
        entry.setRevertedBy(currentActorEmail());
        return toResponse(auditLogRepository.save(entry));
    }

    @Transactional
    public List<AuditLogResponse> revertAllByActor(String actorEmail) {
        if (actorEmail == null || actorEmail.isBlank()) {
            throw new BadRequestException("actorEmail is required");
        }
        List<RbacAuditLog> logs = auditLogRepository.findByActorEmailIgnoreCaseOrderByIdDesc(actorEmail.trim());
        List<RbacAuditLog> chronological = new ArrayList<>(logs);
        chronological.sort(Comparator.comparing(RbacAuditLog::getId));

        List<AuditLogResponse> reverted = new ArrayList<>();
        for (RbacAuditLog item : chronological) {
            if (!item.isReverted()) {
                reverted.add(revertAuditLog(item.getId()));
            }
        }
        return reverted;
    }

    private Set<String> extractSetAfterPrefix(String raw, String prefix) {
        if (raw == null) return Set.of();
        int idx = raw.indexOf(prefix);
        if (idx < 0) return parseBracketedSet(raw);
        return parseBracketedSet(raw.substring(idx + prefix.length()));
    }

    private Set<String> parseBracketedSet(String raw) {
        if (raw == null) return Set.of();
        int start = raw.indexOf('[');
        int end = raw.indexOf(']', start + 1);
        if (start < 0 || end <= start + 1) return Set.of();
        String inner = raw.substring(start + 1, end).trim();
        if (inner.isEmpty()) return Set.of();
        Set<String> result = new LinkedHashSet<>();
        for (String part : inner.split(",")) {
            String trimmed = part.trim();
            if (!trimmed.isEmpty()) {
                result.add(trimmed);
            }
        }
        return result;
    }

    private AuditLogResponse toResponse(RbacAuditLog l) {
        return new AuditLogResponse(
            l.getId(),
            l.getOccurredAt(),
            l.getActorEmail(),
            l.getTargetUserId(),
            l.getTargetEmail(),
            l.getAction(),
            l.getDetail(),
            l.getPreviousState(),
            l.getNewState(),
            l.isReverted(),
            l.getRevertedAt(),
            l.getRevertedBy()
        );
    }
}

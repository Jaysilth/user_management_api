package com.example.rbac.service;

import com.example.rbac.entity.*;
import com.example.rbac.repository.UserPermissionGrantRepository;
import com.example.rbac.repository.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

@Service
public class PermissionExpirationService {

    private static final Logger log = LoggerFactory.getLogger(PermissionExpirationService.class);

    private final UserPermissionGrantRepository grantRepository;
    private final UserRepository userRepository;
    private final AuditService auditService;

    public PermissionExpirationService(
        UserPermissionGrantRepository grantRepository,
        UserRepository userRepository,
        AuditService auditService
    ) {
        this.grantRepository = grantRepository;
        this.userRepository = userRepository;
        this.auditService = auditService;
    }

    @Scheduled(fixedDelay = 15000L)
    @Transactional
    public void expireDueGrantsScheduled() {
        purgeExpiredGrants(Instant.now());
    }

    @Transactional
    public int purgeExpiredGrants(Instant now) {
        List<UserPermissionGrant> expiredGrants = grantRepository.findAllByExpiresAtNotNullAndExpiresAtLessThanEqual(now);
        if (expiredGrants.isEmpty()) {
            return 0;
        }

        int count = 0;
        for (UserPermissionGrant grant : expiredGrants) {
            User user = userRepository.findWithAccessById(grant.getUser().getId()).orElse(null);
            if (user == null) {
                grantRepository.delete(grant);
                continue;
            }

            Set<String> prevDirect = user.getDirectPermissions().stream()
                .map(Permission::getCode)
                .collect(Collectors.toCollection(TreeSet::new));

            String permCode = grant.getPermission().getCode();
            user.getDirectPermissions().removeIf(p -> p.getCode().equals(permCode));
            userRepository.save(user);
            grantRepository.delete(grant);

            Set<String> newDirect = user.getDirectPermissions().stream()
                .map(Permission::getCode)
                .collect(Collectors.toCollection(TreeSet::new));

            auditService.record(
                "system:expiration",
                user,
                AuditAction.DIRECT_PERMISSION_EXPIRED,
                "Expired direct permission '" + permCode + "' (expiresAt=" + grant.getExpiresAt() + ")",
                "directPermissions=" + prevDirect,
                "directPermissions=" + newDirect
            );
            log.info("Expired direct permission '{}' for user '{}' (expiresAt={})", permCode, user.getEmail(), grant.getExpiresAt());
            count++;
        }

        return count;
    }
}

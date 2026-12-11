package com.example.rbac;

import com.example.rbac.exception.SensitivePermissionConfirmationException;
import com.example.rbac.repository.UserRepository;
import com.example.rbac.service.AuditService;
import com.example.rbac.service.PermissionExpirationService;
import com.example.rbac.service.RbacResolverService;
import com.example.rbac.service.UserService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@SpringBootTest
class RbacUserManagementApplicationTests {

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private RbacResolverService rbacResolverService;

    @Autowired
    private UserService userService;

    @Autowired
    private PermissionExpirationService expirationService;

    @Autowired
    private AuditService auditService;

    @Test
    @Transactional(readOnly = true)
    void adminInheritsPermissionsAcrossRoleHierarchy() {
        var admin = userRepository.findByEmailIgnoreCase("admin@example.com").orElseThrow();
        Set<String> effectivePermissions = rbacResolverService.resolveEffectivePermissionsForUser(admin);

        assertThat(effectivePermissions).containsExactlyInAnyOrder(
            "users:read",
            "users:create",
            "users:update",
            "users:delete",
            "roles:read",
            "roles:assign",
            "roles:manage",
            "ceo_room:enter"
        );
    }

    @Test
    @Transactional
    void highSeverityPermissionWarnsUnlessConfirmedThenGrantsWithAuditAndTimer() {
        var viewer = userRepository.findByEmailIgnoreCase("viewer@example.com").orElseThrow();

        // Without confirmSensitive=true, granting users:delete / roles:manage / roles:assign raises a warning
        assertThatThrownBy(() -> userService.grantDirectPermission(viewer.getId(), "users:delete", 15L, null))
            .isInstanceOf(SensitivePermissionConfirmationException.class)
            .satisfies(ex -> {
                var spEx = (SensitivePermissionConfirmationException) ex;
                assertThat(spEx.getSensitivePermissions()).containsExactly("users:delete");
                assertThat(spEx.getMessage()).contains("high-severity");
            });

        // With confirmSensitive=true, grant succeeds with timer and is audited
        var granted = userService.grantDirectPermission(viewer.getId(), "users:delete", 15L, true);
        assertThat(granted.effectivePermissions()).contains("users:delete");
        assertThat(granted.activeDirectGrants()).anyMatch(g -> "users:delete".equals(g.permissionCode()) && g.expiresAt() != null);

        var logs = auditService.listLogs(null, viewer.getId());
        assertThat(logs).anyMatch(l -> l.detail() != null && l.detail().contains("users:delete"));
    }

    @Test
    @Transactional
    void timedGrantExpiresAfter15Minutes() {
        var viewer = userRepository.findByEmailIgnoreCase("viewer@example.com").orElseThrow();

        userService.grantDirectPermission(viewer.getId(), "ceo_room:enter", 15L, false);
        int purged = expirationService.purgeExpiredGrants(Instant.now().plus(16, ChronoUnit.MINUTES));
        assertThat(purged).isEqualTo(1);

        var refreshed = userRepository.findWithAccessById(viewer.getId()).orElseThrow();
        assertThat(rbacResolverService.resolveEffectivePermissionsForUser(refreshed))
            .doesNotContain("ceo_room:enter");
    }
}

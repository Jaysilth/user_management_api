package com.example.rbac.config;

import com.example.rbac.entity.Permission;
import com.example.rbac.entity.Role;
import com.example.rbac.entity.User;
import com.example.rbac.entity.UserStatus;
import com.example.rbac.repository.PermissionRepository;
import com.example.rbac.repository.RoleRepository;
import com.example.rbac.repository.UserRepository;
import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;

@Component
public class DataSeeder implements CommandLineRunner {

    private final PermissionRepository permissionRepository;
    private final RoleRepository roleRepository;
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public DataSeeder(
        PermissionRepository permissionRepository,
        RoleRepository roleRepository,
        UserRepository userRepository,
        PasswordEncoder passwordEncoder
    ) {
        this.permissionRepository = permissionRepository;
        this.roleRepository = roleRepository;
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    @Transactional
    public void run(String... args) {
        if (roleRepository.count() > 0) {
            return;
        }

        Map<String, Permission> perms = new HashMap<>();
        perms.put("users:read",       savePerm("users:read", "users", "read", "View user accounts"));
        perms.put("users:create",     savePerm("users:create", "users", "create", "Create new user accounts"));
        perms.put("users:update",     savePerm("users:update", "users", "update", "Update user details and status"));
        perms.put("users:delete",     savePerm("users:delete", "users", "delete", "Delete user accounts"));
        perms.put("roles:read",       savePerm("roles:read", "roles", "read", "View roles and permissions"));
        perms.put("roles:assign",     savePerm("roles:assign", "roles", "assign", "Assign roles and direct permissions to users"));
        perms.put("roles:manage",     savePerm("roles:manage", "roles", "manage", "Create/edit roles, permissions, and hierarchy"));
        perms.put("ceo_room:enter",   savePerm("ceo_room:enter", "ceo_room", "enter", "Restricted permission to enter the CEO's room"));

        Role viewer = new Role("viewer", "Viewer", "Read-only access to users and roles", true);
        viewer.setPermissions(Set.of(perms.get("users:read"), perms.get("roles:read")));
        viewer = roleRepository.save(viewer);

        Role userManager = new Role("user_manager", "User Manager", "Manages users and assigns roles/permissions", true);
        userManager.setPermissions(Set.of(perms.get("users:create"), perms.get("users:update"), perms.get("roles:assign")));
        userManager.setParentRoles(Set.of(viewer));
        userManager = roleRepository.save(userManager);

        Role admin = new Role("admin", "Administrator", "Full administrative privileges including CEO room access", true);
        admin.setPermissions(Set.of(perms.get("users:delete"), perms.get("roles:manage"), perms.get("ceo_room:enter")));
        admin.setParentRoles(Set.of(userManager));
        admin = roleRepository.save(admin);

        User alice = new User("admin@example.com", "Alice CEO / Admin", passwordEncoder.encode("Admin123!"), UserStatus.ACTIVE);
        alice.setRoles(Set.of(admin));
        userRepository.save(alice);

        User bob = new User("manager@example.com", "Bob Manager", passwordEncoder.encode("Manager123!"), UserStatus.ACTIVE);
        bob.setRoles(Set.of(userManager));
        userRepository.save(bob);

        User carol = new User("viewer@example.com", "Carol Viewer", passwordEncoder.encode("Viewer123!"), UserStatus.ACTIVE);
        carol.setRoles(Set.of(viewer));
        userRepository.save(carol);

        User dana = new User("receptionist@example.com", "Dana Receptionist", passwordEncoder.encode("Reception123!"), UserStatus.ACTIVE);
        dana.setRoles(Set.of(viewer));
        userRepository.save(dana);
    }

    private Permission savePerm(String code, String resource, String action, String description) {
        return permissionRepository.save(new Permission(code, resource, action, description));
    }
}

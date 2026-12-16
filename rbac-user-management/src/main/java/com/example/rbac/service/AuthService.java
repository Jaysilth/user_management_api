package com.example.rbac.service;

import com.example.rbac.dto.AuthDtos.*;
import com.example.rbac.entity.Role;
import com.example.rbac.entity.User;
import com.example.rbac.entity.UserStatus;
import com.example.rbac.exception.BadRequestException;
import com.example.rbac.repository.RoleRepository;
import com.example.rbac.repository.UserRepository;
import com.example.rbac.security.JwtService;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

@Service
public class AuthService {

    private final AuthenticationManager authenticationManager;
    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final RbacResolverService rbacResolverService;

    public AuthService(
            AuthenticationManager authenticationManager,
            UserRepository userRepository,
            RoleRepository roleRepository,
            PasswordEncoder passwordEncoder,
            JwtService jwtService,
            RbacResolverService rbacResolverService
    ) {
        this.authenticationManager = authenticationManager;
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.rbacResolverService = rbacResolverService;
    }

    @Transactional
    public AuthResponse register(RegisterRequest request) {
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

        roleRepository.findBySlug("member")
                .or(() -> roleRepository.findBySlug("viewer"))
                .ifPresent(defaultRole -> user.setRoles(Set.of(defaultRole)));
        User saved = userRepository.save(user);

        return buildAuthResponse(saved);
    }

    @Transactional(readOnly = true)
    public AuthResponse login(LoginRequest request) {
        String normalizedEmail = request.email().trim().toLowerCase();
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(normalizedEmail, request.password())
        );

        User user = userRepository.findByEmailIgnoreCase(normalizedEmail)
                .orElseThrow(() -> new BadRequestException("User not found: " + normalizedEmail));

        return buildAuthResponse(user);
    }

    private AuthResponse buildAuthResponse(User user) {
        String token = jwtService.generateToken(user.getId(), user.getEmail());
        Set<String> roleSlugs = user.getRoles().stream()
                .map(Role::getSlug)
                .collect(Collectors.toCollection(TreeSet::new));
        Set<String> directPermissions = rbacResolverService.resolveActiveDirectPermissionCodes(user, Instant.now());
        Set<String> effectivePermissions = rbacResolverService.resolveEffectivePermissionsForUser(user);

        return new AuthResponse(
                token,
                "Bearer",
                user.getId(),
                user.getEmail(),
                user.getDisplayName(),
                roleSlugs,
                directPermissions,
                effectivePermissions
        );
    }
}

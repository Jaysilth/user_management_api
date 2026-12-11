package com.example.rbac.security;

import com.example.rbac.entity.User;
import com.example.rbac.entity.UserStatus;
import com.example.rbac.repository.UserRepository;
import com.example.rbac.service.RbacResolverService;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.HashSet;
import java.util.Set;

@Service
public class CustomUserDetailsService implements UserDetailsService {

    private final UserRepository userRepository;
    private final RbacResolverService rbacResolverService;

    public CustomUserDetailsService(UserRepository userRepository, RbacResolverService rbacResolverService) {
        this.userRepository = userRepository;
        this.rbacResolverService = rbacResolverService;
    }

    @Override
    @Transactional(readOnly = true)
    public UserDetails loadUserByUsername(String email) throws UsernameNotFoundException {
        User user = userRepository.findByEmailIgnoreCase(email)
            .orElseThrow(() -> new UsernameNotFoundException("User not found: " + email));

        Set<GrantedAuthority> authorities = new HashSet<>();

        user.getRoles().forEach(role ->
            authorities.add(new SimpleGrantedAuthority("ROLE_" + role.getSlug().toUpperCase()))
        );

        Set<String> effectivePermissions = rbacResolverService.resolveEffectivePermissionsForUser(user);
        effectivePermissions.forEach(code -> authorities.add(new SimpleGrantedAuthority(code)));

        boolean enabled = user.getStatus() == UserStatus.ACTIVE;

        return org.springframework.security.core.userdetails.User.builder()
            .username(user.getEmail())
            .password(user.getPasswordHash())
            .disabled(!enabled)
            .accountLocked(user.getStatus() == UserStatus.SUSPENDED)
            .authorities(authorities)
            .build();
    }
}

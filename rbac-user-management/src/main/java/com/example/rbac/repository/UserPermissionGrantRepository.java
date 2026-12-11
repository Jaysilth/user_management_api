package com.example.rbac.repository;

import com.example.rbac.entity.UserPermissionGrant;
import org.springframework.data.jpa.repository.JpaRepository;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

public interface UserPermissionGrantRepository extends JpaRepository<UserPermissionGrant, Long> {

    List<UserPermissionGrant> findAllByUserId(Long userId);

    Optional<UserPermissionGrant> findByUserIdAndPermissionCode(Long userId, String code);

    void deleteByUserIdAndPermissionCode(Long userId, String code);

    List<UserPermissionGrant> findAllByExpiresAtNotNullAndExpiresAtLessThanEqual(Instant cutoff);
}

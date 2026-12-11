package com.example.rbac.repository;

import com.example.rbac.entity.Role;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface RoleRepository extends JpaRepository<Role, Long> {

    @EntityGraph(attributePaths = {"permissions", "parentRoles"})
    Optional<Role> findWithDetailsById(Long id);

    @EntityGraph(attributePaths = {"permissions", "parentRoles"})
    Optional<Role> findBySlug(String slug);

    @EntityGraph(attributePaths = {"permissions", "parentRoles"})
    List<Role> findAllByOrderByIdAsc();

    boolean existsBySlug(String slug);
}

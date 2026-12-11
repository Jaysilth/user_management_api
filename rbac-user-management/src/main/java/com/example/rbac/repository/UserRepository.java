package com.example.rbac.repository;

import com.example.rbac.entity.User;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface UserRepository extends JpaRepository<User, Long> {

    @EntityGraph(attributePaths = {"roles", "directPermissions"})
    Optional<User> findByEmailIgnoreCase(String email);

    @EntityGraph(attributePaths = {"roles", "directPermissions"})
    Optional<User> findWithAccessById(Long id);

    @EntityGraph(attributePaths = {"roles", "directPermissions"})
    List<User> findAllByOrderByIdAsc();

    boolean existsByEmailIgnoreCase(String email);
}

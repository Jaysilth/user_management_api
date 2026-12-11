package com.example.rbac.repository;

import com.example.rbac.entity.RbacAuditLog;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface RbacAuditLogRepository extends JpaRepository<RbacAuditLog, Long> {

    List<RbacAuditLog> findAllByOrderByIdDesc();

    List<RbacAuditLog> findByActorEmailIgnoreCaseOrderByIdDesc(String actorEmail);

    List<RbacAuditLog> findByTargetUserIdOrderByIdDesc(Long targetUserId);
}

package com.example.rbac.controller;

import com.example.rbac.dto.RbacDtos.AuditLogResponse;
import com.example.rbac.service.AuditService;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/audit")
public class AuditController {

    private final AuditService auditService;

    public AuditController(AuditService auditService) {
        this.auditService = auditService;
    }

    @GetMapping("/logs")
    @PreAuthorize("hasRole('ADMIN')")
    public List<AuditLogResponse> listLogs(
        @RequestParam(required = false) String actorEmail,
        @RequestParam(required = false) Long targetUserId
    ) {
        return auditService.listLogs(actorEmail, targetUserId);
    }

    @PostMapping("/logs/{logId}/revert")
    @PreAuthorize("hasRole('ADMIN')")
    public AuditLogResponse revertEntry(@PathVariable Long logId) {
        return auditService.revertAuditLog(logId);
    }

    @PostMapping("/revert-by-actor")
    @PreAuthorize("hasRole('ADMIN')")
    public List<AuditLogResponse> revertByActor(@RequestParam String actorEmail) {
        return auditService.revertAllByActor(actorEmail);
    }
}

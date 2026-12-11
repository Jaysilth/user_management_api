package com.example.rbac.entity;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "rbac_audit_logs")
public class RbacAuditLog {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "occurred_at", nullable = false, updatable = false)
    private Instant occurredAt;

    @Column(name = "actor_email", nullable = false, length = 255)
    private String actorEmail;

    @Column(name = "target_user_id", nullable = false)
    private Long targetUserId;

    @Column(name = "target_email", nullable = false, length = 255)
    private String targetEmail;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 60)
    private AuditAction action;

    @Column(length = 500)
    private String detail;

    @Column(name = "previous_state", columnDefinition = "TEXT")
    private String previousState;

    @Column(name = "new_state", columnDefinition = "TEXT")
    private String newState;

    @Column(nullable = false)
    private boolean reverted = false;

    @Column(name = "reverted_at")
    private Instant revertedAt;

    @Column(name = "reverted_by", length = 255)
    private String revertedBy;

    public RbacAuditLog() {}

    public RbacAuditLog(
        String actorEmail,
        Long targetUserId,
        String targetEmail,
        AuditAction action,
        String detail,
        String previousState,
        String newState
    ) {
        this.actorEmail = actorEmail;
        this.targetUserId = targetUserId;
        this.targetEmail = targetEmail;
        this.action = action;
        this.detail = detail;
        this.previousState = previousState;
        this.newState = newState;
    }

    @PrePersist
    void onCreate() {
        if (this.occurredAt == null) {
            this.occurredAt = Instant.now();
        }
    }

    public Long getId() { return id; }
    public Instant getOccurredAt() { return occurredAt; }
    public String getActorEmail() { return actorEmail; }
    public Long getTargetUserId() { return targetUserId; }
    public String getTargetEmail() { return targetEmail; }
    public AuditAction getAction() { return action; }
    public String getDetail() { return detail; }
    public String getPreviousState() { return previousState; }
    public String getNewState() { return newState; }
    public boolean isReverted() { return reverted; }
    public void setReverted(boolean reverted) { this.reverted = reverted; }
    public Instant getRevertedAt() { return revertedAt; }
    public void setRevertedAt(Instant revertedAt) { this.revertedAt = revertedAt; }
    public String getRevertedBy() { return revertedBy; }
    public void setRevertedBy(String revertedBy) { this.revertedBy = revertedBy; }
}

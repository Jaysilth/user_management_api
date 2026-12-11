package com.example.rbac.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.Objects;

@Entity
@Table(
    name = "user_permission_grants",
    uniqueConstraints = {
        @UniqueConstraint(name = "uq_user_permission_grant", columnNames = {"user_id", "permission_id"})
    }
)
public class UserPermissionGrant {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.EAGER, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    @ManyToOne(fetch = FetchType.EAGER, optional = false)
    @JoinColumn(name = "permission_id", nullable = false)
    private Permission permission;

    @Column(name = "granted_by_email", length = 255)
    private String grantedByEmail;

    @Column(name = "granted_at", nullable = false, updatable = false)
    private Instant grantedAt;

    @Column(name = "expires_at")
    private Instant expiresAt;

    public UserPermissionGrant() {}

    public UserPermissionGrant(User user, Permission permission, String grantedByEmail, Instant expiresAt) {
        this.user = user;
        this.permission = permission;
        this.grantedByEmail = grantedByEmail;
        this.expiresAt = expiresAt;
    }

    @PrePersist
    void onCreate() {
        if (this.grantedAt == null) {
            this.grantedAt = Instant.now();
        }
    }

    public boolean isExpiredAt(Instant now) {
        return expiresAt != null && !expiresAt.isAfter(now);
    }

    public Long getId() { return id; }
    public User getUser() { return user; }
    public void setUser(User user) { this.user = user; }
    public Permission getPermission() { return permission; }
    public void setPermission(Permission permission) { this.permission = permission; }
    public String getGrantedByEmail() { return grantedByEmail; }
    public void setGrantedByEmail(String grantedByEmail) { this.grantedByEmail = grantedByEmail; }
    public Instant getGrantedAt() { return grantedAt; }
    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof UserPermissionGrant that)) return false;
        return Objects.equals(user != null ? user.getId() : null, that.user != null ? that.user.getId() : null)
            && Objects.equals(permission != null ? permission.getCode() : null, that.permission != null ? that.permission.getCode() : null);
    }

    @Override
    public int hashCode() {
        return Objects.hash(user != null ? user.getId() : null, permission != null ? permission.getCode() : null);
    }
}

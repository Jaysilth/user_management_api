# User Management API with RBAC, Timed Direct Permissions, Sensitive Grant Warnings, Audit Trail & Admin Revert

Supports role-based/inherited permissions, timed direct per-user permissions (`durationMinutes` / `expiresAt`), explicit confirmation warnings (`confirmSensitive: true`) for high-severity permissions (`roles:manage`, `roles:assign`, `users:delete`), audit logging (`rbac_audit_logs`), and admin revert endpoints (`/api/audit/**`).

# RBAC User Management API

A Spring Boot REST API providing Role-Based Access Control (RBAC), role hierarchy inheritance, timed temporary direct permissions, explicit confirmation warnings for high-severity permissions, audit logging, and admin rollback/revert endpoints.

---

## Key Security & Access Control Features

* **Role-Based & Hierarchical Permissions:** Users inherit effective permissions through assigned roles and parent role hierarchies (`RbacResolverService`), while inactive/suspended/deactivated accounts resolve to no effective permissions[span_0](start_span)[span_0](end_span).
* **Timed Direct Permissions (`durationMinutes` / `expiresAt`):** Administrators can grant direct permissions with an optional expiration timer (`durationMinutes`), track active grants (`activeDirectGrants`), revoke grants early, or rely on scheduled/on-demand expiration (`PermissionExpirationService`)[span_1](start_span)[span_1](end_span)[span_2](start_span)[span_2](end_span)[span_3](start_span)[span_3](end_span).
* **Anti-Escalation & Non-Transferable Delegation:** Non-admin callers cannot modify their own roles, assign the `admin` role, grant/revoke/attach non-transferable permissions (`roles:assign`, `roles:manage`), or delegate permissions they do not possess[span_4](start_span)[span_4](end_span)[span_5](start_span)[span_5](end_span).
* **High-Severity Permission Confirmation Warning (`428 Precondition Required`):** Granting high-severity permissions (`roles:manage`, `roles:assign`, `users:delete`) via `POST /api/users/{id}/permissions`, `PUT /api/users/{id}/permissions`, or `POST /api/users` requires `"confirmSensitive": true`; otherwise the API returns a `428` warning (`SensitivePermissionConfirmationException` / `GlobalExceptionHandler`) listing the sensitive permissions and remediation steps[span_6](start_span)[span_6](end_span)[span_7](start_span)[span_7](end_span)[span_8](start_span)[span_8](end_span)[span_9](start_span)[span_9](end_span). Once confirmed, the user can perform the permitted action normally and changes are audited[span_10](start_span)[span_10](end_span)[span_11](start_span)[span_11](end_span).
* **Audit Trail & Admin Revert (`/api/audit/**`):** Permission and role changes (including expirations) are persisted in `rbac_audit_logs` (`AuditService`) and can be inspected or reverted by admins[span_12](start_span)[span_12](end_span)[span_13](start_span)[span_13](end_span)[span_14](start_span)[span_14](end_span).

---

## Project Structure

* `src/main/java/com/example/rbac/controller/` — REST endpoints for authentication (`AuthController`), users (`UserController`), roles/permissions (`RbacController`), and audit logs/reverts (`AuditController`)[span_15](start_span)[span_15](end_span)[span_16](start_span)[span_16](end_span)[span_17](start_span)[span_17](end_span)[span_18](start_span)[span_18](end_span).
* `src/main/java/com/example/rbac/service/` — Business logic for authentication (`AuthService`), users/grants (`UserService`), role/permission management (`RbacAdminService`), permission resolution (`RbacResolverService`), grant expiration (`PermissionExpirationService`), and audit/revert (`AuditService`)[span_19](start_span)[span_19](end_span)[span_20](start_span)[span_20](end_span)[span_21](start_span)[span_21](end_span)[span_22](start_span)[span_22](end_span)[span_23](start_span)[span_23](end_span)[span_24](start_span)[span_24](end_span).
* `src/main/java/com/example/rbac/entity/` & `repository/` — JPA entities (`User`, `Role`, `Permission`, `UserPermissionGrant`, `RbacAuditLog`, `AuditAction`, `UserStatus`) and Spring Data repositories[span_25](start_span)[span_25](end_span)[span_26](start_span)[span_26](end_span)[span_27](start_span)[span_27](end_span)[span_28](start_span)[span_28](end_span)[span_29](start_span)[span_29](end_span)[span_30](start_span)[span_30](end_span)[span_31](start_span)[span_31](end_span)[span_32](start_span)[span_32](end_span)[span_33](start_span)[span_33](end_span)[span_34](start_span)[span_34](end_span)[span_35](start_span)[span_35](end_span)[span_36](start_span)[span_36](end_span).
* `src/main/java/com/example/rbac/security/` — JWT generation/validation (`JwtService`), request authentication filter (`JwtAuthenticationFilter`), user authority loader (`CustomUserDetailsService`), and Spring Security filter chain (`SecurityConfig`)[span_37](start_span)[span_37](end_span)[span_38](start_span)[span_38](end_span)[span_39](start_span)[span_39](end_span)[span_40](start_span)[span_40](end_span).
* `src/main/java/com/example/rbac/exception/` — Custom exceptions (`BadRequestException`, `ResourceNotFoundException`, `SensitivePermissionConfirmationException`) and `GlobalExceptionHandler`[span_41](start_span)[span_41](end_span)[span_42](start_span)[span_42](end_span)[span_43](start_span)[span_43](end_span)[span_44](start_span)[span_44](end_span).
* `src/main/java/com/example/rbac/config/` — `DataSeeder` (initial permissions, roles, and demo users) and `OpenApiConfig` (Swagger/OpenAPI bearer auth configuration)[span_45](start_span)[span_45](end_span)[span_46](start_span)[span_46](end_span).
* `src/main/resources/` — `application.yml` (H2 default), `application-postgres.yml`, and `schema-postgres.sql`[span_47](start_span)[span_47](end_span)[span_48](start_span)[span_48](end_span)[span_49](start_span)[span_49](end_span).

---

## Seeded Demo Accounts

`DataSeeder` initializes default permissions (`users:read`, `users:create`, `users:update`, `users:delete`, `roles:read`, `roles:assign`, `roles:manage`, `ceo_room:enter`), roles (`viewer`, `user_manager`, `admin`), and sample users[span_50](start_span)[span_50](end_span):

| Email | Password | Initial Role |
| :--- | :--- | :--- |
| `admin@example.com` | `Admin123!` | `admin`[span_51](start_span)[span_51](end_span) |
| `manager@example.com` | `Manager123!` | `user_manager`[span_52](start_span)[span_52](end_span) |
| `viewer@example.com` | `Viewer123!` | `viewer`[span_53](start_span)[span_53](end_span) |
| `receptionist@example.com` | `Reception123!` | `viewer`[span_54](start_span)[span_54](end_span) |

---

## Configuration & Running

* **Default (H2 in-memory):** Configured in `src/main/resources/application.yml` with H2 console at `/h2-console` and Swagger UI at `/swagger-ui.html`[span_55](start_span)[span_55](end_span).
* **PostgreSQL profile:** Activate the `postgres` Spring profile (`--spring.profiles.active=postgres`) and set `DB_URL`, `DB_USERNAME`, and `DB_PASSWORD` (see `src/main/resources/application-postgres.yml` and `src/main/resources/schema-postgres.sql`)[span_56](start_span)[span_56](end_span)[span_57](start_span)[span_57](end_span).
* **JWT secret:** Override `JWT_SECRET` (Base64-encoded 256-bit+ key) and `app.jwt.expiration-ms` in production rather than relying on the default demo key in `application.yml`[span_58](start_span)[span_58](end_span).

---

## API Endpoints Overview

* **Auth (`/api/auth`):**
    * `POST /api/auth/register` — Register a new user (assigned `viewer` role by default)[span_59](start_span)[span_59](end_span)
    * `POST /api/auth/login` — Authenticate and receive a JWT bearer token[span_60](start_span)[span_60](end_span)
    * `GET /api/auth/me` — Get current authenticated user profile and permissions[span_61](start_span)[span_61](end_span)
* **Users (`/api/users`):**
    * `GET /api/users`, `GET /api/users/{id}` — List or fetch users (`users:read`)[span_62](start_span)[span_62](end_span)
    * `POST /api/users` — Create user with optional roles, direct permissions, `durationMinutes`, and `confirmSensitive` (`users:create`)[span_63](start_span)[span_63](end_span)[span_64](start_span)[span_64](end_span)
    * `PATCH /api/users/{id}` — Update display name or `UserStatus` (`users:update`)[span_65](start_span)[span_65](end_span)[span_66](start_span)[span_66](end_span)
    * `PUT /api/users/{id}/roles` — Replace assigned roles (`roles:assign`)[span_67](start_span)[span_67](end_span)[span_68](start_span)[span_68](end_span)
    * `POST /api/users/{id}/permissions` — Grant a single direct permission with optional `durationMinutes` and `confirmSensitive` (`roles:assign`)[span_69](start_span)[span_69](end_span)[span_70](start_span)[span_70](end_span)
    * `PUT /api/users/{id}/permissions` — Replace direct permissions with optional `durationMinutes` and `confirmSensitive` (`roles:assign`)[span_71](start_span)[span_71](end_span)[span_72](start_span)[span_72](end_span)
    * `DELETE /api/users/{id}/permissions/{permissionCode}` — Revoke a direct permission (`roles:assign`)[span_73](start_span)[span_73](end_span)
    * `DELETE /api/users/{id}` — Delete a user (`users:delete`)[span_74](start_span)[span_74](end_span)
* **RBAC (`/api/rbac`):**
    * `GET /api/rbac/permissions`, `GET /api/rbac/roles`, `GET /api/rbac/roles/{id}` — Read permissions and roles (`roles:read`)[span_75](start_span)[span_75](end_span)
    * `POST /api/rbac/permissions`, `POST /api/rbac/roles`, `PUT /api/rbac/roles/{id}/permissions`, `PUT /api/rbac/roles/{id}/parents`, `DELETE /api/rbac/roles/{id}` — Manage permissions, roles, and hierarchy (`roles:manage`)[span_76](start_span)[span_76](end_span)
* **Audit (`ROLE_ADMIN` required, `/api/audit`):**
    * `GET /api/audit/logs` — List audit logs (optional `actorEmail` and `targetUserId` query params)[span_77](start_span)[span_77](end_span)
    * `POST /api/audit/logs/{logId}/revert` — Revert a specific audit log entry[span_78](start_span)[span_78](end_span)
    * `POST /api/audit/revert-by-actor` — Revert non-reverted audit log entries for a given `actorEmail`[span_79](start_span)[span_79](end_span)[span_80](start_span)[span_80](end_span)

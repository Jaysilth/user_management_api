# RBAC User Management API

A Spring Boot REST API providing Role-Based Access Control (RBAC), role hierarchy inheritance, timed temporary direct permissions, explicit confirmation warnings for high-severity permissions, audit logging, and admin rollback/revert endpoints.

---

## Key Security & Access Control Features

* **Role-Based & Hierarchical Permissions:** Users inherit effective permissions through assigned roles and parent role hierarchies (`RbacResolverService`), while inactive/suspended/deactivated accounts resolve to no effective permissions.
* **Timed Direct Permissions (`durationMinutes` / `expiresAt`):** Administrators can grant direct permissions with an optional expiration timer (`durationMinutes`), track active grants (`activeDirectGrants`), revoke grants early, or rely on scheduled/on-demand expiration (`PermissionExpirationService`).
* **Anti-Escalation & Non-Transferable Delegation:** Non-admin callers cannot modify their own roles, assign the `admin` role, grant/revoke/attach non-transferable permissions (`roles:assign`, `roles:manage`), or delegate permissions they do not possess.
* **High-Severity Permission Confirmation Warning (`428 Precondition Required`):** Granting high-severity permissions (`roles:manage`, `roles:assign`, `users:delete`) via `POST /api/users/{id}/permissions`, `PUT /api/users/{id}/permissions`, or `POST /api/users` requires `"confirmSensitive": true`; otherwise the API returns a `428` warning (`SensitivePermissionConfirmationException` / `GlobalExceptionHandler`) listing the sensitive permissions and remediation steps. Once confirmed, the user can perform the permitted action normally and changes are audited.
* **Audit Trail & Admin Revert (`/api/audit/**`):** Permission and role changes (including expirations) are persisted in `rbac_audit_logs` (`AuditService`) and can be inspected or reverted by admins.

---

## Project Structure

* `src/main/java/com/example/rbac/controller/` — REST endpoints for authentication (`AuthController`), users (`UserController`), roles/permissions (`RbacController`), and audit logs/reverts (`AuditController`).
* `src/main/java/com/example/rbac/service/` — Business logic for authentication (`AuthService`), users/grants (`UserService`), role/permission management (`RbacAdminService`), permission resolution (`RbacResolverService`), grant expiration (`PermissionExpirationService`), and audit/revert (`AuditService`).
* `src/main/java/com/example/rbac/entity/` & `repository/` — JPA entities (`User`, `Role`, `Permission`, `UserPermissionGrant`, `RbacAuditLog`, `AuditAction`, `UserStatus`) and Spring Data repositories.
* `src/main/java/com/example/rbac/security/` — JWT generation/validation (`JwtService`), request authentication filter (`JwtAuthenticationFilter`), user authority loader (`CustomUserDetailsService`), and Spring Security filter chain (`SecurityConfig`).
* `src/main/java/com/example/rbac/exception/` — Custom exceptions (`BadRequestException`, `ResourceNotFoundException`, `SensitivePermissionConfirmationException`) and `GlobalExceptionHandler`.
* `src/main/java/com/example/rbac/config/` — `DataSeeder` (initial permissions, roles, and demo users) and `OpenApiConfig` (Swagger/OpenAPI bearer auth configuration).
* `src/main/resources/` — `application.yml` (H2 default), `application-postgres.yml`, and `schema-postgres.sql`.

---

## Seeded Demo Accounts

`DataSeeder` initializes default permissions (`users:read`, `users:create`, `users:update`, `users:delete`, `roles:read`, `roles:assign`, `roles:manage`, `ceo_room:enter`), roles (`viewer`, `user_manager`, `admin`), and sample users:

| Email | Password | Initial Role |
| :--- | :--- | :--- |
| `admin@example.com` | `Admin123!` | `admin` |
| `manager@example.com` | `Manager123!` | `user_manager` |
| `viewer@example.com` | `Viewer123!` | `viewer` |
| `receptionist@example.com` | `Reception123!` | `viewer` |

---

## How to Start the Application

From the project root (`rbac-user-management`), you can run the service with Maven or your IDE:

* **H2 in-memory database (default):**
  ```bash
  mvn spring-boot:run
  ```
* **PostgreSQL profile:**
  ```bash
  mvn spring-boot:run -Dspring-boot.run.profiles=postgres
  ```
  *(Ensure `DB_URL`, `DB_USERNAME`, and `DB_PASSWORD` are configured in your environment.)*
* **Run automated tests:**
  ```bash
  mvn test
  ```
* **Run from an IDE:** Import `pom.xml` as a Maven project and run `RbacUserManagementApplication.java`.

Once started on port `8080`, Swagger UI is available at `http://localhost:8080/swagger-ui.html` and the H2 console is available at `http://localhost:8080/h2-console`.

---

## Configuration

* **JWT Secret:** Override `JWT_SECRET` (Base64-encoded 256-bit+ key) and `app.jwt.expiration-ms` in production environments rather than using the default demo secret in `application.yml`.
* **Database:** Switch between H2 (`application.yml`) and PostgreSQL (`application-postgres.yml` with `schema-postgres.sql`) using Spring profiles.

---

## API Endpoints Overview

* **Auth (`/api/auth`):**
    * `POST /api/auth/register` — Register a new user (assigned `viewer` role by default)
    * `POST /api/auth/login` — Authenticate and receive a JWT bearer token
    * `GET /api/auth/me` — Get current authenticated user profile and permissions
* **Users (`/api/users`):**
    * `GET /api/users`, `GET /api/users/{id}` — List or fetch users (`users:read`)
    * `POST /api/users` — Create user with optional roles, direct permissions, `durationMinutes`, and `confirmSensitive` (`users:create`)
    * `PATCH /api/users/{id}` — Update display name or `UserStatus` (`users:update`)
    * `PUT /api/users/{id}/roles` — Replace assigned roles (`roles:assign`)
    * `POST /api/users/{id}/permissions` — Grant a single direct permission with optional `durationMinutes` and `confirmSensitive` (`roles:assign`)
    * `PUT /api/users/{id}/permissions` — Replace direct permissions with optional `durationMinutes` and `confirmSensitive` (`roles:assign`)
    * `DELETE /api/users/{id}/permissions/{permissionCode}` — Revoke a direct permission (`roles:assign`)
    * `DELETE /api/users/{id}` — Delete a user (`users:delete`)
* **RBAC (`/api/rbac`):**
    * `GET /api/rbac/permissions`, `GET /api/rbac/roles`, `GET /api/rbac/roles/{id}` — Read permissions and roles (`roles:read`)
    * `POST /api/rbac/permissions`, `POST /api/rbac/roles`, `PUT /api/rbac/roles/{id}/permissions`, `PUT /api/rbac/roles/{id}/parents`, `DELETE /api/rbac/roles/{id}` — Manage permissions, roles, and hierarchy (`roles:manage`)
* **Audit (`ROLE_ADMIN` required, `/api/audit`):**
    * `GET /api/audit/logs` — List audit logs (optional `actorEmail` and `targetUserId` query params)
    * `POST /api/audit/logs/{logId}/revert` — Revert a specific audit log entry
    * `POST /api/audit/revert-by-actor` — Revert non-reverted audit log entries for a given `actorEmail`

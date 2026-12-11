package com.example.rbac.controller;

import com.example.rbac.dto.RbacDtos.*;
import com.example.rbac.service.RbacAdminService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/rbac")
public class RbacController {

    private final RbacAdminService rbacAdminService;

    public RbacController(RbacAdminService rbacAdminService) {
        this.rbacAdminService = rbacAdminService;
    }

    @GetMapping("/permissions")
    @PreAuthorize("hasAuthority('roles:read')")
    public List<PermissionResponse> listPermissions() {
        return rbacAdminService.listPermissions();
    }

    @PostMapping("/permissions")
    @ResponseStatus(HttpStatus.CREATED)
    @PreAuthorize("hasAuthority('roles:manage')")
    public PermissionResponse createPermission(@Valid @RequestBody CreatePermissionRequest request) {
        return rbacAdminService.createPermission(request);
    }

    @GetMapping("/roles")
    @PreAuthorize("hasAuthority('roles:read')")
    public List<RoleResponse> listRoles() {
        return rbacAdminService.listRoles();
    }

    @GetMapping("/roles/{id}")
    @PreAuthorize("hasAuthority('roles:read')")
    public RoleResponse getRole(@PathVariable Long id) {
        return rbacAdminService.getRole(id);
    }

    @PostMapping("/roles")
    @ResponseStatus(HttpStatus.CREATED)
    @PreAuthorize("hasAuthority('roles:manage')")
    public RoleResponse createRole(@Valid @RequestBody CreateRoleRequest request) {
        return rbacAdminService.createRole(request);
    }

    @PutMapping("/roles/{id}/permissions")
    @PreAuthorize("hasAuthority('roles:manage')")
    public RoleResponse updateRolePermissions(
        @PathVariable Long id,
        @Valid @RequestBody UpdateRolePermissionsRequest request
    ) {
        return rbacAdminService.setRolePermissions(id, request.permissionCodes());
    }

    @PutMapping("/roles/{id}/parents")
    @PreAuthorize("hasAuthority('roles:manage')")
    public RoleResponse updateRoleParents(
        @PathVariable Long id,
        @Valid @RequestBody UpdateRoleParentsRequest request
    ) {
        return rbacAdminService.setRoleParents(id, request.parentRoleSlugs());
    }

    @DeleteMapping("/roles/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @PreAuthorize("hasAuthority('roles:manage')")
    public void deleteRole(@PathVariable Long id) {
        rbacAdminService.deleteRole(id);
    }
}

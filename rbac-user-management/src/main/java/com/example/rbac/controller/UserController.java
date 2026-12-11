package com.example.rbac.controller;

import com.example.rbac.dto.UserDtos.*;
import com.example.rbac.service.UserService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/users")
public class UserController {

    private final UserService userService;

    public UserController(UserService userService) {
        this.userService = userService;
    }

    @GetMapping
    @PreAuthorize("hasAuthority('users:read')")
    public List<UserResponse> listUsers() {
        return userService.listUsers();
    }

    @GetMapping("/{id}")
    @PreAuthorize("hasAuthority('users:read')")
    public UserResponse getUser(@PathVariable Long id) {
        return userService.getUser(id);
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    @PreAuthorize("hasAuthority('users:create')")
    public UserResponse createUser(@Valid @RequestBody CreateUserRequest request) {
        return userService.createUser(request);
    }

    @PatchMapping("/{id}")
    @PreAuthorize("hasAuthority('users:update')")
    public UserResponse updateUser(@PathVariable Long id, @Valid @RequestBody UpdateUserRequest request) {
        return userService.updateUser(id, request);
    }

    @PutMapping("/{id}/roles")
    @PreAuthorize("hasAuthority('roles:assign')")
    public UserResponse assignRoles(@PathVariable Long id, @Valid @RequestBody AssignRolesRequest request) {
        return userService.assignRoles(id, request.roleSlugs());
    }

    @PostMapping("/{id}/permissions")
    @PreAuthorize("hasAuthority('roles:assign')")
    public UserResponse grantDirectPermission(@PathVariable Long id, @Valid @RequestBody GrantPermissionRequest request) {
        return userService.grantDirectPermission(id, request.permissionCode(), request.durationMinutes(), request.confirmSensitive());
    }

    @PutMapping("/{id}/permissions")
    @PreAuthorize("hasAuthority('roles:assign')")
    public UserResponse setDirectPermissions(@PathVariable Long id, @Valid @RequestBody UpdateUserPermissionsRequest request) {
        return userService.setDirectPermissions(id, request.permissionCodes(), request.durationMinutes(), request.confirmSensitive());
    }

    @DeleteMapping("/{id}/permissions/{permissionCode}")
    @PreAuthorize("hasAuthority('roles:assign')")
    public UserResponse revokeDirectPermission(@PathVariable Long id, @PathVariable String permissionCode) {
        return userService.revokeDirectPermission(id, permissionCode);
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @PreAuthorize("hasAuthority('users:delete')")
    public void deleteUser(@PathVariable Long id) {
        userService.deleteUser(id);
    }
}

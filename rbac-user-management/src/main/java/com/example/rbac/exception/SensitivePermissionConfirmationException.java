package com.example.rbac.exception;

import java.util.List;

public class SensitivePermissionConfirmationException extends RuntimeException {

    private final List<String> sensitivePermissions;
    private final String remediation;

    public SensitivePermissionConfirmationException(String message, List<String> sensitivePermissions, String remediation) {
        super(message);
        this.sensitivePermissions = List.copyOf(sensitivePermissions);
        this.remediation = remediation;
    }

    public List<String> getSensitivePermissions() {
        return sensitivePermissions;
    }

    public String getRemediation() {
        return remediation;
    }
}

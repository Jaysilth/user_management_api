package com.example.rbac.service;

import com.example.rbac.entity.User;
import com.example.rbac.entity.UserStatus;
import com.example.rbac.exception.AccountStatusException;
import org.springframework.stereotype.Service;

@Service
public class AuthStatusGuard {

    public void assertCanAuthenticate(User user) {
        if (user.getStatus() == UserStatus.SUSPENDED) {
            throw new AccountStatusException("Dear user, your account has been suspended, contact admin");
        }
        if (user.getStatus() == UserStatus.DEACTIVATED) {
            throw new AccountStatusException("Dear user, your account has been deactivated, contact admin");
        }
    }
}

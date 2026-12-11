package com.example.rbac;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class RbacUserManagementApplication {

    public static void main(String[] args) {
        SpringApplication.run(RbacUserManagementApplication.class, args);
    }
}

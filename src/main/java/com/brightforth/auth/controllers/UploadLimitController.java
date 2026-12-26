package com.brightforth.auth.controllers;

import com.brightforth.auth.services.Settings;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** The largest file people may post or send, for the app and the other services. It is one number and not a secret. */
@RestController
public class UploadLimitController {
    private final Settings settings;

    public UploadLimitController(Settings settings) {
        this.settings = settings;
    }

    @GetMapping("/api/v1/auth/upload-limit")
    public Map<String, Integer> limit() {
        return Map.of("maxMb", settings.number("uploads.max-mb"));
    }
}

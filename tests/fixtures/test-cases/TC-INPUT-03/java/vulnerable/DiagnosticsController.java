package com.example.shop;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Map;

import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class DiagnosticsController {
    @GetMapping("/ping")
    public String ping(@RequestParam String host) throws IOException {
        Process process = new ProcessBuilder("sh", "-c", "ping -c 1 " + host).start();
        return new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    }

    @PostMapping("/fees/preview")
    public Object previewFee(@RequestBody Map<String, String> body) {
        return new SpelExpressionParser().parseExpression(body.get("formula")).getValue(Map.of("amount", 100));
    }
}

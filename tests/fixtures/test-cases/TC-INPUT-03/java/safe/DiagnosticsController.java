package com.example.shop;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.regex.Pattern;

import org.springframework.expression.EvaluationContext;
import org.springframework.expression.Expression;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.SimpleEvaluationContext;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api")
public class DiagnosticsController {
    private static final Pattern IPV4 = Pattern.compile("^((25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1?\\d?\\d)$");
    private static final SpelExpressionParser PARSER = new SpelExpressionParser();
    private static final Map<String, Expression> FORMULAS = Map.of(
            "flat", PARSER.parseExpression("200"),
            "percent", PARSER.parseExpression("#amount * 2 / 100"));

    @GetMapping("/ping")
    public String ping(@RequestParam String host) throws IOException {
        if (!IPV4.matcher(host).matches()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
        Process process = new ProcessBuilder("ping", "-c", "1", host).start();
        return new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    }

    @PostMapping("/fees/preview")
    public Object previewFee(@RequestBody Map<String, String> body) {
        Expression formula = FORMULAS.get(body.get("formula"));
        if (formula == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
        EvaluationContext context = SimpleEvaluationContext.forReadOnlyDataBinding().build();
        context.setVariable("amount", 100);
        return formula.getValue(context);
    }
}

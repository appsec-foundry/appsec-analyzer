package com.example.shop;

import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.Serializable;
import java.util.List;

import javax.servlet.http.HttpServletRequest;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.jsontype.impl.LaissezFaireSubTypeValidator;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/orders")
public class OrderImportController {
    private final ObjectMapper mapper = new ObjectMapper();

    public OrderImportController() {
        mapper.activateDefaultTyping(LaissezFaireSubTypeValidator.instance, ObjectMapper.DefaultTyping.NON_FINAL);
    }

    @PostMapping(value = "/import", consumes = "application/x-java-serialized-object")
    public int importSerialized(HttpServletRequest request) throws IOException, ClassNotFoundException {
        try (ObjectInputStream input = new ObjectInputStream(request.getInputStream())) {
            List<?> orders = (List<?>) input.readObject();
            return orders.size();
        }
    }

    @PostMapping(value = "/import", consumes = "application/json")
    public int importJson(@RequestBody String body) throws IOException {
        return mapper.readValue(body, List.class).size();
    }

    public static class Order implements Serializable {
        public String sku;
        public int quantity;
    }
}

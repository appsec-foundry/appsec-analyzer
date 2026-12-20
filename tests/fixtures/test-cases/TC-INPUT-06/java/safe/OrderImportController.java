package com.example.shop;

import java.io.IOException;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.io.Serializable;
import java.util.List;

import javax.servlet.http.HttpServletRequest;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/orders")
public class OrderImportController {
    private static final ObjectInputFilter ORDERS_ONLY = ObjectInputFilter.Config.createFilter(
            "maxdepth=3;maxarray=1000;java.util.ArrayList;java.lang.Object;com.example.shop.OrderImportController$Order;java.lang.String;!*");
    private final ObjectMapper mapper = new ObjectMapper();

    @PostMapping(value = "/import", consumes = "application/x-java-serialized-object")
    public int importSerialized(HttpServletRequest request) throws IOException, ClassNotFoundException {
        try (ObjectInputStream input = new ObjectInputStream(request.getInputStream())) {
            input.setObjectInputFilter(ORDERS_ONLY);
            List<?> orders = (List<?>) input.readObject();
            return orders.size();
        }
    }

    @PostMapping(value = "/import", consumes = "application/json")
    public int importJson(@RequestBody String body) throws IOException {
        List<Order> orders = mapper.readValue(body, new TypeReference<List<Order>>() { });
        return orders.size();
    }

    public static class Order implements Serializable {
        public String sku;
        public int quantity;
    }
}

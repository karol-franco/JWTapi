package com.karol.Jwt_Api.security;

public class JwtTest {
    public static void main(String[] args) {
        JwtUtil jwtUtil = new JwtUtil();

        // 1. Generamos un token para un usuario ficticio
        String token = jwtUtil.generateToken("karol", "USER");



        System.out.println("🔑 Token generado:");
        System.out.println(token);

        // 2. Extraemos el username desde el token
        String username = jwtUtil.extractUsername(token);
        System.out.println("👤 Usuario extraído: " + username);

        // 3. Validamos si el token es correcto
        boolean isValid = jwtUtil.validateToken(token, "karol");
        System.out.println("✅ ¿Es válido el token?: " + isValid);
    }
}

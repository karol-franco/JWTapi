package com.karol.Jwt_Api.controller;

import com.karol.Jwt_Api.dto.LoginRequest;
import com.karol.Jwt_Api.dto.LoginResponse;
import com.karol.Jwt_Api.model.User;
import com.karol.Jwt_Api.repository.UserRepository;
import com.karol.Jwt_Api.security.JwtUtil;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping ("/api/auth")
public class AuthController {

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private JwtUtil jwtUtil;

    @PostMapping ("/register")
    public ResponseEntity<?> registerUser(@RequestBody User user){
        if (userRepository.existsByUsername(user.getUsername())){
            return ResponseEntity.badRequest().body("El usuario ya existe");
        }

        // Encriptacion de constraseñas

        user.setPassword(passwordEncoder.encode(user.getPassword()));
        userRepository.save(user);
        return ResponseEntity.ok("Usuario registrado con exito");
    }
    @PostMapping("/login")
    public ResponseEntity<?> loginUser(@RequestBody LoginRequest loginRequest){
        User user = userRepository.findByUsername(loginRequest.getUsername())
                .orElse(null);

        if (user == null) {
            return ResponseEntity.status(401).body("Usuario no encontrado");
        }

        if (!passwordEncoder.matches(loginRequest.getPassword(), user.getPassword())) {
            return ResponseEntity.status(401).body("Contraseña incorrecta");
        }

        String token = jwtUtil.generateToken(user.getUsername(), user.getRol());
        return ResponseEntity.ok(new LoginResponse(token));
    }
    @GetMapping("/me")
    public ResponseEntity<?> me(@RequestHeader("Authorization") String authHeader) {
        // 1. Extraer el token del header
        String token = authHeader.replace("Bearer ", "").trim();

        // 2. Validar y extraer el username
        String username = jwtUtil.extractUsername(token);

        if (username == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Token inválido");
        }

        // 3. Buscar usuario en BD
        return userRepository.findByUsername(username)
                .map(user -> {
                    user.setPassword(null); // Ocultamos la contraseña
                    return ResponseEntity.ok(user);
                })
                .orElse(ResponseEntity.status(HttpStatus.NOT_FOUND).build());
    }

}

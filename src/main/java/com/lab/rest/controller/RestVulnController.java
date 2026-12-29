package com.lab.rest.controller;

import com.lab.rest.dto.Dtos.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.io.*;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1")
public class RestVulnController {

    @Autowired
    private JdbcTemplate jdbcTemplate;

    // 1. SQL Injection (VULNERABLE)
    @GetMapping("/users")
    public ResponseEntity<List<Map<String, Object>>> getUser(@RequestParam String username) {
        String sql = "SELECT id, username, role FROM users WHERE username = '" + username + "'";
        return ResponseEntity.ok(jdbcTemplate.queryForList(sql));
    }

    // 2. Cross-Site Scripting (VULNERABLE)
    @GetMapping(value = "/greet", produces = MediaType.TEXT_HTML_VALUE)
    public ResponseEntity<String> greet(@RequestParam String name) {
        String html = "<html><body><h1>Hola, " + name + "</h1></body></html>";
        return ResponseEntity.ok(html);
    }

    // 3. Server-Side Request Forgery (VULNERABLE)
    @PostMapping("/fetch")
    public ResponseEntity<ApiMessage> fetchUrl(@RequestBody FetchRequest request) throws IOException {
        URL targetUrl = new URL(request.url());
        HttpURLConnection conn = (HttpURLConnection) targetUrl.openConnection();
        conn.setRequestMethod("GET");

        try (BufferedReader in = new BufferedReader(new InputStreamReader(conn.getInputStream()))) {
            StringBuilder content = new StringBuilder();
            String line;
            while ((line = in.readLine()) != null) {
                content.append(line);
            }
            return ResponseEntity.ok(new ApiMessage("OK", content.toString()));
        }
    }

    // Endpoint REST para obtener el token CSRF
    @GetMapping("/csrf-token")
    public ResponseEntity<Map<String, String>> getCsrfToken(CsrfToken token) {
        return ResponseEntity.ok(Map.of(
            "headerName", token.getHeaderName(),
            "token", token.getToken()
        ));
    }

    // 4. Cross-Site Request Forgery (CORREGIDO: Requiere token CSRF en cabecera + cookie SameSite=Strict)
    @PostMapping("/users/password")
    public ResponseEntity<ApiMessage> changePassword(@RequestBody PasswordChangeRequest request) {
        String sql = "UPDATE users SET password = ? WHERE username = ?";
        int rows = jdbcTemplate.update(sql, request.newPassword(), request.username());
        if (rows > 0) {
            return ResponseEntity.ok(new ApiMessage("OK", "Contraseña actualizada"));
        }
        return ResponseEntity.status(404).body(new ApiMessage("ERROR", "Usuario no encontrado"));
    }

    // 5. Path Traversal (CORREGIDO: Normalización canónica y validación dentro de /tmp/docs)
    @GetMapping("/files")
    public ResponseEntity<ApiMessage> readFile(@RequestParam String filename) throws IOException {
        if (filename == null || filename.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Nombre de archivo requerido");
        }

        Path basePath = Paths.get("/tmp/docs").toAbsolutePath().normalize();
        Path resolvedPath = basePath.resolve(filename).normalize();

        if (!resolvedPath.startsWith(basePath) || resolvedPath.equals(basePath)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Acceso denegado: ruta fuera del directorio permitido");
        }

        if (!Files.exists(resolvedPath) || !Files.isRegularFile(resolvedPath)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Archivo no encontrado");
        }

        return ResponseEntity.ok(new ApiMessage("OK", Files.readString(resolvedPath)));
    }

    // 6. OS Command Injection (VULNERABLE)
    @PostMapping("/network/ping")
    public ResponseEntity<ApiMessage> pingHost(@RequestBody PingRequest request) throws IOException {
        String os = System.getProperty("os.name").toLowerCase();
        ProcessBuilder pb;

        if (os.contains("win")) {
            pb = new ProcessBuilder("cmd.exe", "/c", "ping -n 1 " + request.host());
        } else {
            pb = new ProcessBuilder("sh", "-c", "ping -c 1 " + request.host());
        }

        Process process = pb.start();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
            StringBuilder output = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                output.append(line).append("\n");
            }
            return ResponseEntity.ok(new ApiMessage("OK", output.toString()));
        }
    }
}

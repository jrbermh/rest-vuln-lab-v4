package com.lab.rest.dto;

public class Dtos {
    public record FetchRequest(String url) {}
    public record PasswordChangeRequest(String username, String newPassword) {}
    public record PingRequest(String host) {}
    public record ApiMessage(String status, String detail) {}
}

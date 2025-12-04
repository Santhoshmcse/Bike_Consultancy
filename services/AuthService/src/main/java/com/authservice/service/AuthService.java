package com.authservice.service;

import com.authservice.dto.LoginRequest;
import com.authservice.dto.SignupRequest;
import com.authservice.utility.AuthResponse;

public interface AuthService {

	void signup(SignupRequest request);

	AuthResponse login(LoginRequest request);

}

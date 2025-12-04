package com.authservice.utility;

import java.security.Key;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import com.authservice.model.User;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;

@Service
public class JwtService {

	private final Key key;
	private final long expirationMillis;

	public JwtService(@Value("${jwt.secret}") String secret,
			@Value("${jwt.expiration-seconds}") long expirationSeconds) {
		this.key = Keys.hmacShaKeyFor(secret.getBytes());
		this.expirationMillis = expirationSeconds * 1000;
	}

	public String generateToken(User user) {
	    long now = System.currentTimeMillis();
	    Date issuedAt = new Date(now);
	    Date expiry = new Date(now + expirationMillis);

	    return Jwts.builder()
	            .setSubject(user.getEmail())          // sub = email
	            .claim("userId", user.getId())        // extra claim
	            .claim("role", user.getRole())        // extra claim
	            .setIssuedAt(issuedAt)
	            .setExpiration(expiry)
	            .signWith(key, SignatureAlgorithm.HS256)
	            .compact();
	}


	public String extractUsername(String token) {
		return extractClaim(token, Claims::getSubject);
	}

	public <T> T extractClaim(String token, Function<Claims, T> claimsResolver) {
		final Claims claims = extractAllClaims(token);
		return claimsResolver.apply(claims);
	}

	public Claims extractAllClaims(String token) {
		return Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token).getBody();
	}

	public boolean isTokenValid(String token, String expectedEmail) {
		final String username = extractUsername(token);
		Date expiration = extractClaim(token, Claims::getExpiration);
		return username.equals(expectedEmail) && expiration.after(new Date());
	}
}

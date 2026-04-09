package dev.ctlabs.starter.auth.infrastructure.security;

import dev.ctlabs.starter.auth.autoconfigure.AuthProperties;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;

/**
 * Filter that validates API Keys for non-user authenticated requests.
 * Provides ROLE_API_INTERNAL authority to valid requests.
 */
@RequiredArgsConstructor
public class ClientKeyAuthenticationFilter extends OncePerRequestFilter {

    private final AuthProperties authProperties;

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {

        AuthProperties.ApiKeyAuth config = authProperties.getApiKeyAuth();

        if (!config.isEnabled()) {
            filterChain.doFilter(request, response);
            return;
        }

        String requestKey = request.getHeader(config.getHeaderName());

        if (requestKey != null && config.getAuthorizedKeys().contains(requestKey)) {
            var authority = new SimpleGrantedAuthority("ROLE_API_INTERNAL");
            var authentication = new UsernamePasswordAuthenticationToken(
                    "api-key-client",
                    null,
                    List.of(authority)
            );
            
            SecurityContextHolder.getContext().setAuthentication(authentication);
        }

        filterChain.doFilter(request, response);
    }
}
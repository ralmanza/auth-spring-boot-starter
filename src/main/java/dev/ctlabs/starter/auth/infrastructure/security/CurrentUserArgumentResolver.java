package dev.ctlabs.starter.auth.infrastructure.security;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.MethodParameter;
import org.springframework.web.bind.support.WebDataBinderFactory;
import org.springframework.web.context.request.NativeWebRequest;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.method.support.ModelAndViewContainer;

import java.util.List;
import java.util.UUID;

@Slf4j
@RequiredArgsConstructor
public class CurrentUserArgumentResolver implements HandlerMethodArgumentResolver {

    private final JwtService jwtService;

    @Override
    public boolean supportsParameter(MethodParameter parameter) {
        return parameter.hasParameterAnnotation(CurrentUser.class) &&
                parameter.getParameterType().equals(AuthenticatedUser.class);
    }

    @Override
    public Object resolveArgument(MethodParameter parameter, ModelAndViewContainer mavContainer,
                                  NativeWebRequest webRequest, WebDataBinderFactory binderFactory) {
        String authHeader = webRequest.getHeader("Authorization");
        if (authHeader == null) {
            log.warn("CurrentUserArgumentResolver: Authorization header is missing");
            return null;
        }

        if (!authHeader.startsWith("Bearer ")) {
            log.warn("CurrentUserArgumentResolver: Authorization header does not start with 'Bearer '");
            return null;
        }

        String token = authHeader.substring(7);
        log.debug("CurrentUserArgumentResolver: Extracting user from token: {}", token);

        try {
            UUID userId = UUID.fromString(jwtService.extractClaim(token, claims -> claims.get("userId", String.class)));
            String subject = jwtService.extractSubject(token);
            List<String> roles = jwtService.extractClaim(token, claims -> (List<String>) claims.get("roles"));
            List<String> permissions = jwtService.extractClaim(token, claims -> (List<String>) claims.get("permissions"));

            log.info("CurrentUserArgumentResolver: Successfully resolved user: {}", userId);

            return new AuthenticatedUser(userId, subject, roles, permissions);
        } catch (Exception e) {
            log.error("CurrentUserArgumentResolver: Failed to resolve AuthenticatedUser from token. Error: {}", e.getMessage());
            return null;
        }
    }
}
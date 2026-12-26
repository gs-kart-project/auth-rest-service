package com.gskart.user.security;

import com.gskart.commons.security.ClaimNames;
import com.gskart.user.security.models.GSKartUserDetails;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;

/**
 * Adds the Email and Roles to the token claims before signing it. These are required by the resource servers to map them onto granted authorities.
 * ("roles":["Developer","Admin"])
 */
@Component
public class GskartTokenCustomizer implements OAuth2TokenCustomizer<JwtEncodingContext> {

    @Override
    public void customize(JwtEncodingContext context) {
        if (!OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType())) {
            return;
        }

        context.getJwsHeader().algorithm(AuthorizationServerConfig.SIGNING_ALGORITHM);

        Authentication principal = context.getPrincipal();
        if (!(principal.getPrincipal() instanceof GSKartUserDetails userDetails)) {
            // Client-only grants have no user, so no custom claims to add.
            return;
        }

        // Read from the Authentication rather than the user entity: on a refresh the principal has
        // been rehydrated from the authorization store, where the entity's role collection is not
        // persisted (see UserMixin).
        List<String> roles = principal.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toCollection(ArrayList::new));

        context.getClaims()
                .claim(ClaimNames.EMAIL, userDetails.getUserEntity().getEmail())
                .claim(ClaimNames.ROLES, roles);
    }
}

package com.gskart.user.security.jackson;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.gskart.user.entities.Role;

import java.util.Set;

/**
 * UserMixin ensure that the details required for the token alone are stored.
 *
 * Password Hash is ignored on both token issue and refresh.
 * Audit columns are ignored as those are not required in the token.
 */
@JsonIgnoreProperties(value = {"id", "createdBy", "createdOn", "modifiedBy", "modifiedOn"},
        ignoreUnknown = true)
@JsonAutoDetect(fieldVisibility = JsonAutoDetect.Visibility.ANY,
        getterVisibility = JsonAutoDetect.Visibility.NONE,
        isGetterVisibility = JsonAutoDetect.Visibility.NONE)
public abstract class UserMixin {

    @JsonIgnore
    private String password;

    /**
     * Roles are read from the Authentication's granted authorities instead (see GskartTokenCustomizer).
     */
    @JsonIgnore
    private Set<Role> roles;
}

package com.gskart.user.security.jackson;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

/** As audit columns are not required in the token, RoleMixin ignores those fields when details are stored */
@JsonIgnoreProperties(value = {"id", "createdBy", "createdOn", "modifiedBy", "modifiedOn"},
        ignoreUnknown = true)
@JsonAutoDetect(fieldVisibility = JsonAutoDetect.Visibility.ANY,
        getterVisibility = JsonAutoDetect.Visibility.NONE,
        isGetterVisibility = JsonAutoDetect.Visibility.NONE)
public abstract class RoleMixin {
}

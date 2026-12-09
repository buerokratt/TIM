package ee.eesti.authentication.configuration;

import ee.eesti.AbstractSpringBasedTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * API docs as served in the "dev" profile (see application-dev.properties). The docs endpoints must
 * be reachable without logging in, which SecurityConfiguration's permitAll list takes care of.
 */
@TestPropertySource(properties = {
        "springdoc.api-docs.enabled=true",
        "springdoc.swagger-ui.enabled=true"
})
class OpenApiConfigurationTest extends AbstractSpringBasedTest {

    @Autowired
    private MockMvc mvc;

    @Test
    void apiDocsDescribeTheJwtEndpoints() throws Exception {
        mvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith("application/json"))
                .andExpect(jsonPath("$.openapi").value(org.hamcrest.Matchers.startsWith("3.")))
                .andExpect(jsonPath("$.info.title").value("TIM - TARA Integration Module"))
                .andExpect(jsonPath("$.paths['/jwt/verification-key'].get.summary")
                        .value("Obtain the jwt verification key"))
                .andExpect(jsonPath("$.paths['/jwt/custom-jwt-generate']").exists())
                .andExpect(jsonPath("$.tags[?(@.name == 'jwt')]").exists())
                .andExpect(jsonPath("$.tags[?(@.name == 'customjwt')]").exists());
    }

    @Test
    void swaggerUiIsReachableWithoutLogin() throws Exception {
        mvc.perform(get("/swagger-ui.html"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/swagger-ui/index.html"));

        mvc.perform(get("/swagger-ui/index.html"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("swagger-ui")));
    }
}

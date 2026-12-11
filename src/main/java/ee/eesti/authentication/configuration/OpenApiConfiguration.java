package ee.eesti.authentication.configuration;

import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Info;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * API documentation metadata for springdoc-openapi.
 * <p>
 * Whether the docs are served at all is controlled by {@code springdoc.api-docs.enabled} and
 * {@code springdoc.swagger-ui.enabled}: off in application.properties, on in application-dev.properties
 * (same "dev profile only" behaviour as the former springfox SwaggerConfiguration).
 * When enabled: OpenAPI JSON at /v3/api-docs, Swagger UI at /swagger-ui.html.
 */
@Configuration
public class OpenApiConfiguration {

    @Bean
    public OpenAPI timOpenApi() {
        return new OpenAPI()
                .info(new Info()
                        .title("TIM - TARA Integration Module")
                        .description("JWT, session key and login (TARA / GovSSO) endpoints"));
    }
}

package ee.eesti.authentication.configuration;


import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.MediaType;
import org.springframework.http.converter.HttpMessageConverter;
import org.springframework.http.converter.json.MappingJackson2HttpMessageConverter;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import rig.commons.handlers.GenericHeaderLogHandler;
import rig.commons.handlers.LogHandler;

import java.util.List;

/**
 * Used to add rest controller handlers
 */
@Configuration
public class RestConfiguration implements WebMvcConfigurer {

    /**
     * generates unique ID for request and loads it to dynamic context
     */
    private final LogHandler handler = LogHandler.builder().build();

    @Value("${userIPLoggingPrefix:from ip}")
    private String loggingPrefix;
    @Value("${userIPHeaderName:x-forwarded-for}")
    private final String headerName = "";
    @Value("${userIPLoggingMDCkey:userIP}")
    private final String key = "userIP";

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        GenericHeaderLogHandler ipHeaderHandler = GenericHeaderLogHandler.builder().key(key).messagePrefix(loggingPrefix).headerName(headerName).build();
        registry.addInterceptor(ipHeaderHandler);
        registry.addInterceptor(handler);
    }

    // Boot 4 defaults to Jackson 3 for JSON responses; domain classes like UserInfo still use
    // Jackson 2 annotations (e.g. @JsonSerialize on DateToTimestampConverter), so a Jackson 2
    // converter has to be registered explicitly and take priority over Boot's default.
    @Bean
    public ObjectMapper objectMapper() {
        return new ObjectMapper();
    }

    @Override
    public void extendMessageConverters(List<HttpMessageConverter<?>> converters) {
        // Replace Boot 4's default Jackson 3 JSON converters with a Jackson 2 one, placed where
        // Spring's own JSON converter (the last JSON-capable one in the list) was. That keeps it:
        //  - after the String/byte-array converters, so plain-String responses (e.g. JwtController's
        //    PEM key download) are not JSON-quoted;
        //  - before the other object-writing converters, e.g. the Jackson YAML converter Spring
        //    registers when jackson-dataformat-yaml is on the classpath (springdoc brings it in) -
        //    appending at the very end let that one win and serialize POJOs as application/yaml.
        // (Spring Data's ProjectingJacksonHttpMessageConverter sits at index 0, which is why the
        // *last* JSON converter is used as the anchor, not the first.)
        int insertAt = -1;
        int jsonConvertersBefore = 0;
        for (int i = 0; i < converters.size(); i++) {
            if (isJson(converters.get(i))) {
                insertAt = i - jsonConvertersBefore;
                jsonConvertersBefore++;
            }
        }
        converters.removeIf(RestConfiguration::isJson);
        MappingJackson2HttpMessageConverter jackson2 = new MappingJackson2HttpMessageConverter(objectMapper());
        if (insertAt >= 0) {
            converters.add(insertAt, jackson2);
        } else {
            converters.add(jackson2);
        }
    }

    private static boolean isJson(HttpMessageConverter<?> converter) {
        return converter.getSupportedMediaTypes().contains(MediaType.APPLICATION_JSON);
    }
}

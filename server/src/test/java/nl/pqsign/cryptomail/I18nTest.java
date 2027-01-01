package nl.pqsign.cryptomail;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Locale;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.MessageSource;

@SpringBootTest
class I18nTest extends PostgresTestBase {

    @Autowired
    MessageSource messages;

    @Test
    void allFiveLanguagesResolve() {
        for (Locale locale : new Locale[]{Locale.ENGLISH, Locale.FRANCE, Locale.GERMANY,
                Locale.forLanguageTag("nl"), Locale.forLanguageTag("es")}) {
            String value = messages.getMessage("common.reportAbuse", null, locale);
            assertThat(value).isNotBlank();
            String login = messages.getMessage("auth.login", null, locale);
            assertThat(login).isNotBlank();
        }
    }

    @Test
    void translationsDifferPerLanguage() {
        String en = messages.getMessage("common.reportAbuse", null, Locale.ENGLISH);
        String nl = messages.getMessage("common.reportAbuse", null, Locale.forLanguageTag("nl"));
        String de = messages.getMessage("common.reportAbuse", null, Locale.GERMANY);
        assertThat(nl).isNotEqualTo(en);
        assertThat(de).isNotEqualTo(en);
    }
}

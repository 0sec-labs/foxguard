import com.esotericsoftware.kryo.Kryo;
import java.io.InputStream;
import java.io.PrintWriter;
import javax.servlet.jsp.JspWriter;
import javax.xml.bind.JAXBContext;
import javax.xml.bind.Unmarshaller;
import javax.xml.transform.stream.StreamSource;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.web.client.RestTemplate;

// A name that another method declares with a different type, LATER in the file, must not
// hide the declaration that is in scope at the use. Every line marked FLAG must be
// reported by the rule named for it in tests/java_hardening.rs
// (java/no-ssrf, java/no-xss, java/xxe-jaxb-unmarshal, java/insecure-deserializer-config,
// java/spring-csrf-disabled).
class ScopedTypesUnsafe {
    String fetch(String target) {
        RestTemplate client = new RestTemplate();
        return client.getForObject(target, String.class); // FLAG
    }

    Object parse(InputStream in) throws Exception {
        Unmarshaller reader = JAXBContext.newInstance(Object.class).createUnmarshaller();
        return reader.unmarshal(new StreamSource(in)); // FLAG
    }

    void kryo() {
        Kryo pool = new Kryo();
        pool.setRegistrationRequired(false); // FLAG
    }

    void security(HttpSecurity cfg) throws Exception {
        cfg.csrf().disable(); // FLAG
    }

    void page(JspWriter out, String message) throws Exception {
        out.println(message); // FLAG
    }

    // The later declarations of the same names, with other types.
    String unrelated() {
        Object client = new Object();
        Object reader = new Object();
        Object pool = new Object();
        Object cfg = new Object();
        StringBuilder out = new StringBuilder();
        return "" + client + reader + pool + cfg + out;
    }
}

import com.esotericsoftware.kryo.Kryo;
import java.io.InputStream;
import java.io.PrintWriter;
import javax.servlet.jsp.JspWriter;
import javax.xml.bind.JAXBContext;
import javax.xml.bind.Unmarshaller;
import javax.xml.transform.stream.StreamSource;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.web.client.RestTemplate;

// Twin of vulnerable_java_scoped_types.java: the receivers here are NOT the dangerous type
// at the use, only a same-named variable in another method (declared LATER in the file) is.
// None of the rules may report anything.
class ScopedTypesSafe {
    String fetch(Fetcher client, String target) {
        return client.getForObject(target, String.class);
    }

    Object parse(Fetcher reader, InputStream in) throws Exception {
        return reader.unmarshal(new StreamSource(in));
    }

    void kryo(Registry pool) {
        pool.setRegistrationRequired(false);
    }

    void security(Fetcher cfg) throws Exception {
        cfg.csrf().disable();
    }

    void page(StringBuilder out, String message) throws Exception {
        out.println(message);
    }

    interface Fetcher {
        String getForObject(String url, Class<String> type);

        Object unmarshal(StreamSource source);

        Fetcher csrf();

        void disable();
    }

    interface Registry {
        void setRegistrationRequired(boolean required);
    }

    // The dangerous types, declared later in the file under the same names.
    void others(InputStream in, HttpSecurity cfgUnused, JspWriter outUnused) throws Exception {
        RestTemplate client = new RestTemplate();
        Unmarshaller reader = JAXBContext.newInstance(Object.class).createUnmarshaller();
        Kryo pool = new Kryo();
        HttpSecurity cfg = cfgUnused;
        JspWriter out = outUnused;
        client.getForObject("https://example.com/", String.class);
        reader.unmarshal(in.markSupported() ? null : (javax.xml.stream.XMLStreamReader) null);
        pool.setRegistrationRequired(true);
        cfg.csrf();
        out.println("static");
    }
}

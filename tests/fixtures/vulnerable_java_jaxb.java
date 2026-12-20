import java.io.InputStream;
import java.io.StringReader;
import javax.servlet.http.HttpServletRequest;
import javax.xml.bind.JAXBContext;
import javax.xml.bind.Unmarshaller;
import javax.xml.transform.stream.StreamSource;

// Every line marked FLAG must be reported by java/xxe-jaxb-unmarshal.
class JaxbUnsafe {
    Object streamSource(InputStream in) throws Exception {
        Unmarshaller u = JAXBContext.newInstance(Object.class).createUnmarshaller();
        return u.unmarshal(new StreamSource(in)); // FLAG
    }

    Object reader(String xml) throws Exception {
        Unmarshaller u = JAXBContext.newInstance(Object.class).createUnmarshaller();
        return u.unmarshal(new StringReader(xml)); // FLAG
    }

    Object typedStream(InputStream in) throws Exception {
        Unmarshaller u = JAXBContext.newInstance(Object.class).createUnmarshaller();
        return u.unmarshal(in); // FLAG
    }

    Object chained(HttpServletRequest request) throws Exception {
        return JAXBContext.newInstance(Object.class) // FLAG high
                .createUnmarshaller()
                .unmarshal(request.getInputStream());
    }
}
